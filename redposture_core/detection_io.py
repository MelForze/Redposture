"""Shared detection continuations; only their I/O interpreter differs.

Synchronous callers retain their original clients and monkeypatch points.
Native detection never invokes an unknown helper or a blocking fallback.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable, Generator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from threading import local
from typing import Any, TypeVar, cast

from .clients.async_http_detect import AsyncDetectionHttp, AsyncHttpFallback
from .clients.http_api import HttpResponse
from .clients.http_redirects import is_redirect_policy_error
from .clients.http_session import HttpSessionPool
from .detect_backoff import detect_backoff
from .detection_capture import attach_capture, capture_detector, observe_call, observe_read, opaque_step
from .detection_steps import NATIVE_DETECT_BODY_MAX_BYTES

T = TypeVar("T")
_POOL_REQUEST = HttpSessionPool.request
_POOL_REQUEST_STEPS = HttpSessionPool.request_steps
_NATIVE_GET = AsyncDetectionHttp.get
_NATIVE_REQUEST = AsyncDetectionHttp.request


@dataclass(frozen=True)
class DetectCall:
    function: Callable[..., Any]
    args: tuple[Any, ...]
    kwargs: dict[str, Any]


@dataclass(frozen=True)
class DetectDelay:
    seconds: float


@dataclass(frozen=True)
class HttpRead:
    pool: Any
    method: str
    url: str
    options: dict[str, Any]
    readonly_post: bool = False


Step = DetectCall | DetectDelay | HttpRead
Steps = Generator[Step, Any, T]


def detection_thread_locals(actions: Any) -> tuple[local, ...]:
    """Bindings used by legacy helpers must not escape a continuation resume."""
    return tuple(value for value in vars(actions).values() if isinstance(value, local))


def _known_http_pool(pool: Any) -> bool:
    return (
        type(pool) is HttpSessionPool
        and getattr(pool.request, "__func__", None) is _POOL_REQUEST
        and getattr(pool.request_steps, "__func__", None) is _POOL_REQUEST_STEPS
    )


def _known_native_http(http: Any) -> bool:
    from .clients.http_handoff import RetainedDetectionHttp

    return (
        type(http) in {AsyncDetectionHttp, RetainedDetectionHttp}
        and getattr(http.get, "__func__", None) is _NATIVE_GET
        and getattr(http.request, "__func__", None) is _NATIVE_REQUEST
    )


def run_sync(steps: Steps[T]) -> T:
    try:
        step = next(steps)
        while True:
            try:
                if isinstance(step, DetectCall):
                    observe_call(step.function)
                    value = step.function(*step.args, **step.kwargs)
                elif isinstance(step, DetectDelay):
                    time.sleep(step.seconds)
                    value = None
                else:
                    with observe_read(
                        step.pool, step.url, step.options, trusted=_known_http_pool(step.pool)
                    ) as received:
                        value = step.pool.request(step.method, step.url, **step.options)
                        received(value)
            except Exception as exc:
                step = steps.throw(exc)
            else:
                step = steps.send(value)
    except StopIteration as result:
        return result.value
    finally:
        steps.close()


@dataclass
class _PausedProof:
    pools: set[HttpSessionPool]
    opaque: bool = False

    def socket_free(self) -> bool:
        return not self.opaque and bool(self.pools) and all(pool.socket_free() for pool in self.pools)


def run_paused(
    steps: Steps[T],
    registry: dict[Callable[..., Any], Callable[..., Steps[Any]]],
    *,
    activate: Callable[[], None] | None = None,
    thread_locals: tuple[local, ...] = (),
    _proof: _PausedProof | None = None,
) -> Generator[float, None, T]:
    """Interpret known sync HTTP steps; only proven socket-free waits yield.

    Unknown SDK/custom helpers still execute once in the original worker and
    disable cooperative pauses for this invocation. No network call is replayed.
    Thread-local bindings are restored before every scheduler handoff.
    """
    proof = _proof if _proof is not None else _PausedProof(set())

    @contextmanager
    def scope() -> Iterator[None]:
        saved = [(binding, dict(binding.__dict__)) for binding in thread_locals]
        try:
            if activate is not None:
                activate()
            yield
        finally:
            for binding, values in saved:
                binding.__dict__.clear()
                binding.__dict__.update(values)

    def resume(value: Any = None, error: Exception | None = None, *, first: bool = False) -> Step:
        with scope():
            return next(steps) if first else steps.throw(error) if error is not None else steps.send(value)

    try:
        step = resume(first=True)
        while True:
            try:
                if isinstance(step, DetectCall):
                    observe_call(step.function)
                    factory = registry.get(step.function)
                    args = step.args
                    if factory is None and getattr(step.function, "__self__", None) is not None:
                        function = getattr(step.function, "__func__", None)
                        factory = registry.get(function) if function is not None else None
                        args = (cast(Any, step.function).__self__, *args)
                    if factory is None:
                        proof.opaque = True
                        with scope():
                            value = step.function(*step.args, **step.kwargs)
                    else:
                        with scope():
                            child = factory(*args, **step.kwargs)
                        value = yield from run_paused(
                            child, registry, activate=activate, thread_locals=thread_locals, _proof=proof
                        )
                elif isinstance(step, DetectDelay):
                    if step.seconds > 0 and proof.socket_free():
                        yield step.seconds
                    else:
                        with scope():
                            time.sleep(step.seconds)
                    value = None
                elif (
                    type(step.pool) is HttpSessionPool
                    and getattr(step.pool.request, "__func__", None) is _POOL_REQUEST
                    and getattr(step.pool.request_steps, "__func__", None) is _POOL_REQUEST_STEPS
                ):
                    proof.pools.add(step.pool)
                    with observe_read(step.pool, step.url, step.options, trusted=True) as received:
                        request = step.pool.request_steps(
                            step.method, step.url, **step.options, pause_allowed=proof.socket_free
                        )
                        try:
                            while True:
                                with scope():
                                    pause = next(request)
                                yield pause
                        except StopIteration as result:
                            value = result.value
                        finally:
                            with scope():
                                request.close()
                        received(value)
                else:
                    proof.opaque = True
                    with observe_read(step.pool, step.url, step.options, trusted=False) as received:
                        with scope():
                            value = step.pool.request(step.method, step.url, **step.options)
                        received(value)
            except Exception as exc:
                step = resume(error=exc)
            else:
                step = resume(value)
    except StopIteration as result:
        return result.value
    finally:
        with scope():
            steps.close()


async def read_http(step: HttpRead, http: Any, *, preserve_truncated: bool = False) -> HttpResponse:
    """Preserve the originating pool's TLS, timeout, retry and body policy."""
    pool, options = step.pool, step.options
    if (
        not isinstance(pool, HttpSessionPool)
        or step.method.upper() not in {"GET", "HEAD"}
        and not (step.method.upper() == "POST" and step.readonly_post)
    ):
        raise AsyncHttpFallback("unsupported detection client or operation")
    if pool.proxy is not None:
        raise AsyncHttpFallback("proxied detection client")
    allowed = {
        "headers",
        "body",
        "timeout",
        "response_size_cap",
        "retries",
        "allow_cross_origin_redirects",
        "preserve_authorization_on_cross_origin",
        "prepare_request",
        "replay_safe",
    }
    if options.get("prepare_request") is not None or set(options) - allowed:
        raise AsyncHttpFallback("unsupported detection request options")
    tls = pool._target_context()
    bind = getattr(http, "bind_pool", None)
    if bind is not None:
        await bind(pool)
    saved = (http.timeout, http.retries, http.max_bytes, http.ssl_context)
    if bind is None and tls is not http.ssl_context:
        await http.close()
    http.timeout = max(0.1, float(options.get("timeout") or pool.timeout))
    http.retries = max(0, int(pool.default_retries if options.get("retries") is None else options["retries"]))
    http.max_bytes = min(NATIVE_DETECT_BODY_MAX_BYTES, max(0, int(options.get("response_size_cap", 10 * 1024 * 1024))))
    http.ssl_context = tls
    redirect_policy: dict[str, Any] = {
        key: options[key]
        for key in ("allow_cross_origin_redirects", "preserve_authorization_on_cross_origin")
        if key in options
    }
    if options.get("timeout") is not None:
        redirect_policy["deadline"] = time.monotonic() + max(0.001, float(options["timeout"]))
    try:
        if step.method.upper() == "GET" and not options.get("body"):
            response = await http.get(step.url, headers=options.get("headers"), **redirect_policy)
        else:
            response = await http.request(
                step.method,
                step.url,
                headers=options.get("headers"),
                body=options.get("body"),
                replay_safe=bool(options.get("replay_safe", False)),
                **redirect_policy,
            )
        retained_prefix = (
            preserve_truncated and step.method.upper() == "GET" and response.status == 200 and response.truncated
        )
        if not retained_prefix and (
            response.truncated or (response.status > 0 and response.error and not is_redirect_policy_error(response))
        ):
            raise AsyncHttpFallback("detection response needs the original client")
        return response
    finally:
        # All requests belonging to a target normally share this pool's TLS
        # identity. Close only when restoring a different transport policy.
        if bind is None and http.ssl_context is not saved[3]:
            await http.close()
        http.timeout, http.retries, http.max_bytes, http.ssl_context = saved


async def run_async(
    steps: Steps[T],
    http: Any,
    registry: dict[Callable[..., Any], Callable[..., Steps[Any]]],
    *,
    activate: Callable[[], None] | None = None,
    thread_locals: tuple[local, ...] = (),
    read_http_override: Callable[[HttpRead, Any], Awaitable[HttpResponse]] | None = None,
) -> T:
    @contextmanager
    def resume_scope() -> Iterator[None]:
        saved = [(binding, dict(binding.__dict__)) for binding in thread_locals]
        try:
            if activate is not None:
                activate()
            yield
        finally:
            for binding, values in saved:
                binding.__dict__.clear()
                binding.__dict__.update(values)

    def resume(value: Any = None, error: Exception | None = None, *, first: bool = False) -> Step:
        with resume_scope():
            return next(steps) if first else steps.throw(error) if error is not None else steps.send(value)

    try:
        step = resume(first=True)
        while True:
            try:
                if isinstance(step, DetectCall):
                    observe_call(step.function)
                    factory = registry.get(step.function)
                    call_args = step.args
                    if factory is None and getattr(step.function, "__self__", None) is not None:
                        unbound = getattr(step.function, "__func__", None)
                        factory = registry.get(unbound) if unbound is not None else None
                        call_args = (cast(Any, step.function).__self__, *step.args)
                    if factory is None:
                        raise AsyncHttpFallback("detector helper override or synchronous-only path")
                    with resume_scope():
                        child = factory(*call_args, **step.kwargs)
                    value = await run_async(
                        child,
                        http,
                        registry,
                        activate=activate,
                        thread_locals=thread_locals,
                        read_http_override=read_http_override,
                    )
                elif isinstance(step, DetectDelay):
                    socket_free = getattr(http, "socket_free", None)
                    await detect_backoff(step.seconds, socket_free=callable(socket_free) and socket_free())
                    value = None
                else:
                    with observe_read(
                        step.pool,
                        step.url,
                        step.options,
                        trusted=_known_http_pool(step.pool) and _known_native_http(http) and read_http_override is None,
                        http=http,
                    ) as received:
                        value = await (
                            read_http_override(step, http) if read_http_override is not None else read_http(step, http)
                        )
                        received(value)
            except AsyncHttpFallback:
                raise
            except Exception as exc:
                step = resume(error=exc)
            else:
                step = resume(value)
    except StopIteration as result:
        return result.value
    finally:
        with resume_scope():
            steps.close()


def with_async_io_detection(
    spec: Any,
    actions: Any,
    *,
    root_name: str,
    options: Any,
    api_prefixes: tuple[str, ...],
    activate_name: str | None = None,
    read_http_override: Callable[[Any, HttpRead, Any], Awaitable[HttpResponse]] | None = None,
) -> Any:
    from dataclasses import replace

    from .audit_models import AuditRecord
    from .clients.http_api import http_target_context

    registry = actions._ASYNC_DETECT_STEPS
    original = getattr(actions, root_name)
    if spec.detect is None or original not in registry:
        return spec

    def detect_sync(ctx: Any) -> AuditRecord:
        assert spec.detect is not None
        with capture_detector(spec.module, registry) as capture:
            if getattr(actions, root_name) is not original:
                opaque_step("detector_override")
            record = spec.detect(ctx)
        return attach_capture(record, capture)

    sync_hook = (
        detect_sync if spec.module in {"grafana", "qdrant", "docker-registry", "harbor", "nexus"} else spec.detect
    )

    async def detect_async(ctx: Any, http: Any) -> AuditRecord:
        if getattr(actions, root_name) is not original:
            raise AsyncHttpFallback("detector override")

        def activate() -> None:
            if activate_name is not None:
                getattr(actions, activate_name)(ctx.lifecycle_state)

        with (
            http_target_context(ctx.target, route_state=ctx.lifecycle_state, api_prefixes=api_prefixes),
            capture_detector(spec.module, registry) as capture,
        ):
            record = await run_async(
                registry[original](ctx) if options is None else registry[original](ctx, options),
                http,
                registry,
                activate=activate,
                thread_locals=detection_thread_locals(actions),
                read_http_override=(lambda step, http: read_http_override(ctx, step, http))
                if read_http_override is not None
                else None,
            )
        return AuditRecord.from_mapping(attach_capture(record, capture), module=spec.module, service=spec.module)

    def detect_paused(ctx: Any) -> Generator[float, None, AuditRecord]:
        if getattr(actions, root_name) is not original:
            # Preserve custom hooks without replaying an already started probe.
            assert spec.detect is not None
            return sync_hook(ctx)

        def activate() -> None:
            if activate_name is not None:
                getattr(actions, activate_name)(ctx.lifecycle_state)

        with (
            http_target_context(ctx.target, route_state=ctx.lifecycle_state, api_prefixes=api_prefixes),
            capture_detector(spec.module, registry) as capture,
        ):
            record = yield from run_paused(
                registry[original](ctx) if options is None else registry[original](ctx, options),
                registry,
                activate=activate,
                thread_locals=detection_thread_locals(actions),
            )
        return AuditRecord.from_mapping(attach_capture(record, capture), module=spec.module, service=spec.module)

    return replace(
        spec, detect=sync_hook, detect_async=detect_async, async_detect_sync_hook=sync_hook, detect_paused=detect_paused
    )
