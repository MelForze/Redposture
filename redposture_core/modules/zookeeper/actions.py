"""ZooKeeper audit stage."""

from __future__ import annotations

import json
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from dataclasses import field as dataclass_field
from typing import Any

from ...clients import transport
from ...clients.zookeeper import (
    _ZK_ERR_AUTHFAILED,
    _ZK_ERR_NOAUTH,
    _ZK_ERR_NONODE,
    _ZK_ERR_OK,
    _ZK_ERR_REQUEST_TIMEOUT,
    _ZK_ERR_SESSION_CLOSED_REQUIRES_AUTH,
    _ZK_ERR_THROTTLED_OP,
    ZkTransportConfig,
    _decode_zk_buffer,
    _decode_zk_string,
    _encode_acl_world_anyone_all,
    _encode_zk_string,
    _enumerate_znodes,
    _enumerate_znodes_parallel,
    _format_znode_data,
    _is_system_znode,
    _join_znode_path,
    _normalize_znode_path,
    _parse_children_vector,
    _parse_stat,
    _probe_znode_create_delete,
    _recv_exact,
    _recv_frame,
    _send_frame,
    _zk_error_name,
    _ZkClient,
    _znode_detail_entry,
)
from ...console import Console
from ...detection_io import DetectCall as _DetectCall
from ...detection_io import run_sync as _run_detect_sync
from ...discovery_options import DEFAULT_DISCOVER_MAX_BYTES, DEFAULT_DISCOVER_TIME
from ...rendering import (
    BooleanColorRule,
    CountColorRule,
    format_count_value,
    render_colored_marker_line,
    render_module_marker_line,
    render_tagged_detail_line,
)
from ...utils import (
    is_signature_compat_typeerror,
    utc_now_iso,
)

# Connection-error classification + framed reads are shared via the transport layer.
_is_connection_refused_error = transport.is_connection_refused
_is_connection_refused_fail_record = transport.is_connection_refused_fail_record
_is_connection_timeout_error = transport.is_connection_timeout

__all__ = [
    "_ZkClient",
    "_decode_zk_buffer",
    "_decode_zk_string",
    "_encode_acl_world_anyone_all",
    "_encode_zk_string",
    "_enumerate_znodes",
    "_enumerate_znodes_parallel",
    "_format_znode_data",
    "_is_system_znode",
    "_join_znode_path",
    "_normalize_znode_path",
    "_parse_children_vector",
    "_parse_stat",
    "_probe_znode_create_delete",
    "_recv_exact",
    "_recv_frame",
    "_send_frame",
    "_zk_error_name",
    "_znode_detail_entry",
]

_ZK_PROTOCOL_VERSION = 0
_ZK_PASSWD_DEFAULT = b"\x00" * 16
_ZK_OP_CREATE = 1
_ZK_OP_DELETE = 2
_ZK_OP_GET_DATA = 4
_ZK_OP_GET_CHILDREN2 = 12
_ZK_OP_CLOSE_SESSION = -11
_ZK_OP_AUTH = 100
_ZK_MAX_FRAME = 64 * 1024 * 1024
_ZK_SYSTEM_PREFIX = "/zookeeper"
_ZK_ACL_ALL_PERMS = 0x1F
_ZK_CREATE_EPHEMERAL = 1
_UNEXPECTED_EOF_PREFIX = "unexpected eof"
_ZK_AUTH_XID = -4
_ZK_ENUM_PROGRESS_INTERVAL_SECONDS = 2.0

_STAGE_DETECT_PROTOCOL = "detect_protocol"
_STAGE_AUTH_INFERENCE = "auth_inference_credentials"
_STAGE_ACCESS_CAPABILITIES = "access_capabilities"
_STAGE_DATA = "data"

_LIFECYCLE_TELEMETRY_FIELDS = (
    "stages",
    "stage_failed_at",
    "stage_durations_ms",
    "stage_attempts",
    "debug_events",
    "debug_events_streamed",
)

_THREAD_LOCAL_DEBUG_EMIT = threading.local()


@dataclass
class ZooKeeperLifecycleState:
    """Per-target ZooKeeper clients and anonymous protocol evidence."""

    anonymous_client: _ZkClient | None = None
    selected_transport_config: ZkTransportConfig | None = None
    selected_transport: str | None = None
    root_children: list[str] | None = None
    root_err: int | None = None
    auth_required: bool | None = None
    auth_inference_source: str = "not_run"
    auth_probe_trace: list[str] = dataclass_field(default_factory=list)
    anonymous_auth_probe_results: dict[str, int | None] = dataclass_field(default_factory=dict)
    anonymous_auth_probe_errors: dict[str, str] = dataclass_field(default_factory=dict)
    digest_auth_unsupported: bool = False
    credential_verification_path: str | None = None
    credential_verification_status: str = "not_requested"
    credential_verification_reason: str | None = None
    credential_clients: dict[tuple[str | None, str | None, str], _ZkClient] = dataclass_field(default_factory=dict)

    def close(self) -> None:
        clients = list(self.credential_clients.values())
        self.credential_clients.clear()
        if self.anonymous_client is not None:
            clients.append(self.anonymous_client)
            self.anonymous_client = None
        seen: set[int] = set()
        for client in clients:
            marker = id(client)
            if marker in seen:
                continue
            seen.add(marker)
            try:
                client.close()
            except OSError:
                pass


def _clip(text: str, width: int = 64) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _retry_delay(attempt_index: int) -> float:
    return min(1.50, 0.20 * (2**attempt_index))


def _friendly_error_text(value: str) -> str:
    from ...utils import friendly_error_text

    return friendly_error_text(value)


def _friendly_error_from_exception(exc: BaseException) -> str:
    from ...utils import friendly_error_from_exception

    return friendly_error_from_exception(exc)


def _is_unexpected_eof_error(value: Any) -> bool:
    text = str(value or "").strip().lower()
    return bool(text) and text.startswith(_UNEXPECTED_EOF_PREFIX)


def _is_remote_closed_connection_error(value: Any) -> bool:
    text = str(value or "").strip().lower()
    return "remote end closed connection without response" in text


def _is_retryable_stage_error(value: Any) -> bool:
    text = str(value or "").strip().upper()
    return (
        _is_connection_timeout_error(value)
        or _is_unexpected_eof_error(value)
        or _is_remote_closed_connection_error(value)
        or any(
            name in text
            for name in (
                "CONNECTIONLOSS",
                "OPERATIONTIMEOUT",
                _zk_error_name(_ZK_ERR_REQUEST_TIMEOUT),
                _zk_error_name(_ZK_ERR_THROTTLED_OP),
            )
        )
    )


def _is_suppressed_fail_record(record: dict[str, Any]) -> bool:
    if str(record.get("status") or "") != "fail":
        return False
    err = str(record.get("error") or "").strip().lower()
    if bool(record.get("provided_credentials")) and err.startswith("authentication failed"):
        return False
    return True


def _normalize_auth_probe_result(err_code: int) -> tuple[str, str]:
    if err_code == _ZK_ERR_NOAUTH:
        return "noauth", "noauth"
    if err_code == _ZK_ERR_OK:
        return "ok", "ok"
    if err_code == _ZK_ERR_SESSION_CLOSED_REQUIRES_AUTH:
        return "auth_required", "sessionclosedrequiresaslauth"
    if err_code == _ZK_ERR_NONODE:
        return "neutral", "nonode"
    return "error", _zk_error_name(err_code).lower()


def _run_anonymous_auth_probe(
    host: str, port: int, timeout: float, path: str, transport_config: ZkTransportConfig | None = None
) -> tuple[int | None, str | None]:
    return _run_detect_sync(_run_anonymous_auth_probe_detect_steps(host, port, timeout, path, transport_config))


def _run_anonymous_auth_probe_detect_steps(
    host: str, port: int, timeout: float, path: str, transport_config: ZkTransportConfig | None = None
):
    if transport_config is None:
        probe_client = _ZkClient(host, port, timeout)
    else:
        probe_client = _ZkClient(host, port, timeout, transport_config=transport_config)
    try:
        yield _DetectCall(probe_client.connect, (), {})
        _children, probe_err, _stat = yield _DetectCall(probe_client.get_children2, (path,), {})
        return (int(probe_err), None)
    except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
        return (None, _friendly_error_from_exception(exc))
    finally:
        yield _DetectCall(probe_client.close, (), {})


def _infer_auth_required_from_anonymous_probes(
    host: str,
    port: int,
    timeout: float,
    root_err: int,
    query_znode: str | None,
    transport_config: ZkTransportConfig | None = None,
) -> tuple[bool | None, str, list[str]]:
    return _run_detect_sync(
        _infer_auth_required_from_anonymous_probes_detect_steps(
            host, port, timeout, root_err, query_znode, transport_config
        )
    )


def _infer_auth_required_from_anonymous_probes_detect_steps(
    host: str,
    port: int,
    timeout: float,
    root_err: int,
    query_znode: str | None,
    transport_config: ZkTransportConfig | None = None,
):
    root_state, root_code = _normalize_auth_probe_result(root_err)
    trace = [f"/:{root_code}"]
    if root_state == "noauth":
        return (True, "root_noauth", trace)
    if root_state == "auth_required":
        return (True, "session_closed_requires_auth", trace)
    if root_state == "ok" and (not query_znode):
        return (False, "root_ok", trace)
    probe_paths: list[str] = [] if root_state == "ok" else ["/zookeeper", "/zookeeper/config"]
    normalized_query = _normalize_znode_path(query_znode)
    if normalized_query and normalized_query not in probe_paths:
        probe_paths.append(normalized_query)
    saw_ok = False
    for probe_path in probe_paths:
        probe_err, probe_exc = yield _DetectCall(
            _run_anonymous_auth_probe, (host, port, timeout, probe_path), {"transport_config": transport_config}
        )
        if probe_exc:
            trace.append(f"{probe_path}:error:{probe_exc}")
            continue
        if probe_err is None:
            trace.append(f"{probe_path}:error:unknown")
            continue
        probe_state, probe_code = _normalize_auth_probe_result(probe_err)
        trace.append(f"{probe_path}:{probe_code}")
        if probe_state == "noauth":
            return (True, "probe_noauth", trace)
        if probe_state == "auth_required":
            return (True, "probe_session_closed_requires_auth", trace)
        if probe_state == "ok":
            saw_ok = True
    if root_state == "ok":
        return (False, "root_ok", trace)
    if saw_ok:
        return (False, "probe_ok", trace)
    return (None, "inconclusive", trace)


def _credential_verification_paths(
    query_znode: str | None,
    auth_probe_trace: tuple[str, ...] | list[str] = (),
) -> tuple[str, ...]:
    """Return the small read-only path set replayed around digest auth."""

    paths = ["/"]
    for trace_entry in auth_probe_trace:
        entry = str(trace_entry or "").strip()
        if not entry.endswith((":noauth", ":sessionclosedrequiresaslauth")):
            continue
        inferred_path = _normalize_znode_path(entry.rsplit(":", 1)[0])
        if inferred_path and inferred_path not in paths:
            paths.append(inferred_path)
    normalized_query = _normalize_znode_path(query_znode)
    if normalized_query and normalized_query not in paths:
        paths.append(normalized_query)
    return tuple(paths)


def _credential_verifier_candidates(
    root_children: list[str] | None,
    query_znode: str | None,
    auth_probe_trace: tuple[str, ...] | list[str] = (),
    *,
    child_limit: int = 32,
) -> tuple[str, ...]:
    """Return a bounded, deterministic read-only verifier search order."""

    paths = list(_credential_verification_paths(query_znode, auth_probe_trace))
    for child in sorted(str(item).strip("/") for item in (root_children or []) if str(item).strip("/"))[
        : max(0, int(child_limit))
    ]:
        path = f"/{child}"
        if path not in paths:
            paths.append(path)
    return tuple(paths)


def _protected_credential_verification_path(results: Mapping[str, int | None]) -> str | None:
    protected = {_ZK_ERR_NOAUTH, _ZK_ERR_SESSION_CLOSED_REQUIRES_AUTH}
    return next((path for path, code in results.items() if code in protected), None)


def _is_sasl_required_error(value: Any) -> bool:
    return "SESSIONCLOSEDREQUIRESASLAUTH" in str(value or "").upper().replace("_", "")


def _is_explicit_digest_rejection(value: Any) -> bool:
    return "AUTHFAILED" in str(value or "").upper().replace("_", "")


def _collect_session_auth_probes(
    client: _ZkClient,
    paths: tuple[str, ...],
    *,
    known_root_err: int | None = None,
    discovered_children: dict[str, list[str]] | None = None,
) -> tuple[dict[str, int | None], dict[str, str]]:
    return _run_detect_sync(
        _collect_session_auth_probes_detect_steps(
            client, paths, known_root_err=known_root_err, discovered_children=discovered_children
        )
    )


def _collect_session_auth_probes_detect_steps(
    client: _ZkClient,
    paths: tuple[str, ...],
    *,
    known_root_err: int | None = None,
    discovered_children: dict[str, list[str]] | None = None,
):
    """Probe a fixed path set on one session without mutating server state."""
    results: dict[str, int | None] = {}
    errors: dict[str, str] = {}
    for path in paths:
        if path == "/" and known_root_err is not None:
            results[path] = int(known_root_err)
            continue
        try:
            children, err, _stat = yield _DetectCall(client.get_children2, (path,), {})
            results[path] = int(err)
            if discovered_children is not None and int(err) == _ZK_ERR_OK:
                discovered_children[path] = list(children or [])
            if int(err) == _ZK_ERR_SESSION_CLOSED_REQUIRES_AUTH:
                break
        except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
            results[path] = None
            errors[path] = _friendly_error_from_exception(exc)
            if results.get("/") == _ZK_ERR_SESSION_CLOSED_REQUIRES_AUTH:
                break
    return (results, errors)


def _collect_anonymous_verifier_probes(
    client: _ZkClient,
    root_children: list[str] | None,
    query_znode: str | None,
    auth_probe_trace: tuple[str, ...] | list[str],
    *,
    root_err: int,
) -> tuple[dict[str, int | None], dict[str, str]]:
    return _run_detect_sync(
        _collect_anonymous_verifier_probes_detect_steps(
            client, root_children, query_znode, auth_probe_trace, root_err=root_err
        )
    )


def _collect_anonymous_verifier_probes_detect_steps(
    client: _ZkClient,
    root_children: list[str] | None,
    query_znode: str | None,
    auth_probe_trace: tuple[str, ...] | list[str],
    *,
    root_err: int,
):
    """Find protected descendants with bounded, read-only anonymous probes."""
    initial_paths = _credential_verifier_candidates(root_children, query_znode, auth_probe_trace)
    children_by_path: dict[str, list[str]] = {}
    results, errors = yield _DetectCall(
        _collect_session_auth_probes,
        (client, initial_paths),
        {"known_root_err": root_err, "discovered_children": children_by_path},
    )
    pending = [path for path in initial_paths if path != "/" and results.get(path) == _ZK_ERR_OK]
    extra_budget = 32
    while pending and extra_budget > 0:
        parent = pending.pop(0)
        if parent.count("/") >= 4:
            continue
        candidates = []
        for child in sorted(
            str(value).strip("/") for value in children_by_path.get(parent, []) if str(value).strip("/")
        ):
            path = _join_znode_path(parent, child)
            if path not in results:
                candidates.append(path)
            if len(candidates) >= extra_budget:
                break
        if not candidates:
            continue
        extra_budget -= len(candidates)
        extra_results, extra_errors = yield _DetectCall(
            _collect_session_auth_probes, (client, tuple(candidates)), {"discovered_children": children_by_path}
        )
        results.update(extra_results)
        errors.update(extra_errors)
        pending.extend(path for path in candidates if results.get(path) == _ZK_ERR_OK)
    return (results, errors)


def _serialized_auth_probe_results(
    results: Mapping[str, int | None],
    errors: Mapping[str, str] | None = None,
) -> dict[str, str]:
    serialized: dict[str, str] = {}
    for path, code in results.items():
        if code is None:
            serialized[path] = f"error:{str((errors or {}).get(path) or 'unknown')}"
        else:
            serialized[path] = _zk_error_name(int(code)).lower()
    return serialized


def _credential_probe_verdict(
    anonymous_results: Mapping[str, int | None],
    authenticated_results: Mapping[str, int | None],
) -> str:
    """Classify digest credentials from access changes on identical paths."""

    protected = {_ZK_ERR_NOAUTH, _ZK_ERR_SESSION_CLOSED_REQUIRES_AUTH}
    saw_confirmed_transition = False
    saw_anonymous_readable = False
    saw_authenticated_readable = False
    saw_explicit_rejection = False
    for path, anonymous_code in anonymous_results.items():
        authenticated_code = authenticated_results.get(path)
        if anonymous_code in protected:
            if authenticated_code == _ZK_ERR_OK:
                saw_confirmed_transition = True
            elif authenticated_code == _ZK_ERR_AUTHFAILED:
                saw_explicit_rejection = True
        elif anonymous_code == _ZK_ERR_OK:
            saw_anonymous_readable = True
            if authenticated_code == _ZK_ERR_OK:
                saw_authenticated_readable = True
            elif authenticated_code == _ZK_ERR_AUTHFAILED:
                saw_explicit_rejection = True

    if saw_confirmed_transition:
        return "valid"
    if saw_explicit_rejection:
        return "rejected"
    if saw_anonymous_readable and saw_authenticated_readable:
        return "unverified_anonymous"
    # A digest addAuth ACK only installs an identity. An unchanged NOAUTH can
    # mean a valid identity without ACL rights on this particular znode.
    return "unverified"


def _get_thread_debug_emitter() -> Callable[[str], None] | None:
    candidate = getattr(_THREAD_LOCAL_DEBUG_EMIT, "callback", None)
    return candidate if callable(candidate) else None


def _call_audit_host_with_thread_debug(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str | None,
    password: str | None,
    show_znodes: bool,
    dump: bool,
    query_znode: str | None,
    max_znodes: int,
    debug: bool,
    run_deep_checks: bool,
    enum_workers: int,
    debug_emit: Callable[[str], None] | None,
    dump_limit: int | None = None,
) -> dict[str, Any]:
    def _invoke() -> dict[str, Any]:
        try:
            return _audit_zookeeper_host(
                host,
                port,
                timeout,
                retries,
                username,
                password,
                show_znodes,
                dump,
                query_znode,
                max_znodes,
                debug,
                run_deep_checks,
                enum_workers=enum_workers,
                dump_limit=dump_limit,
            )
        except TypeError as exc:
            if not is_signature_compat_typeerror(exc, expected_keywords={"enum_workers", "dump_limit"}):
                raise
            # Backward-safe for patched tests/helpers with legacy signature.
            try:
                return _audit_zookeeper_host(
                    host,
                    port,
                    timeout,
                    retries,
                    username,
                    password,
                    show_znodes,
                    dump,
                    query_znode,
                    max_znodes,
                    debug,
                    run_deep_checks,
                    dump_limit=dump_limit,
                )
            except TypeError as exc2:
                if not is_signature_compat_typeerror(exc2, expected_keywords={"dump_limit"}):
                    raise
                return _audit_zookeeper_host(
                    host,
                    port,
                    timeout,
                    retries,
                    username,
                    password,
                    show_znodes,
                    dump,
                    query_znode,
                    max_znodes,
                    debug,
                    run_deep_checks,
                )

    if debug_emit is None:
        return _invoke()
    _THREAD_LOCAL_DEBUG_EMIT.callback = debug_emit
    try:
        return _invoke()
    finally:
        try:
            delattr(_THREAD_LOCAL_DEBUG_EMIT, "callback")
        except AttributeError:
            pass


def _audit_zookeeper_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str | None,
    password: str | None,
    show_znodes: bool,
    dump: bool,
    query_znode: str | None,
    max_znodes: int,
    debug: bool = False,
    run_deep_checks: bool = True,
    enum_workers: int = 3,
    dump_limit: int | None = None,
    transport_config: ZkTransportConfig | None = None,
) -> dict[str, Any]:
    expose_transport = transport_config is not None
    requested_transport_config = transport_config or ZkTransportConfig()
    last_selected_transport: str | None = None
    normalized_username = str(username).strip() if username is not None else None
    if normalized_username == "":
        normalized_username = None
    # Do not trim passwords: ZooKeeper digest auth hashes the exact byte
    # sequence supplied by the operator.
    normalized_password = (
        str(password) if password is not None and (str(password) != "" or normalized_username is not None) else None
    )

    base_attempts = max(1, retries + 1)
    last_error: str | None = None
    provided_credentials = normalized_username is not None and normalized_password is not None
    debug_events: list[str] = []
    stages: list[dict[str, Any]] = []
    stage_durations_ms: dict[str, int] = {}
    stage_attempts: dict[str, int] = {}
    stage_failed_at: str | None = None
    debug_events_streamed = False

    last_connect_ms: int | None = None
    last_auth_ms: int | None = None
    last_enumerate_ms: int | None = None
    last_dump_ms: int | None = None

    last_connect_error: str | None = None
    last_auth_error: str | None = None
    last_enum_error: str | None = None
    last_query_error: str | None = None
    last_dump_error: str | None = None
    last_attempts = 0
    last_max_attempts = base_attempts

    def _new_client(config: ZkTransportConfig) -> _ZkClient:
        if expose_transport:
            return _ZkClient(host, port, timeout, transport_config=config)
        return _ZkClient(host, port, timeout)

    def _debug(message: str) -> None:
        nonlocal debug_events_streamed
        if debug:
            debug_line = f"{host}:{port} {message}"
            debug_events.append(debug_line)
            live_emitter = _get_thread_debug_emitter()
            if live_emitter is not None:
                live_emitter(debug_line)
                debug_events_streamed = True

    def _debug_retry_decision(
        stage_name: str,
        *,
        attempt: int,
        max_attempts: int,
        delay_s: float,
        reason: str | None,
    ) -> None:
        reason_text = str(reason or "").strip() or "-"
        _debug(
            f"retry_decision stage={stage_name} attempt={attempt}/{max_attempts} "
            f"backoff={delay_s:.2f}s reason={reason_text}"
        )

    def _emit_stage_timing_summary(
        *,
        status: str,
        attempts: int,
        max_attempts: int,
        stage_duration_totals: dict[str, int],
        stage_attempt_totals: dict[str, int],
    ) -> None:
        duration_map = dict(stage_duration_totals)
        attempt_map = dict(stage_attempt_totals)

        def _duration(stage_name: str) -> str:
            raw = duration_map.get(stage_name)
            if isinstance(raw, int):
                return f"{raw}ms"
            return "-"

        def _attempt_count(stage_name: str) -> int:
            raw = attempt_map.get(stage_name)
            return int(raw) if isinstance(raw, int) else 0

        _debug(
            f"stage_timing_summary status={status} attempts={attempts}/{max_attempts} "
            f"detect={_duration(_STAGE_DETECT_PROTOCOL)} "
            f"auth={_duration(_STAGE_AUTH_INFERENCE)} "
            f"capabilities={_duration(_STAGE_ACCESS_CAPABILITIES)} "
            f"data={_duration(_STAGE_DATA)} "
            f"stage_attempts="
            f"detect:{_attempt_count(_STAGE_DETECT_PROTOCOL)},"
            f"auth:{_attempt_count(_STAGE_AUTH_INFERENCE)},"
            f"capabilities:{_attempt_count(_STAGE_ACCESS_CAPABILITIES)},"
            f"data:{_attempt_count(_STAGE_DATA)}"
        )

    def _stage_trace(
        stage_name: str,
        *,
        attempt: int,
        started_at: float,
        result: str,
        error: str | None = None,
    ) -> None:
        nonlocal stage_failed_at
        duration_ms = int((time.monotonic() - started_at) * 1000)
        stage_attempts[stage_name] = max(int(stage_attempts.get(stage_name, 0)), int(attempt))
        stage_durations_ms[stage_name] = int(stage_durations_ms.get(stage_name, 0)) + duration_ms
        entry = {
            "stage_name": stage_name,
            "attempt": int(attempt),
            "duration_ms": int(duration_ms),
            "result": str(result),
            "error": str(error or "").strip() or None,
        }
        stages.append(entry)
        if stage_failed_at is None and result in {"fail", "timeout"}:
            stage_failed_at = stage_name
        _debug(
            f"stage_trace stage_name={stage_name} attempt={attempt} duration_ms={duration_ms} "
            f"result={result} error={str(error or '-').strip() or '-'}"
        )

    def _record(
        *,
        is_zookeeper: bool,
        status: str,
        auth_required: bool | None,
        provided_credentials_ok: bool | None,
        znode_count: int | None,
        znodes: list[str] | None,
        znode_details: list[dict[str, Any]] | None,
        znode_values: list[str] | None,
        znodes_truncated: bool,
        query_znode_value: str | None,
        query_znode_dump: str | None,
        query_znode_dump_error: str | None,
        can_create_znode: bool | None,
        can_delete_znode: bool | None,
        znode_capability_error: str | None,
        auth_inference_source: str,
        auth_probe_trace: list[str],
        elapsed_ms: int | None,
        error: str | None,
        connect_ms: int | None,
        auth_ms: int | None,
        enumerate_ms: int | None,
        dump_ms: int | None,
        connect_error: str | None,
        auth_error: str | None,
        enum_error: str | None,
        query_error: str | None,
        dump_error: str | None,
        attempts: int,
        max_attempts: int,
        znode_count_unknown: bool = False,
        znode_count_attempt_timeouts: list[float] | None = None,
        znode_count_partial: bool = False,
        stage2_error: str | None = None,
        stage_records: list[dict[str, Any]] | None = None,
        stage_fail_at: str | None = None,
        stage_duration_totals_ms: dict[str, int] | None = None,
        stage_attempt_totals: dict[str, int] | None = None,
        credential_verdict: str | None = None,
        znode_dump_items: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        resolved_stage_durations = dict(stage_duration_totals_ms or stage_durations_ms)
        resolved_stage_attempts = dict(stage_attempt_totals or stage_attempts)
        if debug:
            _emit_stage_timing_summary(
                status=status,
                attempts=int(attempts),
                max_attempts=int(max_attempts),
                stage_duration_totals=resolved_stage_durations,
                stage_attempt_totals=resolved_stage_attempts,
            )
        record = {
            "timestamp": utc_now_iso(),
            "host": host,
            "port": port,
            "is_zookeeper": is_zookeeper,
            "status": status,
            "auth_required": auth_required,
            "provided_credentials": provided_credentials,
            "provided_username": normalized_username,
            "provided_password": normalized_password if provided_credentials else None,
            "provided_credentials_ok": provided_credentials_ok,
            "credential_verdict": credential_verdict
            or (
                "valid" if provided_credentials_ok is True else "rejected" if provided_credentials_ok is False else None
            ),
            "show_znodes": show_znodes,
            "dump": dump,
            "dump_limit": dump_limit,
            "query_znode": query_znode,
            "max_znodes": max_znodes,
            "znode_count": znode_count,
            "znodes": znodes,
            "znode_details": znode_details,
            "znode_values": znode_values,
            "znode_dump_items": znode_dump_items,
            "znodes_truncated": znodes_truncated,
            "query_znode_value": query_znode_value,
            "query_znode_dump": query_znode_dump,
            "query_znode_dump_error": query_znode_dump_error,
            "can_create_znode": can_create_znode,
            "can_delete_znode": can_delete_znode,
            "znode_capability_error": znode_capability_error,
            "auth_inference_source": auth_inference_source,
            "auth_probe_trace": auth_probe_trace,
            "connect_ms": connect_ms,
            "auth_ms": auth_ms,
            "enumerate_ms": enumerate_ms,
            "dump_ms": dump_ms,
            "elapsed_ms": elapsed_ms,
            "connect_error": connect_error,
            "auth_error": auth_error,
            "enum_error": enum_error,
            "query_error": query_error,
            "dump_error": dump_error,
            "attempts": attempts,
            "max_attempts": max_attempts,
            "znode_count_unknown": bool(znode_count_unknown),
            "znode_count_attempt_timeouts": list(znode_count_attempt_timeouts or []),
            "znode_count_partial": bool(znode_count_partial),
            "stage2_error": stage2_error,
            "stages": list(stage_records or stages),
            "stage_failed_at": stage_fail_at if stage_fail_at is not None else stage_failed_at,
            "stage_durations_ms": resolved_stage_durations,
            "stage_attempts": resolved_stage_attempts,
            "debug_events": list(debug_events) if debug else [],
            "debug_events_streamed": bool(debug_events_streamed),
            "error": error,
        }
        if expose_transport:
            record["transport"] = last_selected_transport
        return record

    for attempt in range(base_attempts):
        max_attempts = base_attempts
        last_max_attempts = max_attempts
        if attempt >= max_attempts:
            break
        last_attempts = attempt + 1
        started = time.monotonic()

        connect_ms: int | None = None
        auth_ms: int | None = None
        enumerate_ms: int | None = None
        dump_ms: int | None = None

        connect_error_detail: str | None = None
        auth_error_detail: str | None = None
        enum_error_detail: str | None = None
        query_error_detail: str | None = None
        dump_error_detail: str | None = None
        _debug(f"attempt={attempt + 1}/{max_attempts} start timeout={timeout}s")
        stage1_started = time.monotonic()
        client = _new_client(requested_transport_config)
        clients_to_close = [client]
        try:
            connect_started = time.monotonic()
            connect_and_get_root = getattr(client, "connect_and_get_root", None)
            if callable(connect_and_get_root):
                root_children, root_err, _ = connect_and_get_root()
            else:
                client.connect()
                root_children, root_err, _ = client.get_children2("/")
            selected_transport = getattr(client, "selected_transport", None)
            if selected_transport not in {"plaintext", "tls"}:
                selected_transport = (
                    requested_transport_config.mode
                    if requested_transport_config.mode in {"plaintext", "tls"}
                    else "plaintext"
                )
            last_selected_transport = str(selected_transport)
            selected_transport_config = replace(
                requested_transport_config,
                mode=selected_transport,
            )
            connect_ms = int((time.monotonic() - connect_started) * 1000)
            last_connect_ms = connect_ms
            _debug(f"connect ok connect_ms={connect_ms}")

            provided_credentials_ok: bool | None = None
            invalid_provided_credentials = False
            auth_applied_ok: bool | None = None
            auth_error: str | None = None
            credential_verdict: str | None = None
            anonymous_root_err = root_err
            authenticated_root_err: int | None = None

            _stage_trace(
                _STAGE_DETECT_PROTOCOL,
                attempt=attempt + 1,
                started_at=stage1_started,
                result="ok",
                error=None,
            )

            stage2_started = time.monotonic()
            if expose_transport:
                inferred_auth_required, auth_inference_source, auth_probe_trace = (
                    _infer_auth_required_from_anonymous_probes(
                        host,
                        port,
                        timeout,
                        anonymous_root_err,
                        query_znode,
                        transport_config=selected_transport_config,
                    )
                )
            else:
                inferred_auth_required, auth_inference_source, auth_probe_trace = (
                    _infer_auth_required_from_anonymous_probes(
                        host,
                        port,
                        timeout,
                        anonymous_root_err,
                        query_znode,
                    )
                )

            if provided_credentials and normalized_username is not None and normalized_password is not None:
                verification_paths = _credential_verifier_candidates(
                    list(root_children or []),
                    query_znode,
                    auth_probe_trace,
                )
                anonymous_verification_results, _anonymous_verification_errors = _collect_session_auth_probes(
                    client,
                    verification_paths,
                    known_root_err=int(anonymous_root_err),
                )
                auth_started = time.monotonic()
                authenticated_client = _new_client(selected_transport_config)
                clients_to_close.append(authenticated_client)
                authenticated_client.connect()
                auth_applied_ok, auth_error = authenticated_client.auth_digest(normalized_username, normalized_password)
                auth_ms = int((time.monotonic() - auth_started) * 1000)
                last_auth_ms = auth_ms
                if auth_applied_ok:
                    authenticated_verification_results, _authenticated_verification_errors = (
                        _collect_session_auth_probes(authenticated_client, verification_paths)
                    )
                    authenticated_root_err = authenticated_verification_results.get("/")
                    probe_verdict = _credential_probe_verdict(
                        anonymous_verification_results,
                        authenticated_verification_results,
                    )
                    if probe_verdict == "valid":
                        provided_credentials_ok = True
                        credential_verdict = "valid"
                        client = authenticated_client
                        if authenticated_root_err is not None:
                            root_err = authenticated_root_err
                    elif probe_verdict == "unverified_anonymous":
                        # A successful digest frame only adds an identity to the session.
                        # It does not prove that the supplied secret grants any protected access.
                        provided_credentials_ok = None
                        credential_verdict = "unverified_anonymous"
                    elif probe_verdict == "rejected":
                        provided_credentials_ok = False
                        credential_verdict = "rejected"
                    else:
                        provided_credentials_ok = None
                        credential_verdict = "unverified"
                else:
                    explicit_rejection = _is_explicit_digest_rejection(auth_error)
                    provided_credentials_ok = False if explicit_rejection else None
                    credential_verdict = "rejected" if explicit_rejection else "unverified"
                if not auth_applied_ok and not auth_error:
                    auth_error = "digest authentication response was inconclusive"

                if _is_sasl_required_error(auth_error) or (
                    authenticated_root_err == _ZK_ERR_SESSION_CLOSED_REQUIRES_AUTH
                ):
                    # Digest is not an invalid credential when the server
                    # policy requires SASL.  Preserve the distinction for both
                    # public/monolithic callers and the canonical lifecycle.
                    provided_credentials_ok = None
                    credential_verdict = "unsupported_sasl"
                    inferred_auth_required = True
                    root_err = _ZK_ERR_SESSION_CLOSED_REQUIRES_AUTH
                    auth_error = "server requires SASL; digest authentication is unsupported"
                auth_error_detail = auth_error
                last_auth_error = auth_error_detail

            _debug(
                f"auth decision root_err={_zk_error_name(int(root_err))} source={auth_inference_source} "
                f"final_auth_required={inferred_auth_required} provided_credentials_ok={provided_credentials_ok} "
                f"trace={','.join(auth_probe_trace) if auth_probe_trace else '-'}"
            )

            if provided_credentials and provided_credentials_ok is False:
                auth_required_value = inferred_auth_required

                auth_error_text = str(auth_error or "").strip()
                if auth_required_value is True and (
                    _is_unexpected_eof_error(auth_error_text) or _is_remote_closed_connection_error(auth_error_text)
                ):
                    auth_error_text = (
                        "authentication failed: server closed connection during digest auth "
                        "(invalid credentials or unsupported auth mode)"
                    )
                if (
                    auth_required_value is not False
                    and auth_error_text
                    and not auth_error_text.lower().startswith("authentication failed")
                ):
                    auth_error_detail = auth_error_text
                    _stage_trace(
                        _STAGE_AUTH_INFERENCE,
                        attempt=attempt + 1,
                        started_at=stage2_started,
                        result="fail",
                        error=auth_error_text,
                    )
                    _debug(
                        f"attempt={attempt + 1}/{max_attempts} result=fail auth_error={auth_error_text} "
                        f"connect_ms={connect_ms if connect_ms is not None else '-'} "
                        f"auth_ms={auth_ms if auth_ms is not None else '-'} "
                        f"enumerate_ms=- dump_ms=- total_ms={int((time.monotonic() - started) * 1000)}"
                    )
                    return _record(
                        is_zookeeper=True,
                        status="fail",
                        auth_required=auth_required_value,
                        provided_credentials_ok=provided_credentials_ok,
                        znode_count=None,
                        znodes=None,
                        znode_details=None,
                        znode_values=None,
                        znodes_truncated=False,
                        query_znode_value=None,
                        query_znode_dump=None,
                        query_znode_dump_error=None,
                        can_create_znode=None,
                        can_delete_znode=None,
                        znode_capability_error=None,
                        auth_inference_source=auth_inference_source,
                        auth_probe_trace=auth_probe_trace,
                        elapsed_ms=int((time.monotonic() - started) * 1000),
                        error=auth_error_text,
                        connect_ms=connect_ms,
                        auth_ms=auth_ms,
                        enumerate_ms=None,
                        dump_ms=None,
                        connect_error=connect_error_detail,
                        auth_error=auth_error_detail,
                        enum_error=enum_error_detail,
                        query_error=query_error_detail,
                        dump_error=dump_error_detail,
                        attempts=attempt + 1,
                        max_attempts=max_attempts,
                    )
                if auth_required_value is False:
                    invalid_provided_credentials = True
                else:
                    invalid_status = "auth_required" if auth_required_value is True else "fail"
                    query_error_detail = "NOAUTH"
                    _stage_trace(
                        _STAGE_AUTH_INFERENCE,
                        attempt=attempt + 1,
                        started_at=stage2_started,
                        result="auth_required" if invalid_status == "auth_required" else "fail",
                        error=auth_error_text or "authentication failed",
                    )
                    _debug(
                        f"attempt={attempt + 1}/{max_attempts} result={invalid_status} "
                        f"connect_ms={connect_ms if connect_ms is not None else '-'} "
                        f"auth_ms={auth_ms if auth_ms is not None else '-'} "
                        f"enumerate_ms=- dump_ms=- total_ms={int((time.monotonic() - started) * 1000)}"
                    )
                    return _record(
                        is_zookeeper=True,
                        status=invalid_status,
                        auth_required=auth_required_value,
                        provided_credentials_ok=provided_credentials_ok,
                        znode_count=None,
                        znodes=None,
                        znode_details=None,
                        znode_values=None,
                        znodes_truncated=False,
                        query_znode_value=None,
                        query_znode_dump=None,
                        query_znode_dump_error="Access Denied",
                        can_create_znode=None,
                        can_delete_znode=None,
                        znode_capability_error=None,
                        auth_inference_source=auth_inference_source,
                        auth_probe_trace=auth_probe_trace,
                        elapsed_ms=int((time.monotonic() - started) * 1000),
                        error=auth_error_text or "authentication failed",
                        connect_ms=connect_ms,
                        auth_ms=auth_ms,
                        enumerate_ms=None,
                        dump_ms=None,
                        connect_error=connect_error_detail,
                        auth_error=auth_error_detail,
                        enum_error=enum_error_detail,
                        query_error=query_error_detail,
                        dump_error=dump_error_detail,
                        attempts=attempt + 1,
                        max_attempts=max_attempts,
                    )

            if root_err == _ZK_ERR_NOAUTH:
                query_error_detail = "NOAUTH"
                _stage_trace(
                    _STAGE_AUTH_INFERENCE,
                    attempt=attempt + 1,
                    started_at=stage2_started,
                    result="auth_required",
                    error=auth_error,
                )
                _debug(
                    f"attempt={attempt + 1}/{max_attempts} result=auth_required "
                    f"connect_ms={connect_ms if connect_ms is not None else '-'} "
                    f"auth_ms={auth_ms if auth_ms is not None else '-'} "
                    f"enumerate_ms=- dump_ms=- total_ms={int((time.monotonic() - started) * 1000)}"
                )
                return _record(
                    is_zookeeper=True,
                    status="auth_required",
                    auth_required=True,
                    provided_credentials_ok=provided_credentials_ok,
                    znode_count=None,
                    znodes=None,
                    znode_details=None,
                    znode_values=None,
                    znodes_truncated=False,
                    query_znode_value=None,
                    query_znode_dump=None,
                    query_znode_dump_error="Access Denied",
                    can_create_znode=None,
                    can_delete_znode=None,
                    znode_capability_error=None,
                    auth_inference_source=auth_inference_source,
                    auth_probe_trace=auth_probe_trace,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                    error=auth_error,
                    connect_ms=connect_ms,
                    auth_ms=auth_ms,
                    enumerate_ms=None,
                    dump_ms=None,
                    connect_error=connect_error_detail,
                    auth_error=auth_error_detail,
                    enum_error=enum_error_detail,
                    query_error=query_error_detail,
                    dump_error=dump_error_detail,
                    attempts=attempt + 1,
                    max_attempts=max_attempts,
                    credential_verdict=credential_verdict,
                )

            if (
                root_err == _ZK_ERR_SESSION_CLOSED_REQUIRES_AUTH
                and inferred_auth_required is True
                and (not provided_credentials or credential_verdict == "unsupported_sasl")
            ):
                query_error_detail = _zk_error_name(root_err)
                last_query_error = query_error_detail
                _stage_trace(
                    _STAGE_AUTH_INFERENCE,
                    attempt=attempt + 1,
                    started_at=stage2_started,
                    result="auth_required",
                    error="authentication required by server policy",
                )
                _debug(
                    f"attempt={attempt + 1}/{max_attempts} result=auth_required root_err={query_error_detail} "
                    f"connect_ms={connect_ms if connect_ms is not None else '-'} "
                    f"auth_ms={auth_ms if auth_ms is not None else '-'} "
                    f"enumerate_ms=- dump_ms=- total_ms={int((time.monotonic() - started) * 1000)}"
                )
                record = _record(
                    is_zookeeper=True,
                    status="auth_required",
                    auth_required=True,
                    provided_credentials_ok=provided_credentials_ok,
                    znode_count=None,
                    znodes=None,
                    znode_details=None,
                    znode_values=None,
                    znodes_truncated=False,
                    query_znode_value=None,
                    query_znode_dump=None,
                    query_znode_dump_error="Access Denied",
                    can_create_znode=None,
                    can_delete_znode=None,
                    znode_capability_error=None,
                    auth_inference_source=auth_inference_source,
                    auth_probe_trace=auth_probe_trace,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                    error=auth_error if credential_verdict == "unsupported_sasl" else None,
                    connect_ms=connect_ms,
                    auth_ms=auth_ms,
                    enumerate_ms=None,
                    dump_ms=None,
                    connect_error=connect_error_detail,
                    auth_error=auth_error_detail,
                    enum_error=enum_error_detail,
                    query_error=query_error_detail,
                    dump_error=dump_error_detail,
                    attempts=attempt + 1,
                    max_attempts=max_attempts,
                    credential_verdict=credential_verdict,
                )
                if credential_verdict == "unsupported_sasl":
                    record.update(
                        {
                            "auth_mechanism": "sasl",
                            "verification_capability": "unsupported",
                        }
                    )
                return record

            if root_err != _ZK_ERR_OK:
                query_error_detail = _zk_error_name(root_err)
                _stage_trace(
                    _STAGE_AUTH_INFERENCE,
                    attempt=attempt + 1,
                    started_at=stage2_started,
                    result="fail",
                    error=f"root query failed: {_zk_error_name(root_err)}",
                )
                _debug(
                    f"attempt={attempt + 1}/{max_attempts} result=fail root_err={query_error_detail} "
                    f"connect_ms={connect_ms if connect_ms is not None else '-'} "
                    f"auth_ms={auth_ms if auth_ms is not None else '-'} "
                    f"enumerate_ms=- dump_ms=- total_ms={int((time.monotonic() - started) * 1000)}"
                )
                return _record(
                    is_zookeeper=True,
                    status="fail",
                    auth_required=inferred_auth_required,
                    provided_credentials_ok=provided_credentials_ok,
                    znode_count=None,
                    znodes=None,
                    znode_details=None,
                    znode_values=None,
                    znodes_truncated=False,
                    query_znode_value=None,
                    query_znode_dump=None,
                    query_znode_dump_error=None,
                    can_create_znode=None,
                    can_delete_znode=None,
                    znode_capability_error=None,
                    auth_inference_source=auth_inference_source,
                    auth_probe_trace=auth_probe_trace,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                    error=f"root query failed: {_zk_error_name(root_err)}",
                    connect_ms=connect_ms,
                    auth_ms=auth_ms,
                    enumerate_ms=None,
                    dump_ms=None,
                    connect_error=connect_error_detail,
                    auth_error=auth_error_detail,
                    enum_error=enum_error_detail,
                    query_error=query_error_detail,
                    dump_error=dump_error_detail,
                    attempts=attempt + 1,
                    max_attempts=max_attempts,
                    credential_verdict=credential_verdict,
                )

            stage2_result = "ok"
            if provided_credentials_ok is True:
                stage2_result = "valid_credentials"
            elif invalid_provided_credentials:
                stage2_result = "invalid_credentials_anonymous"
            elif inferred_auth_required is True:
                stage2_result = "auth_required"
            _stage_trace(
                _STAGE_AUTH_INFERENCE,
                attempt=attempt + 1,
                started_at=stage2_started,
                result=stage2_result,
                error=auth_error_detail,
            )

            requested_read_action = bool(show_znodes or dump or query_znode)
            if not run_deep_checks or not requested_read_action:
                detect_status = (
                    "valid_credentials"
                    if provided_credentials_ok
                    else "invalid_credentials_anonymous"
                    if invalid_provided_credentials
                    else "open_no_auth"
                )
                phase = "detect-only" if not run_deep_checks else "read-only-no-actions"
                _debug(
                    f"attempt={attempt + 1}/{max_attempts} {phase} result={detect_status} "
                    f"connect_ms={connect_ms if connect_ms is not None else '-'} "
                    f"auth_ms={auth_ms if auth_ms is not None else '-'} "
                    f"total_ms={int((time.monotonic() - started) * 1000)}"
                )
                return _record(
                    is_zookeeper=True,
                    status=detect_status,
                    auth_required=inferred_auth_required,
                    provided_credentials_ok=provided_credentials_ok,
                    znode_count=None,
                    znodes=None,
                    znode_details=None,
                    znode_values=None,
                    znodes_truncated=False,
                    query_znode_value=None,
                    query_znode_dump=None,
                    query_znode_dump_error=None,
                    can_create_znode=None,
                    can_delete_znode=None,
                    znode_capability_error=None,
                    auth_inference_source=auth_inference_source,
                    auth_probe_trace=auth_probe_trace,
                    elapsed_ms=int((time.monotonic() - started) * 1000),
                    error=last_error if not invalid_provided_credentials else (auth_error or "authentication failed"),
                    connect_ms=connect_ms,
                    auth_ms=auth_ms,
                    enumerate_ms=None,
                    dump_ms=None,
                    connect_error=connect_error_detail,
                    auth_error=auth_error_detail,
                    enum_error=enum_error_detail,
                    query_error=query_error_detail,
                    dump_error=dump_error_detail,
                    attempts=attempt + 1,
                    max_attempts=max_attempts,
                    credential_verdict=credential_verdict,
                )

            noauth_detail_text = "Access Denied"
            can_create_znode: bool | None = None
            can_delete_znode: bool | None = None
            znode_capability_error: str | None = None
            stage3_started = time.monotonic()
            # No write-probe flag exists.  Keep capability fields unknown and
            # make the public/monolithic facade just as read-only as the typed
            # lifecycle used by the CLI.
            _stage_trace(
                _STAGE_ACCESS_CAPABILITIES,
                attempt=attempt + 1,
                started_at=stage3_started,
                result="skip",
                error="read-only audit",
            )

            stage4_started = time.monotonic()
            collect_znode_paths = bool((show_znodes or dump) and not query_znode)
            enum_auth_username = normalized_username if provided_credentials_ok else None
            enum_auth_password = normalized_password if provided_credentials_ok else None

            progress_hook: Callable[[dict[str, Any]], None] | None = None
            if debug:

                def _progress(event: dict[str, Any]) -> None:
                    event_type = str(event.get("event") or "")
                    if event_type not in {"enumerate_progress", "enumerate_done"}:
                        return
                    total_count_event = int(event.get("total_count") or 0)
                    queued_event = int(event.get("queued") or 0)
                    listed_count_event = int(event.get("listed_count") or 0)
                    processed_parents_event = int(event.get("processed_parents") or 0)
                    interval_count_event = int(event.get("interval_count") or 0)
                    interval_processed_event = int(event.get("interval_processed") or 0)
                    interval_s_event = float(event.get("interval_s") or 0.0)
                    rate = interval_count_event / max(interval_s_event, 0.001)
                    eta = queued_event / rate if rate > 0 else None
                    process_rate = interval_processed_event / max(interval_s_event, 0.001)
                    process_eta = queued_event / process_rate if process_rate > 0 else None
                    eta_text = f"{eta:.1f}s" if eta is not None else "-"
                    process_eta_text = f"{process_eta:.1f}s" if process_eta is not None else "-"
                    window_text = f"{interval_s_event:.1f}s" if interval_s_event > 0 else "-"
                    if event_type == "enumerate_done":
                        elapsed_event = float(event.get("elapsed_s") or 0.0)
                        _debug(
                            f"enumerate done discovered={total_count_event} listed={listed_count_event} "
                            f"processed={processed_parents_event} queued={queued_event} elapsed={elapsed_event:.1f}s"
                        )
                        return
                    _debug(
                        f"enumerate progress discovered={total_count_event} listed={listed_count_event} "
                        f"processed={processed_parents_event} queued={queued_event} "
                        f"window={window_text} rate={rate:.1f}/s eta={eta_text} "
                        f"process_rate={process_rate:.1f}/s process_eta={process_eta_text}"
                    )

                progress_hook = _progress

            listed_znodes: list[str] = []
            total_count = 0
            truncated = False
            listed_meta: dict[str, dict[str, Any]] = {}
            enum_error: str | None = None
            if collect_znode_paths:
                enum_started = time.monotonic()
                try:
                    enum_kwargs: dict[str, Any] = {
                        "collect_paths": True,
                        "enum_workers": enum_workers,
                        "auth_username": enum_auth_username,
                        "auth_password": enum_auth_password,
                    }
                    if expose_transport:
                        enum_kwargs["transport_config"] = selected_transport_config
                    listed_znodes, total_count, truncated, listed_meta, enum_error = _enumerate_znodes(
                        client,
                        max_znodes,
                        progress_hook,
                        **enum_kwargs,
                    )
                except TypeError as exc:
                    if not is_signature_compat_typeerror(
                        exc,
                        expected_keywords={
                            "collect_paths",
                            "enum_workers",
                            "auth_username",
                            "auth_password",
                            "transport_config",
                        },
                    ):
                        raise
                    # Backward-safe for patched tests/helpers that may expose legacy signatures.
                    try:
                        listed_znodes, total_count, truncated, listed_meta, enum_error = _enumerate_znodes(
                            client,
                            max_znodes,
                            progress_hook,
                            collect_paths=True,
                        )
                    except TypeError as exc:
                        if not is_signature_compat_typeerror(exc, expected_keywords={"collect_paths"}):
                            raise
                        try:
                            listed_znodes, total_count, truncated, listed_meta, enum_error = _enumerate_znodes(
                                client,
                                max_znodes,
                                progress_hook,
                            )
                        except TypeError as exc:
                            if not is_signature_compat_typeerror(
                                exc, expected_keywords={"progress_hook"}, allow_positional_mismatch=True
                            ):
                                raise
                            listed_znodes, total_count, truncated, listed_meta, enum_error = _enumerate_znodes(
                                client,
                                max_znodes,
                            )
                enumerate_ms = int((time.monotonic() - enum_started) * 1000)
                last_enumerate_ms = enumerate_ms
            if enum_error:
                last_error = enum_error
                enum_error_detail = enum_error
                last_enum_error = enum_error_detail
            sorted_znodes: list[str]
            znode_details: list[dict[str, Any]] | None
            if collect_znode_paths:
                sorted_znodes = sorted(listed_znodes)
                znode_details = [_znode_detail_entry(path, listed_meta.get(path)) for path in sorted_znodes]
            else:
                sorted_znodes = []
                znode_details = None

            dump_started = time.monotonic() if (dump or query_znode) else None
            dump_error_codes: set[str] = set()

            znode_values: list[str] | None = None
            znode_dump_items: list[dict[str, Any]] | None = None
            if dump and not query_znode:
                znode_values = []
                znode_dump_items = []
                dump_paths = sorted_znodes[:dump_limit] if dump_limit is not None else sorted_znodes
                for path in dump_paths:
                    value_bytes, value_err, _value_stat = client.get_data(path)
                    if value_err == _ZK_ERR_OK:
                        formatted = _format_znode_data(value_bytes)
                        znode_values.append(f"{path}:{formatted}")
                        znode_dump_items.append({"path": path, "value": formatted})
                    elif value_err == _ZK_ERR_NOAUTH:
                        znode_values.append(f"{path}:<{noauth_detail_text}>")
                        dump_error_codes.add("NOAUTH")
                    elif value_err == _ZK_ERR_NONODE:
                        znode_values.append(f"{path}:<not found>")
                        dump_error_codes.add("NONODE")
                    else:
                        znode_values.append(f"{path}:<error:{_zk_error_name(value_err)}>")
                        dump_error_codes.add(_zk_error_name(value_err))

            query_znode_value: str | None = None
            query_znode_dump: str | None = None
            query_znode_dump_error: str | None = None
            if query_znode:
                q_children, q_err, q_stat = client.get_children2(query_znode)
                if q_err == _ZK_ERR_NONODE:
                    query_znode_value = f"{query_znode}:<not found>"
                    query_error_detail = "NONODE"
                    if dump:
                        query_znode_dump_error = "znode not found"
                        dump_error_codes.add("NONODE")
                elif q_err == _ZK_ERR_NOAUTH:
                    query_znode_value = f"{query_znode}:<{noauth_detail_text}>"
                    query_error_detail = "NOAUTH"
                    if dump:
                        query_znode_dump_error = noauth_detail_text
                        dump_error_codes.add("NOAUTH")
                elif q_err == _ZK_ERR_OK:
                    child_count = len(q_children or [])
                    data_length = int((q_stat or {}).get("data_length") or 0)
                    query_znode_value = f"{query_znode} (children:{child_count},bytes:{data_length})"
                    if dump:
                        value_bytes, value_err, _value_stat = client.get_data(query_znode)
                        if value_err == _ZK_ERR_OK:
                            query_znode_dump = _format_znode_data(value_bytes)
                        elif value_err == _ZK_ERR_NONODE:
                            query_znode_dump_error = "znode not found"
                            dump_error_codes.add("NONODE")
                        elif value_err == _ZK_ERR_NOAUTH:
                            query_znode_dump_error = noauth_detail_text
                            dump_error_codes.add("NOAUTH")
                        else:
                            query_znode_dump_error = _zk_error_name(value_err)
                            dump_error_codes.add(_zk_error_name(value_err))
                else:
                    query_znode_value = f"{query_znode}:<error:{_zk_error_name(q_err)}>"
                    query_error_detail = _zk_error_name(q_err)
                    if dump:
                        query_znode_dump_error = _zk_error_name(q_err)
                        dump_error_codes.add(_zk_error_name(q_err))

            if dump_started is not None:
                dump_ms = int((time.monotonic() - dump_started) * 1000)
                last_dump_ms = dump_ms
            if dump_error_codes:
                dump_error_detail = ",".join(sorted(dump_error_codes))
                last_dump_error = dump_error_detail
            if query_error_detail:
                last_query_error = query_error_detail

            if enum_error_detail and _is_retryable_stage_error(enum_error_detail) and attempt < max_attempts - 1:
                last_error = enum_error_detail
                _stage_trace(
                    _STAGE_DATA,
                    attempt=attempt + 1,
                    started_at=stage4_started,
                    result="retry",
                    error=enum_error_detail,
                )
                delay = _retry_delay(attempt)
                _debug_retry_decision(
                    _STAGE_DATA,
                    attempt=attempt + 1,
                    max_attempts=max_attempts,
                    delay_s=delay,
                    reason=enum_error_detail,
                )
                time.sleep(delay)
                continue

            stage4_result = "ok"
            stage4_error_value: str | None = None
            if enum_error_detail:
                stage4_result = "partial"
                stage4_error_value = enum_error_detail
            elif query_error_detail and query_error_detail not in {"NOAUTH", "NONODE"}:
                stage4_result = "partial"
                stage4_error_value = query_error_detail
            elif dump_error_detail and dump_error_detail not in {"NOAUTH", "NONODE"}:
                stage4_result = "partial"
                stage4_error_value = dump_error_detail
            _stage_trace(
                _STAGE_DATA,
                attempt=attempt + 1,
                started_at=stage4_started,
                result=stage4_result,
                error=stage4_error_value,
            )

            auth_required_value = inferred_auth_required

            elapsed_ms = int((time.monotonic() - started) * 1000)
            final_status = (
                "valid_credentials"
                if provided_credentials_ok
                else "invalid_credentials_anonymous"
                if invalid_provided_credentials
                else "open_no_auth"
            )
            _debug(
                f"attempt={attempt + 1}/{max_attempts} result={final_status} "
                f"connect_ms={connect_ms if connect_ms is not None else '-'} "
                f"auth_ms={auth_ms if auth_ms is not None else '-'} "
                f"enumerate_ms={enumerate_ms if enumerate_ms is not None else '-'} "
                f"dump_ms={dump_ms if dump_ms is not None else '-'} total_ms={elapsed_ms}"
            )
            return _record(
                is_zookeeper=True,
                status=final_status,
                auth_required=auth_required_value,
                provided_credentials_ok=provided_credentials_ok,
                znode_count=total_count if collect_znode_paths else None,
                znodes=sorted_znodes,
                znode_details=znode_details,
                znode_values=znode_values,
                znode_dump_items=znode_dump_items,
                znodes_truncated=truncated if collect_znode_paths else False,
                query_znode_value=query_znode_value,
                query_znode_dump=query_znode_dump,
                query_znode_dump_error=query_znode_dump_error,
                can_create_znode=can_create_znode,
                can_delete_znode=can_delete_znode,
                znode_capability_error=znode_capability_error,
                auth_inference_source=auth_inference_source,
                auth_probe_trace=auth_probe_trace,
                elapsed_ms=elapsed_ms,
                error=last_error if not invalid_provided_credentials else (auth_error or "authentication failed"),
                connect_ms=connect_ms,
                auth_ms=auth_ms,
                enumerate_ms=enumerate_ms,
                dump_ms=dump_ms,
                connect_error=connect_error_detail,
                auth_error=auth_error_detail,
                enum_error=enum_error_detail,
                query_error=query_error_detail,
                dump_error=dump_error_detail,
                attempts=attempt + 1,
                max_attempts=max_attempts,
                credential_verdict=credential_verdict,
            )
        except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
            last_error = _friendly_error_from_exception(exc)
            connect_error_detail = last_error
            last_connect_error = connect_error_detail
            last_connect_ms = connect_ms
            last_auth_ms = auth_ms
            last_enumerate_ms = enumerate_ms
            last_dump_ms = dump_ms
            max_attempts = base_attempts
            stage_result = "retry" if attempt < max_attempts - 1 else "fail"
            _stage_trace(
                _STAGE_DETECT_PROTOCOL,
                attempt=attempt + 1,
                started_at=stage1_started,
                result=stage_result,
                error=last_error,
            )
            if attempt >= max_attempts - 1:
                break
            delay = _retry_delay(attempt)
            _debug_retry_decision(
                _STAGE_DETECT_PROTOCOL,
                attempt=attempt + 1,
                max_attempts=max_attempts,
                delay_s=delay,
                reason=last_error,
            )
            time.sleep(delay)
        finally:
            for close_client in clients_to_close:
                close_client.close()

    _debug(f"final fail attempts={last_attempts}/{last_max_attempts} error={last_error or 'connection failed'}")
    return _record(
        is_zookeeper=False,
        status="fail",
        auth_required=None,
        provided_credentials_ok=None,
        znode_count=None,
        znodes=None,
        znode_details=None,
        znode_values=None,
        znodes_truncated=False,
        query_znode_value=None,
        query_znode_dump=None,
        query_znode_dump_error=None,
        can_create_znode=None,
        can_delete_znode=None,
        znode_capability_error=None,
        auth_inference_source="not_run",
        auth_probe_trace=[],
        elapsed_ms=None,
        error=last_error or "connection failed",
        connect_ms=last_connect_ms,
        auth_ms=last_auth_ms,
        enumerate_ms=last_enumerate_ms,
        dump_ms=last_dump_ms,
        connect_error=last_connect_error,
        auth_error=last_auth_error,
        enum_error=last_enum_error,
        query_error=last_query_error,
        dump_error=last_dump_error,
        attempts=last_attempts,
        max_attempts=last_max_attempts,
    )


def _zookeeper_lifecycle_key(ctx: Any) -> tuple[str | None, str | None, str]:
    credential = ctx.credential
    return credential.username, credential.password, str(credential.source or "provided")


def _zookeeper_lifecycle_client(
    ctx: Any,
    transport_config: ZkTransportConfig | None,
) -> _ZkClient:
    if transport_config is None:
        return _ZkClient(str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0)))
    return _ZkClient(
        str(ctx.host),
        int(ctx.port),
        float(getattr(ctx.args, "timeout", 5.0)),
        transport_config=transport_config,
    )


def _zookeeper_lifecycle_payload(
    ctx: Any,
    options: Mapping[str, Any],
    state: ZooKeeperLifecycleState,
    *,
    status: str,
    is_zookeeper: bool,
    provided_credentials_ok: bool | None = None,
    credential_verdict: str | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    credential = ctx.credential
    provided = credential.username is not None and credential.password is not None
    return {
        "timestamp": utc_now_iso(),
        "host": str(ctx.host),
        "port": int(ctx.port),
        "implementation": "zookeeper-compatible",
        "is_keeper": None,
        "version": None,
        "transport": state.selected_transport,
        "is_zookeeper": is_zookeeper,
        "status": status,
        "auth_required": state.auth_required,
        "provided_credentials": provided and credential.source != "default",
        "provided_username": credential.username,
        "provided_password": credential.password if provided and credential.source != "default" else None,
        "provided_credentials_ok": provided_credentials_ok,
        "credential_verdict": credential_verdict,
        "credential_verification_requested": state.credential_verification_status != "not_requested",
        "credential_verification_status": state.credential_verification_status,
        "credential_verification_path": state.credential_verification_path,
        "credential_verification_reason": state.credential_verification_reason,
        "defcreds_enabled": credential.source == "default",
        "show_znodes": bool(options["show_znodes"]),
        "dump": bool(options["dump"]),
        "dump_limit": options["dump_limit"],
        "query_znode": options["query_znode"],
        "max_znodes": int(options["max_znodes"]),
        "znode_count": None,
        "znodes": None,
        "znode_details": None,
        "znode_values": None,
        "znodes_truncated": False,
        "query_znode_value": None,
        "query_znode_dump": None,
        "query_znode_dump_error": None,
        "can_create_znode": None,
        "can_delete_znode": None,
        "znode_capability_error": None,
        "probe_write_requested": bool(options.get("probe_write", False)),
        "znode_capability_scope": "/" if bool(options.get("probe_write", False)) else None,
        "znode_capability_identity": None,
        "auth_inference_source": state.auth_inference_source,
        "auth_probe_trace": list(state.auth_probe_trace),
        "anonymous_auth_probe_results": _serialized_auth_probe_results(
            state.anonymous_auth_probe_results,
            state.anonymous_auth_probe_errors,
        ),
        "credential_auth_probe_results": {},
        "auth_mechanism": "digest",
        "verification_capability": state.credential_verification_status,
        "connect_ms": None,
        "auth_ms": None,
        "enumerate_ms": None,
        "dump_ms": None,
        "elapsed_ms": None,
        "connect_error": None,
        "auth_error": error if provided else None,
        "enum_error": None,
        "query_error": None,
        "dump_error": None,
        "attempts": 1,
        "max_attempts": max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1),
        "znode_count_unknown": False,
        "znode_count_attempt_timeouts": [],
        "znode_count_partial": False,
        "stage2_error": None,
        "stages": [],
        "stage_failed_at": None,
        "stage_durations_ms": {},
        "stage_attempts": {},
        "debug_events": [],
        "debug_events_streamed": False,
        "error": error,
    }


def _zookeeper_append_lifecycle_stage(
    payload: Mapping[str, Any],
    *,
    attempt: int,
    duration_ms: int,
    result: str,
    error: str | None,
    max_attempts: int,
) -> dict[str, Any]:
    """Append one detect trace while keeping all aggregate telemetry coherent."""

    record = dict(payload)
    raw_stages = record.get("stages")
    stages = [dict(item) for item in raw_stages if isinstance(item, dict)] if isinstance(raw_stages, list) else []
    stage_attempt = max(1, int(attempt))
    stage_duration = max(0, int(duration_ms))
    stage_error = str(error or "").strip() or None
    stages.append(
        {
            "stage_name": _STAGE_DETECT_PROTOCOL,
            "attempt": stage_attempt,
            "duration_ms": stage_duration,
            "result": str(result or "fail"),
            "error": stage_error,
        }
    )

    raw_durations = record.get("stage_durations_ms")
    durations = dict(raw_durations) if isinstance(raw_durations, dict) else {}
    durations[_STAGE_DETECT_PROTOCOL] = (
        max(
            0,
            int(durations.get(_STAGE_DETECT_PROTOCOL, 0) or 0),
        )
        + stage_duration
    )

    raw_attempts = record.get("stage_attempts")
    stage_attempts = dict(raw_attempts) if isinstance(raw_attempts, dict) else {}
    stage_attempts[_STAGE_DETECT_PROTOCOL] = max(
        int(stage_attempts.get(_STAGE_DETECT_PROTOCOL, 0) or 0),
        stage_attempt,
    )

    stage_failed_at = str(record.get("stage_failed_at") or "").strip() or None
    if stage_failed_at is None and result in {"fail", "timeout"}:
        stage_failed_at = _STAGE_DETECT_PROTOCOL
    record.update(
        {
            "attempts": max(int(record.get("attempts", 0) or 0), stage_attempt),
            "max_attempts": max(int(record.get("max_attempts", 0) or 0), max(1, int(max_attempts))),
            "stages": stages,
            "stage_failed_at": stage_failed_at,
            "stage_durations_ms": durations,
            "stage_attempts": stage_attempts,
        }
    )
    return record


def _zookeeper_update_lifecycle_payload(
    payload: dict[str, Any],
    update: Mapping[str, Any],
) -> None:
    """Refresh lifecycle fields without discarding traces owned by the runner."""

    preserved = {field: payload[field] for field in _LIFECYCLE_TELEMETRY_FIELDS if field in payload}
    payload.update(update)
    payload.update(preserved)


def detect_zookeeper(ctx: Any, options: Mapping[str, Any]) -> dict[str, Any]:
    return _run_detect_sync(_detect_zookeeper_detect_steps(ctx, options))


def _detect_zookeeper_detect_steps(ctx: Any, options: Mapping[str, Any]):
    """Open one anonymous session and classify ZooKeeper from the root query."""
    state = ctx.lifecycle_state
    if not isinstance(state, ZooKeeperLifecycleState):
        raise TypeError("zookeeper lifecycle state is unavailable")
    requested_transport = options.get("transport_config")
    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    last_error: str | None = None
    failed_attempts: list[tuple[int, int, str]] = []
    for attempt in range(attempts):
        attempt_started = time.monotonic()
        client = _zookeeper_lifecycle_client(
            ctx, requested_transport if isinstance(requested_transport, ZkTransportConfig) else None
        )
        try:
            connect_and_get_root = getattr(client, "connect_and_get_root", None)
            if callable(connect_and_get_root):
                root_children, root_err, _root_stat = yield _DetectCall(connect_and_get_root, (), {})
            else:
                yield _DetectCall(client.connect, (), {})
                root_children, root_err, _root_stat = yield _DetectCall(client.get_children2, ("/",), {})
            selected_transport = getattr(client, "selected_transport", None)
            if isinstance(requested_transport, ZkTransportConfig):
                selected_mode = (
                    selected_transport if selected_transport in {"plaintext", "tls"} else requested_transport.mode
                )
                selected_config = replace(requested_transport, mode=selected_mode)
            else:
                selected_mode = selected_transport if selected_transport in {"plaintext", "tls"} else "plaintext"
                selected_config = None
            if (
                root_err != _ZK_ERR_OK
                and _is_retryable_stage_error(_zk_error_name(root_err))
                and (attempt < attempts - 1)
            ):
                yield _DetectCall(client.close, (), {})
                yield _DetectCall(time.sleep, (_retry_delay(attempt),), {})
                continue
            if selected_config is not None:
                auth_required, source, trace = yield _DetectCall(
                    _infer_auth_required_from_anonymous_probes,
                    (
                        str(ctx.host),
                        int(ctx.port),
                        float(getattr(ctx.args, "timeout", 5.0)),
                        root_err,
                        options.get("query_znode"),
                    ),
                    {"transport_config": selected_config},
                )
            else:
                auth_required, source, trace = yield _DetectCall(
                    _infer_auth_required_from_anonymous_probes,
                    (
                        str(ctx.host),
                        int(ctx.port),
                        float(getattr(ctx.args, "timeout", 5.0)),
                        root_err,
                        options.get("query_znode"),
                    ),
                    {},
                )
            state.anonymous_client = client
            state.selected_transport_config = selected_config
            state.selected_transport = str(selected_mode)
            state.root_children = list(root_children or [])
            state.root_err = int(root_err)
            state.auth_required = auth_required
            state.auth_inference_source = source
            state.auth_probe_trace = list(trace)
            auth_requested = bool(
                getattr(ctx.args, "defcreds", False)
                or getattr(ctx.args, "username", None) is not None
                or getattr(ctx.args, "password", None) is not None
            )
            if auth_requested:
                probe_results, probe_errors = yield _DetectCall(
                    _collect_anonymous_verifier_probes,
                    (client, list(root_children or []), options.get("query_znode"), trace),
                    {"root_err": int(root_err)},
                )
                state.anonymous_auth_probe_results = probe_results
                state.anonymous_auth_probe_errors = probe_errors
                state.credential_verification_path = _protected_credential_verification_path(probe_results)
                if state.credential_verification_path is not None:
                    state.credential_verification_status = "available"
                    state.credential_verification_reason = None
                else:
                    state.credential_verification_status = "unavailable"
                    state.credential_verification_reason = "no protected znode found"
            else:
                state.anonymous_auth_probe_results = {"/": int(root_err)}
                state.anonymous_auth_probe_errors = {}
                state.credential_verification_path = None
                state.credential_verification_status = "not_requested"
                state.credential_verification_reason = None
            if root_err == _ZK_ERR_OK:
                status = "auth_required" if auth_required is True else "open_no_auth"
                error = None
            elif root_err in {_ZK_ERR_NOAUTH, _ZK_ERR_SESSION_CLOSED_REQUIRES_AUTH} and auth_required is True:
                status = "auth_required"
                error = None
            else:
                status = "fail"
                error = f"root query failed: {_zk_error_name(root_err)}"
            payload = _zookeeper_lifecycle_payload(ctx, options, state, status=status, is_zookeeper=True, error=error)
            payload["attempts"] = attempt + 1
            return payload
        except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
            last_error = _friendly_error_from_exception(exc)
            failed_attempts.append((attempt + 1, int((time.monotonic() - attempt_started) * 1000), last_error))
            yield _DetectCall(client.close, (), {})
            if attempt < attempts - 1:
                yield _DetectCall(time.sleep, (_retry_delay(attempt),), {})
    payload = _zookeeper_lifecycle_payload(
        ctx, options, state, status="fail", is_zookeeper=False, error=last_error or "connection failed"
    )
    payload["connect_error"] = last_error or "connection failed"
    for failed_attempt, duration_ms, attempt_error in failed_attempts:
        payload = _zookeeper_append_lifecycle_stage(
            payload,
            attempt=failed_attempt,
            duration_ms=duration_ms,
            result="retry" if failed_attempt < attempts else "fail",
            error=attempt_error,
            max_attempts=attempts,
        )
    return payload


def authenticate_zookeeper(ctx: Any, detect_record: Any, options: Mapping[str, Any]) -> dict[str, Any]:
    """Try one digest identity without replaying the anonymous root detect."""

    state = ctx.lifecycle_state
    if not isinstance(state, ZooKeeperLifecycleState):
        raise TypeError("zookeeper lifecycle state is unavailable")
    payload = dict(detect_record.to_dict() if hasattr(detect_record, "to_dict") else detect_record)
    credential = ctx.credential
    if credential.username is None and credential.password is None:
        return payload

    if state.credential_verification_status == "unavailable":
        _zookeeper_update_lifecycle_payload(
            payload,
            _zookeeper_lifecycle_payload(
                ctx,
                options,
                state,
                status="open_no_auth" if state.auth_required is False else "auth_required",
                is_zookeeper=True,
                provided_credentials_ok=None,
                credential_verdict="verification_unavailable",
                error=None,
            ),
        )
        return payload

    username = credential.username or ""
    password = credential.password or ""
    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    last_transient_error: str | None = None

    anonymous_probe_results = dict(state.anonymous_auth_probe_results)
    if not anonymous_probe_results and state.root_err is not None:
        anonymous_probe_results["/"] = int(state.root_err)

    sasl_required = (
        state.digest_auth_unsupported
        or state.root_err == _ZK_ERR_SESSION_CLOSED_REQUIRES_AUTH
        or _ZK_ERR_SESSION_CLOSED_REQUIRES_AUTH in anonymous_probe_results.values()
    )
    if sasl_required:
        state.digest_auth_unsupported = True

    # Replay every protected path, not only the first: distinct digest users
    # can have disjoint ACL rights. The public root is useful for diagnosis,
    # while other public paths add requests without proving authentication.
    probe_paths = tuple(
        path
        for path, code in anonymous_probe_results.items()
        if path == "/" or code in {_ZK_ERR_NOAUTH, _ZK_ERR_SESSION_CLOSED_REQUIRES_AUTH}
    )
    for attempt in range(attempts):
        client = _zookeeper_lifecycle_client(ctx, state.selected_transport_config)
        try:
            client.connect()
            auth_ok, auth_error = (
                client.auth_sasl_digest(username, password) if sasl_required else client.auth_digest(username, password)
            )
            authenticated_results: dict[str, int | None] = {}
            authenticated_errors: dict[str, str] = {}
            if auth_ok:
                authenticated_results, authenticated_errors = _collect_session_auth_probes(
                    client,
                    probe_paths,
                )
            if not sasl_required and (
                _is_sasl_required_error(auth_error)
                or (_ZK_ERR_SESSION_CLOSED_REQUIRES_AUTH in authenticated_results.values())
            ):
                client.close()
                sasl_required = True
                state.digest_auth_unsupported = True
                # The digest attempt consumed this session. Try SASL once on
                # a fresh connection even when --retries was left at zero.
                return authenticate_zookeeper(ctx, detect_record, options)
            authenticated_root_err = authenticated_results.get("/")

            transient_error: str | None = None
            if not auth_ok and _is_retryable_stage_error(auth_error):
                transient_error = str(auth_error or "authentication probe failed")
            elif auth_ok:
                for path, code in authenticated_results.items():
                    if code is None and path in authenticated_errors:
                        transient_error = f"{path}: {authenticated_errors[path]}"
                        break
                    if code is not None and _is_retryable_stage_error(_zk_error_name(code)):
                        transient_error = f"{path}: {_zk_error_name(code)}"
                        break
            if transient_error is not None:
                last_transient_error = transient_error
                client.close()
                if attempt < attempts - 1:
                    time.sleep(_retry_delay(attempt))
                    continue
                break

            provided_ok: bool | None
            credential_verdict: str
            result_error: str | None = None
            if auth_ok:
                probe_verdict = _credential_probe_verdict(
                    anonymous_probe_results,
                    authenticated_results,
                )
            else:
                sasl_rejected = sasl_required and str(auth_error or "").startswith("authentication failed:")
                probe_verdict = (
                    "rejected"
                    if sasl_rejected or (not sasl_required and _is_explicit_digest_rejection(auth_error))
                    else "unverified"
                )
            if auth_ok and probe_verdict == "valid":
                provided_ok = True
                credential_verdict = "valid"
                credential_key = _zookeeper_lifecycle_key(ctx)
                previous = state.credential_clients.get(credential_key)
                if previous is not None:
                    state.credential_clients[credential_key] = client
                    if previous is not client:
                        previous.close()
                elif not state.credential_clients:
                    # Exhaustive --defcreds may verify many identities.  The
                    # runtime deliberately selects the first accepted one for
                    # data collection, so retaining later sessions only leaks
                    # one file descriptor per successful candidate.
                    state.credential_clients[credential_key] = client
                else:
                    client.close()
                status = "weak_default_creds" if credential.source == "default" else "valid_credentials"
            elif auth_ok and probe_verdict == "unverified_anonymous":
                provided_ok = None
                credential_verdict = "unverified_anonymous"
                status = "open_no_auth" if state.auth_required is False else "auth_required"
                client.close()
            elif probe_verdict == "rejected":
                provided_ok = False
                credential_verdict = "rejected"
                status = "invalid_credentials_anonymous" if state.auth_required is False else "auth_required"
                result_error = (
                    None if status == "invalid_credentials_anonymous" else auth_error or "authentication failed"
                )
                client.close()
            else:
                provided_ok = None
                credential_verdict = "unverified"
                status = "open_no_auth" if state.auth_required is False else "auth_required"
                result_error = (
                    f"root query failed: {_zk_error_name(authenticated_root_err)}"
                    if authenticated_root_err is not None
                    else auth_error or "authentication could not be verified"
                )
                client.close()

            _zookeeper_update_lifecycle_payload(
                payload,
                _zookeeper_lifecycle_payload(
                    ctx,
                    options,
                    state,
                    status=status,
                    is_zookeeper=True,
                    provided_credentials_ok=provided_ok,
                    credential_verdict=credential_verdict,
                    error=result_error,
                ),
            )
            payload.update(
                {
                    "credential_auth_probe_results": _serialized_auth_probe_results(
                        authenticated_results,
                        authenticated_errors,
                    ),
                    "auth_mechanism": "sasl" if sasl_required else "digest",
                    "verification_capability": "available",
                }
            )
            return payload
        except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
            client.close()
            last_transient_error = _friendly_error_from_exception(exc)
            if attempt < attempts - 1:
                time.sleep(_retry_delay(attempt))
                continue
            break

    _zookeeper_update_lifecycle_payload(
        payload,
        _zookeeper_lifecycle_payload(
            ctx,
            options,
            state,
            status="open_no_auth" if state.auth_required is False else "fail",
            is_zookeeper=True,
            provided_credentials_ok=None,
            credential_verdict="unverified",
            error=last_transient_error or "authentication could not be verified",
        ),
    )
    return payload


def _reopen_zookeeper_lifecycle_client(
    ctx: Any,
    state: ZooKeeperLifecycleState,
    *,
    authenticated: bool,
) -> _ZkClient:
    """Replace an operational session without replaying anonymous detection."""

    key = _zookeeper_lifecycle_key(ctx)
    previous = state.credential_clients.get(key) if authenticated else state.anonymous_client
    client = _zookeeper_lifecycle_client(ctx, state.selected_transport_config)
    try:
        client.connect()
        if authenticated:
            credential = ctx.credential
            auth_ok, auth_error = (
                client.auth_sasl_digest(credential.username or "", credential.password or "")
                if state.digest_auth_unsupported
                else client.auth_digest(credential.username or "", credential.password or "")
            )
            if not auth_ok:
                raise ConnectionError(auth_error or "authentication failed while reopening session")
    except (TimeoutError, ConnectionError, OSError, ValueError):
        client.close()
        raise
    if authenticated:
        state.credential_clients[key] = client
    else:
        state.anonymous_client = client
    if previous is not None and previous is not client:
        previous.close()
    return client


def probe_zookeeper_capabilities(ctx: Any, record: Any, options: Mapping[str, Any]) -> dict[str, Any]:
    """Run the explicitly requested root-scoped ephemeral write probe."""

    state = ctx.lifecycle_state
    if not isinstance(state, ZooKeeperLifecycleState):
        raise TypeError("zookeeper lifecycle state is unavailable")
    payload = dict(record.to_dict() if hasattr(record, "to_dict") else record)
    requested = bool(options.get("probe_write", False))
    payload.update(
        {
            "probe_write_requested": requested,
            "znode_capability_scope": "/" if requested else None,
            "znode_capability_identity": None,
            "can_create_znode": None,
            "can_delete_znode": None,
            "znode_capability_error": None,
        }
    )
    if not requested:
        return payload

    status = str(payload.get("status") or "")
    credential = ctx.credential
    authenticated = status in {"valid_credentials", "weak_default_creds"}
    anonymous = status in {"open_no_auth", "invalid_credentials_anonymous"}
    if not authenticated and not anonymous:
        payload["znode_capability_error"] = "no verified identity available"
        return payload

    identity = credential.username if authenticated else "anonymous"
    payload["znode_capability_identity"] = identity or "authenticated"
    client = _zookeeper_lifecycle_client(ctx, state.selected_transport_config)
    try:
        client.connect()
        if authenticated:
            auth_ok, auth_error = (
                client.auth_sasl_digest(credential.username or "", credential.password or "")
                if state.digest_auth_unsupported
                else client.auth_digest(credential.username or "", credential.password or "")
            )
            if not auth_ok:
                raise ConnectionError(auth_error or "authentication failed during write probe")
        create_ok, delete_ok, capability_error = _probe_znode_create_delete(
            client,
            str(ctx.host),
            int(ctx.port),
        )
        payload.update(
            {
                "can_create_znode": create_ok,
                "can_delete_znode": delete_ok,
                "znode_capability_error": capability_error,
            }
        )
    except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
        payload["znode_capability_error"] = _friendly_error_from_exception(exc)
    finally:
        # The probe node is ephemeral. Closing this dedicated session is the
        # final cleanup boundary even when the explicit delete was denied or
        # its response was lost.
        client.close()
    return payload


def _refresh_zookeeper_lifecycle_client(
    ctx: Any,
    state: ZooKeeperLifecycleState,
    *,
    authenticated: bool,
) -> tuple[_ZkClient | None, str | None]:
    """Open a fresh selected-identity session with the configured retry budget."""

    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    last_error: str | None = None
    for attempt in range(attempts):
        try:
            return (
                _reopen_zookeeper_lifecycle_client(
                    ctx,
                    state,
                    authenticated=authenticated,
                ),
                None,
            )
        except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
            last_error = _friendly_error_from_exception(exc)
            if attempt < attempts - 1:
                time.sleep(_retry_delay(attempt))
    return None, last_error or "failed to refresh ZooKeeper session"


def _is_retryable_zookeeper_read_error(value: Any) -> bool:
    """Return whether a read can be safely replayed on a fresh session."""

    if _is_retryable_stage_error(value):
        return True
    text = str(value or "").strip().lower()
    return any(
        marker in text
        for marker in (
            "connection reset",
            "reset by peer",
            "connection aborted",
            "broken pipe",
            "sessionexpired",
            "sessionmoved",
            "closing",
        )
    )


def _read_zookeeper_lifecycle_with_retry(
    ctx: Any,
    state: ZooKeeperLifecycleState,
    client: _ZkClient,
    *,
    authenticated: bool,
    operation: str,
    path: str,
    max_data_bytes: int | None = None,
) -> tuple[_ZkClient, tuple[Any, int, Any] | None, str | None, int]:
    """Replay one idempotent read on a fresh selected-identity session."""

    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    current_client = client
    last_error: str | None = None

    if operation not in {"children", "data"}:
        raise ValueError(f"unsupported ZooKeeper read operation: {operation}")

    for attempt in range(attempts):
        if attempt > 0:
            try:
                current_client = _reopen_zookeeper_lifecycle_client(
                    ctx,
                    state,
                    authenticated=authenticated,
                )
            except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
                last_error = _friendly_error_from_exception(exc)
                if attempt < attempts - 1 and _is_retryable_zookeeper_read_error(last_error):
                    time.sleep(_retry_delay(attempt))
                    continue
                return current_client, None, last_error, attempt + 1

        result: tuple[Any, int, Any]
        try:
            if operation == "children":
                result = current_client.get_children2(path)
            elif max_data_bytes is not None and callable(getattr(current_client, "get_data_limited", None)):
                result = current_client.get_data_limited(path, max_data_bytes)
            else:
                result = current_client.get_data(path)
        except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
            last_error = _friendly_error_from_exception(exc)
            retryable = _is_retryable_zookeeper_read_error(last_error)
        else:
            error_name = _zk_error_name(int(result[1]))
            retryable = _is_retryable_zookeeper_read_error(error_name)
            if not retryable or attempt >= attempts - 1:
                return current_client, result, None, attempt + 1
            last_error = error_name

        if not retryable or attempt >= attempts - 1:
            return current_client, None, last_error, attempt + 1

        emitter = getattr(ctx, "debug_emit", None)
        if callable(emitter):
            emitter(
                f"{ctx.host}:{ctx.port} data retry operation={operation} path={path} "
                f"attempt={attempt + 1}/{attempts} reason={last_error or '-'}"
            )
        time.sleep(_retry_delay(attempt))

    return current_client, None, last_error or "ZooKeeper read failed", attempts


def _enumerate_zookeeper_lifecycle(
    ctx: Any,
    options: Mapping[str, Any],
    state: ZooKeeperLifecycleState,
    client: _ZkClient,
    *,
    authenticated: bool,
    collect_paths: bool,
    progress_hook: Callable[[dict[str, Any]], None] | None,
    deadline: float | None = None,
    byte_budget: list[int] | None = None,
) -> tuple[list[str], int, bool, dict[str, dict[str, Any]], str | None]:
    credential = ctx.credential
    enum_kwargs: dict[str, Any] = {
        "collect_paths": collect_paths,
        "enum_workers": int(options.get("enum_workers", 3) or 3),
        "auth_username": credential.username if authenticated else None,
        "auth_password": credential.password if authenticated else None,
        "auth_mechanism": "sasl" if authenticated and state.digest_auth_unsupported else "digest",
    }
    nested_scheduler = getattr(ctx, "nested_scheduler", None)
    if nested_scheduler is not None:
        enum_kwargs["nested_scheduler"] = nested_scheduler
    if state.selected_transport_config is not None:
        enum_kwargs["transport_config"] = state.selected_transport_config
    if deadline is not None:
        enum_kwargs["deadline"] = deadline
    if byte_budget is not None:
        enum_kwargs["byte_budget"] = byte_budget
    try:
        return _enumerate_znodes(
            client,
            int(options["max_znodes"]),
            progress_hook,
            **enum_kwargs,
        )
    except TypeError as exc:
        if not is_signature_compat_typeerror(
            exc,
            expected_keywords={
                "collect_paths",
                "enum_workers",
                "auth_username",
                "auth_password",
                "auth_mechanism",
                "transport_config",
                "nested_scheduler",
                "deadline",
                "byte_budget",
            },
        ):
            raise
        try:
            return _enumerate_znodes(
                client,
                int(options["max_znodes"]),
                progress_hook,
                collect_paths=collect_paths,
            )
        except TypeError as legacy_exc:
            if not is_signature_compat_typeerror(
                legacy_exc,
                expected_keywords={"collect_paths"},
            ):
                raise
            return _enumerate_znodes(
                client,
                int(options["max_znodes"]),
                progress_hook,
            )


def collect_zookeeper_data(ctx: Any, record: Any, options: Mapping[str, Any]) -> dict[str, Any]:
    """Run only explicitly requested, read-only znode work."""

    state = ctx.lifecycle_state
    if not isinstance(state, ZooKeeperLifecycleState):
        raise TypeError("zookeeper lifecycle state is unavailable")
    payload = dict(record.to_dict() if hasattr(record, "to_dict") else record)
    payload.setdefault("can_create_znode", None)
    payload.setdefault("can_delete_znode", None)
    payload.setdefault("znode_capability_error", None)
    payload.setdefault("probe_write_requested", bool(options.get("probe_write", False)))
    payload.setdefault("znode_capability_scope", "/" if bool(options.get("probe_write", False)) else None)
    payload.setdefault("znode_capability_identity", None)
    status = str(payload.get("status") or "")
    client = state.credential_clients.get(_zookeeper_lifecycle_key(ctx))
    authenticated = client is not None and status in {"valid_credentials", "weak_default_creds"}
    if client is None:
        client = state.anonymous_client
    if client is None:
        return payload

    started = time.monotonic()
    target_started = getattr(ctx, "discovery_started_at", None)
    discover_seconds = float(getattr(ctx.args, "discover_time", None) or DEFAULT_DISCOVER_TIME)
    discover_deadline = (
        (target_started if target_started is not None else started) + discover_seconds
        if bool(getattr(ctx.args, "discover", False))
        else None
    )
    remaining_data_bytes = (
        int(getattr(ctx.args, "discover_max_bytes", None) or DEFAULT_DISCOVER_MAX_BYTES)
        if bool(getattr(ctx.args, "discover", False))
        else None
    )
    remaining_data_budget = [remaining_data_bytes] if remaining_data_bytes is not None else None
    show_znodes = bool(options["show_znodes"])
    dump = bool(options["dump"])
    query_znode = options.get("query_znode")
    # A direct --znode lookup always scopes data access to that one path, even
    # if legacy callers also pass tree-oriented show/dump options.
    collect_paths = bool((show_znodes or dump) and not query_znode)
    if not collect_paths and not query_znode:
        payload.update(
            {
                "timestamp": utc_now_iso(),
                "znode_count": None,
                "znodes": None,
                "znode_details": None,
                "znode_values": None,
                "znodes_truncated": False,
                "znode_count_partial": False,
                "enumerate_ms": None,
                "dump_ms": None,
                "elapsed_ms": 0,
            }
        )
        return payload

    # Detection, fingerprinting and exhaustive credential checks can outlive
    # the short negotiated ZooKeeper session. Re-establish exactly the
    # selected identity before every requested read phase.
    refreshed_client, reopen_error = _refresh_zookeeper_lifecycle_client(
        ctx,
        state,
        authenticated=authenticated,
    )
    if refreshed_client is not None:
        client = refreshed_client
    refresh_action_error = f"session refresh failed: {reopen_error}" if reopen_error else None

    if bool(getattr(ctx.args, "discover", False)):
        from ...storage_discovery import DiscoveryCollector
        from .discovery import discover_znodes

        if reopen_error is None:
            payload["timestamp"] = utc_now_iso()
            return discover_znodes(ctx, payload, client, options)
        collector = DiscoveryCollector(str(payload.get("module") or "zookeeper"), ctx, payload)
        collector.partial("session", refresh_action_error or "refresh_failed")
        payload["content_discovery"] = collector.result()
        payload["stage2_error"] = refresh_action_error
        return payload

    progress_hook: Callable[[dict[str, Any]], None] | None = None
    if callable(ctx.debug_emit):

        def _progress(event: dict[str, Any]) -> None:
            event_type = str(event.get("event") or "")
            if event_type == "enumerate_progress":
                ctx.debug_emit(
                    f"{ctx.host}:{ctx.port} enumerate progress "
                    f"discovered={int(event.get('total_count') or 0)} "
                    f"listed={int(event.get('listed_count') or 0)} "
                    f"processed={int(event.get('processed_parents') or 0)} "
                    f"queued={int(event.get('queued') or 0)}"
                )
            elif event_type == "enumerate_done":
                ctx.debug_emit(
                    f"{ctx.host}:{ctx.port} enumerate done "
                    f"discovered={int(event.get('total_count') or 0)} "
                    f"listed={int(event.get('listed_count') or 0)} "
                    f"processed={int(event.get('processed_parents') or 0)} "
                    f"queued={int(event.get('queued') or 0)} "
                    f"elapsed={float(event.get('elapsed_s') or 0.0):.1f}s"
                )

        progress_hook = _progress

    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    listed: list[str] = []
    total_count = 0
    truncated = False
    listed_meta: dict[str, dict[str, Any]] = {}
    enum_error: str | None = refresh_action_error if collect_paths else None
    enumerate_ms = 0
    attempts_done = 0
    enumeration_attempted = False
    if collect_paths and reopen_error is None:
        for attempt in range(attempts):
            if discover_deadline is not None and time.monotonic() >= discover_deadline:
                enum_error = "discover_time"
                truncated = True
                break
            attempts_done = attempt + 1
            if attempt > 0:
                try:
                    client = _reopen_zookeeper_lifecycle_client(
                        ctx,
                        state,
                        authenticated=authenticated,
                    )
                    reopen_error = None
                except (TimeoutError, ConnectionError, OSError, ValueError) as exc:
                    reopen_error = _friendly_error_from_exception(exc)
                    if attempt < attempts - 1:
                        time.sleep(_retry_delay(attempt))
                        continue
                    enum_error = f"session refresh failed: {reopen_error}"
                    refresh_action_error = enum_error
                    break

            enum_started = time.monotonic()
            enumeration_attempted = True
            try:
                listed, total_count, truncated, listed_meta, enum_error = _enumerate_zookeeper_lifecycle(
                    ctx,
                    options,
                    state,
                    client,
                    authenticated=authenticated,
                    collect_paths=True,
                    progress_hook=progress_hook,
                    deadline=discover_deadline,
                    byte_budget=remaining_data_budget,
                )
            finally:
                enumerate_ms += int((time.monotonic() - enum_started) * 1000)
            if enum_error and _is_retryable_stage_error(enum_error) and attempt < attempts - 1:
                time.sleep(_retry_delay(attempt))
                continue
            break
    else:
        attempts_done = 1

    if remaining_data_budget is not None:
        remaining_data_bytes = remaining_data_budget[0]

    sorted_znodes = sorted(listed) if collect_paths else []
    znode_details = (
        [_znode_detail_entry(path, listed_meta.get(path)) for path in sorted_znodes] if collect_paths else None
    )
    noauth_partial = any(
        str(meta.get("error") or "") == "Access Denied" for meta in listed_meta.values() if isinstance(meta, dict)
    )

    noauth_text = "Access Denied"
    dump_started = time.monotonic() if (dump or query_znode) else None
    dump_errors: set[str] = set()
    if enum_error in {"discover_max_bytes", "discover_time"}:
        dump_errors.add(enum_error)
    znode_values: list[str] | None = None
    znode_dump_items: list[dict[str, Any]] | None = None
    if dump and not query_znode and enum_error in {"discover_max_bytes", "discover_time"}:
        znode_values = []
        znode_dump_items = []
    if (
        dump
        and collect_paths
        and reopen_error is None
        and enum_error not in {"discover_max_bytes", "discover_time"}
        and (remaining_data_bytes is None or remaining_data_bytes > 0)
        and not (discover_deadline is not None and time.monotonic() >= discover_deadline)
    ):
        refreshed_client, dump_reopen_error = _refresh_zookeeper_lifecycle_client(
            ctx,
            state,
            authenticated=authenticated,
        )
        if refreshed_client is not None:
            client = refreshed_client
        elif dump_reopen_error:
            reopen_error = dump_reopen_error
            refresh_action_error = f"session refresh failed: {dump_reopen_error}"
            dump_errors.add(refresh_action_error)
    elif dump and discover_deadline is not None and time.monotonic() >= discover_deadline:
        dump_errors.add("discover_time")
    elif dump and collect_paths and refresh_action_error:
        dump_errors.add(refresh_action_error)
    if dump and not query_znode and reopen_error is None and enum_error not in {"discover_max_bytes", "discover_time"}:
        znode_values = []
        znode_dump_items = []
        dump_limit = options.get("dump_limit")
        dump_paths = sorted_znodes[: int(dump_limit)] if isinstance(dump_limit, int) else sorted_znodes
        for path in dump_paths:
            if remaining_data_bytes is not None and remaining_data_bytes <= 0:
                dump_errors.add("discover_max_bytes")
                break
            if discover_deadline is not None and time.monotonic() >= discover_deadline:
                dump_errors.add("discover_time")
                break
            client, read_result, read_error, read_attempts = _read_zookeeper_lifecycle_with_retry(
                ctx,
                state,
                client,
                authenticated=authenticated,
                operation="data",
                path=path,
                max_data_bytes=remaining_data_bytes,
            )
            attempts_done = max(attempts_done, read_attempts)
            if read_result is None:
                error_text = str(read_error or "ZooKeeper read failed")
                znode_values.append(f"{path}:<error:{error_text}>")
                dump_errors.add(error_text)
                if "discovery byte budget" in error_text:
                    break
                continue
            value, value_err, _stat = read_result
            if value_err == _ZK_ERR_OK:
                formatted = _format_znode_data(value)
                znode_values.append(f"{path}:{formatted}")
                znode_dump_items.append({"path": path, "value": formatted})
            elif value_err == _ZK_ERR_NOAUTH:
                znode_values.append(f"{path}:<{noauth_text}>")
                dump_errors.add("NOAUTH")
            elif value_err == _ZK_ERR_NONODE:
                znode_values.append(f"{path}:<not found>")
                dump_errors.add("NONODE")
            else:
                error_name = _zk_error_name(value_err)
                znode_values.append(f"{path}:<error:{error_name}>")
                dump_errors.add(error_name)

    query_value: str | None = None
    query_dump: str | None = None
    query_dump_error: str | None = None
    query_error: str | None = None
    if query_znode and reopen_error is not None:
        query_error = refresh_action_error or f"session refresh failed: {reopen_error}"
        query_value = f"{query_znode}:<error:{query_error}>"
        if dump:
            query_dump_error = query_error
            dump_errors.add(query_error)
    if query_znode and reopen_error is None and discover_deadline is not None and time.monotonic() >= discover_deadline:
        query_error = "discover_time"
        if dump:
            query_dump_error = "discover_time"
            dump_errors.add("discover_time")
    if query_znode and reopen_error is None and query_error is None:
        client, query_result, query_read_error, query_attempts = _read_zookeeper_lifecycle_with_retry(
            ctx,
            state,
            client,
            authenticated=authenticated,
            operation="children",
            path=str(query_znode),
        )
        attempts_done = max(attempts_done, query_attempts)
        if query_result is None:
            query_error = str(query_read_error or "ZooKeeper read failed")
            query_value = f"{query_znode}:<error:{query_error}>"
            if dump:
                query_dump_error = query_error
                dump_errors.add(query_error)
        else:
            children, query_err, query_stat = query_result
            if query_err == _ZK_ERR_OK:
                query_value = (
                    f"{query_znode} (children:{len(children or [])},"
                    f"bytes:{int((query_stat or {}).get('data_length') or 0)})"
                )
                if dump:
                    if remaining_data_bytes is not None and remaining_data_bytes <= 0:
                        query_dump_error = "discover_max_bytes"
                        dump_errors.add(query_dump_error)
                    else:
                        client, data_result, data_read_error, data_attempts = _read_zookeeper_lifecycle_with_retry(
                            ctx,
                            state,
                            client,
                            authenticated=authenticated,
                            operation="data",
                            path=str(query_znode),
                            max_data_bytes=remaining_data_bytes,
                        )
                        attempts_done = max(attempts_done, data_attempts)
                        if data_result is None:
                            query_dump_error = str(data_read_error or "ZooKeeper read failed")
                            dump_errors.add(query_dump_error)
                        else:
                            value, value_err, _stat = data_result
                            if value_err == _ZK_ERR_OK:
                                query_dump = _format_znode_data(value)
                            elif value_err == _ZK_ERR_NOAUTH:
                                query_dump_error = noauth_text
                                dump_errors.add("NOAUTH")
                            elif value_err == _ZK_ERR_NONODE:
                                query_dump_error = "znode not found"
                                dump_errors.add("NONODE")
                            else:
                                query_dump_error = _zk_error_name(value_err)
                                dump_errors.add(query_dump_error)
            elif query_err == _ZK_ERR_NOAUTH:
                query_value = f"{query_znode}:<{noauth_text}>"
                query_error = "NOAUTH"
                if dump:
                    query_dump_error = noauth_text
                    dump_errors.add("NOAUTH")
            elif query_err == _ZK_ERR_NONODE:
                query_value = f"{query_znode}:<not found>"
                query_error = "NONODE"
                if dump:
                    query_dump_error = "znode not found"
                    dump_errors.add("NONODE")
            else:
                query_error = _zk_error_name(query_err)
                query_value = f"{query_znode}:<error:{query_error}>"
                if dump:
                    query_dump_error = query_error
                    dump_errors.add(query_error)

    dump_ms = int((time.monotonic() - dump_started) * 1000) if dump_started is not None else None
    refresh_blocked_enumeration = bool(collect_paths and not enumeration_attempted and refresh_action_error)
    coverage_partial = bool(truncated or noauth_partial or enum_error or refresh_blocked_enumeration)
    expected_budget_stop = bool(getattr(ctx.args, "discover", False)) and enum_error in {
        "discover_max_bytes",
        "discover_time",
    }
    errors: list[str] = []
    for item in (payload.get("error"), refresh_action_error, None if expected_budget_stop else enum_error):
        clean = str(item or "").strip()
        if clean and clean not in errors:
            errors.append(clean)
    prior_stage_attempts_raw = payload.get("stage_attempts")
    prior_stage_attempts: dict[str, Any] = (
        dict(prior_stage_attempts_raw) if isinstance(prior_stage_attempts_raw, dict) else {}
    )
    payload.update(
        {
            "timestamp": utc_now_iso(),
            "show_znodes": show_znodes,
            "dump": dump,
            "dump_limit": options.get("dump_limit"),
            "query_znode": query_znode,
            "max_znodes": int(options["max_znodes"]),
            "znode_count": None if refresh_blocked_enumeration else total_count if collect_paths else None,
            "znodes": sorted_znodes,
            "znode_details": znode_details,
            "znode_values": znode_values,
            "znode_dump_items": znode_dump_items,
            "znodes_truncated": bool(truncated or noauth_partial or refresh_blocked_enumeration),
            "query_znode_value": query_value,
            "query_znode_dump": query_dump,
            "query_znode_dump_error": query_dump_error,
            "enumerate_ms": enumerate_ms if collect_paths else None,
            "dump_ms": dump_ms,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "connect_error": reopen_error,
            "enum_error": enum_error,
            "query_error": query_error,
            "dump_error": ",".join(sorted(dump_errors)) if dump_errors else None,
            "znode_count_partial": coverage_partial,
            "znode_count_unknown": coverage_partial,
            "znode_truncated_reason": (
                "session_refresh"
                if refresh_blocked_enumeration
                else "max_znodes"
                if truncated and not enum_error
                else "noauth"
                if noauth_partial and not enum_error
                else None
            ),
            "stage2_error": refresh_action_error
            or (None if expected_budget_stop else enum_error)
            or payload.get("stage2_error"),
            "attempts": attempts_done,
            "max_attempts": attempts,
            "stage_attempts": {
                **prior_stage_attempts,
                "access_capabilities": 0,
                "data": attempts_done,
            },
            "error": "; ".join(errors) if errors else None,
        }
    )
    return payload


def _nxc_prefix(record: dict[str, Any]) -> str:
    host = _clip(str(record.get("host") or "-"), 64)
    port = str(record.get("port") or "-")
    module = str(record.get("module") or "").strip().lower()
    if module == "keeper":
        tag = "KEEPER"
    elif module == "zookeeper":
        tag = "ZOOKEEPER"
    else:
        tag = "KEEPER" if record.get("is_keeper") is True else "ZOOKEEPER"
    return f"{tag:<12}\t{host}\t{port}\t"


def _record_service(record: dict[str, Any]) -> str:
    return str(record.get("service") or "zookeeper")


def _zookeeper_implementation(record: Mapping[str, Any]) -> str:
    implementation = str(record.get("implementation") or record.get("service") or "").strip().lower()
    keeper_match = record.get("is_keeper")
    if keeper_match is True or implementation in {"clickhouse-keeper", "clickhouse keeper", "keeper"}:
        return "clickhouse-keeper"
    if keeper_match is False or implementation in {"apache-zookeeper", "apache zookeeper"}:
        return "apache-zookeeper"
    return "zookeeper-compatible"


def _zookeeper_implementation_label(record: Mapping[str, Any]) -> str:
    implementation = _zookeeper_implementation(record)
    if implementation == "clickhouse-keeper":
        return "ClickHouse Keeper"
    if implementation == "apache-zookeeper":
        return "Apache ZooKeeper"
    return "ZooKeeper-compatible"


def _with_optional_znodes(record: dict[str, Any], message: str) -> str:
    if (
        record.get("znode_count") is None
        and not record.get("znode_count_unknown")
        and not record.get("znode_count_partial")
    ):
        return message
    state = "partial" if bool(record.get("znode_count_partial")) else None
    if bool(record.get("znode_count_unknown")) and state is None:
        state = "unknown"
    return f"{message} (znodes:{format_count_value(record.get('znode_count'), state=state)})"


def _merge_stage2_record(
    detect_record: dict[str, Any],
    deep_record: dict[str, Any],
    *,
    timeout: float,
    retries: int,
) -> dict[str, Any]:
    merged = dict(detect_record)
    detect_debug_events = detect_record.get("debug_events")
    deep_debug_events = deep_record.get("debug_events")
    merged_debug_events: list[str] = []
    if isinstance(detect_debug_events, list):
        for item in detect_debug_events:
            if isinstance(item, str) and item.strip():
                merged_debug_events.append(item)
    if isinstance(deep_debug_events, list):
        for item in deep_debug_events:
            if isinstance(item, str) and item.strip():
                merged_debug_events.append(item)
    merged["debug_events"] = merged_debug_events
    merged["debug_events_streamed"] = bool(detect_record.get("debug_events_streamed")) or bool(
        deep_record.get("debug_events_streamed")
    )

    stage2_attempts = max(1, retries + 1)
    stage2_fields = (
        "znode_count",
        "znodes",
        "znode_details",
        "znode_values",
        "znode_dump_items",
        "znodes_truncated",
        "query_znode_value",
        "query_znode_dump",
        "query_znode_dump_error",
        "can_create_znode",
        "can_delete_znode",
        "znode_capability_error",
        "connect_ms",
        "auth_ms",
        "enumerate_ms",
        "dump_ms",
        "elapsed_ms",
        "connect_error",
        "auth_error",
        "enum_error",
        "query_error",
        "dump_error",
        "znode_count_partial",
        "znode_count_unknown",
        "znode_truncated_reason",
        "znode_count_attempt_timeouts",
        "attempts",
        "max_attempts",
        "stages",
        "stage_failed_at",
        "stage_durations_ms",
        "stage_attempts",
    )
    for field in stage2_fields:
        merged[field] = deep_record.get(field)

    deep_status = str(deep_record.get("status") or "")
    deep_is_zk = bool(deep_record.get("is_zookeeper"))
    deep_success = deep_is_zk and deep_status in {"open_no_auth", "valid_credentials", "invalid_credentials_anonymous"}

    if deep_success:
        enum_error = str(deep_record.get("enum_error") or "").strip()
        stage2_error = str(deep_record.get("stage2_error") or "").strip()
        if not stage2_error:
            stage2_error = enum_error or str(deep_record.get("error") or "").strip()
        partial_hint = bool(deep_record.get("znodes")) or bool(deep_record.get("znode_values"))
        if not partial_hint and isinstance(deep_record.get("znode_count"), int):
            partial_hint = int(deep_record.get("znode_count") or 0) > 0

        merged["znode_count_unknown"] = bool(deep_record.get("znode_count_unknown")) or bool(enum_error)
        merged["znode_count_partial"] = bool(deep_record.get("znode_count_partial")) or (
            bool(enum_error) and partial_hint
        )
        merged["znode_count_attempt_timeouts"] = (
            [float(timeout)] * stage2_attempts if _is_connection_timeout_error(enum_error) else []
        )
        merged["stage2_error"] = stage2_error or None
        return merged

    stage2_error = str(deep_record.get("error") or "").strip() or "stage2 deep checks failed"
    merged["znode_count"] = None
    merged["znodes"] = detect_record.get("znodes")
    merged["znode_details"] = detect_record.get("znode_details")
    merged["znode_values"] = detect_record.get("znode_values")
    merged["znode_dump_items"] = detect_record.get("znode_dump_items")
    merged["znodes_truncated"] = bool(detect_record.get("znodes_truncated"))
    merged["query_znode_value"] = detect_record.get("query_znode_value")
    merged["query_znode_dump"] = detect_record.get("query_znode_dump")
    merged["query_znode_dump_error"] = detect_record.get("query_znode_dump_error")
    merged["can_create_znode"] = None
    merged["can_delete_znode"] = None
    merged["znode_capability_error"] = None
    merged["znode_count_unknown"] = True
    merged["znode_count_partial"] = bool(merged.get("znodes")) or bool(merged.get("znode_values"))
    merged["znode_count_attempt_timeouts"] = (
        [float(timeout)] * stage2_attempts if _is_connection_timeout_error(stage2_error) else []
    )
    merged["stage2_error"] = stage2_error
    return merged


def _credentials_label(record: dict[str, Any]) -> str:
    username = str(record.get("provided_username") or "user").strip() or "user"
    provided_password = record.get("provided_password")
    password_text = (
        "<empty>" if provided_password == "" else str(provided_password) if provided_password is not None else "<none>"
    )
    return f"{username}:{password_text}"


def _znode_caps_suffix(record: dict[str, Any]) -> str:
    create_cap = record.get("can_create_znode")
    delete_cap = record.get("can_delete_znode")
    create_text = "True" if create_cap is True else "False" if create_cap is False else "unknown"
    delete_text = "True" if delete_cap is True else "False" if delete_cap is False else "unknown"
    return f"(create:{create_text}) (delete:{delete_text})"


def _credential_znode_caps_suffix(record: dict[str, Any], *, username: str | None = None) -> str:
    """Return root write capabilities only for the verified credential line."""

    if not bool(record.get("probe_write_requested")):
        return ""
    identity = str(record.get("znode_capability_identity") or "").strip()
    if not identity or identity == "anonymous":
        return ""
    selected_username = str(record.get("provided_username") or "").strip()
    if username is not None and selected_username and username != selected_username:
        return ""
    suffix = f" {_znode_caps_suffix(record)}"
    error = str(record.get("znode_capability_error") or "").strip()
    return f"{suffix} err={_clip(error, 72)}" if error else suffix


def _format_detect_record(record: dict[str, Any], output_format: str) -> str:
    auth_required_value = record.get("auth_required")
    auth_required_text = (
        "True" if auth_required_value is True else "False" if auth_required_value is False else "unknown"
    )

    detected = bool(record.get("is_zookeeper"))

    if output_format == "json":
        detect_payload = {
            "timestamp": record.get("timestamp"),
            "type": "detect",
            "host": record.get("host"),
            "port": record.get("port"),
            "service": _record_service(record),
            "detected": detected,
            "auth_required": auth_required_value,
            "auth_inference_source": record.get("auth_inference_source"),
            "auth_probe_trace": record.get("auth_probe_trace") or [],
        }
        implementation = _zookeeper_implementation(record)
        implementation_confirmed = record.get("is_keeper") is not None
        vendor = (
            "clickhouse"
            if implementation == "clickhouse-keeper"
            else "apache"
            if implementation == "apache-zookeeper"
            else None
        )
        return json.dumps(
            {
                **detect_payload,
                "module": record.get("module"),
                "protocol": record.get("protocol") or "zookeeper",
                "implementation": implementation,
                "implementation_confidence": record.get("implementation_confidence")
                or ("confirmed" if implementation_confirmed else "unconfirmed"),
                "vendor": record.get("vendor") or vendor,
                "is_keeper": record.get("is_keeper"),
                "transport": record.get("transport") or "plaintext",
                "version": record.get("version"),
            },
            ensure_ascii=False,
        )

    prefix = _nxc_prefix(record)
    implementation_label = _zookeeper_implementation_label(record)
    transport = str(record.get("transport") or "plaintext")
    version = str(record.get("version") or "-")
    service_label = (
        "ZooKeeper-compatible Service (implementation:unconfirmed)"
        if implementation_label == "ZooKeeper-compatible"
        else implementation_label
    )
    ddl_access = str(record.get("ddl_access") or "Unknown")
    ddl_suffix = f" (ddl access:{ddl_access})" if _record_service(record) == "keeper" else ""
    return (
        f"{prefix} [*] {service_label} (auth required:{auth_required_text}){ddl_suffix} "
        f"(transport:{transport}) (version:{version})"
    )


def _format_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(record, ensure_ascii=False)

    status = str(record.get("status") or "fail")
    prefix = _nxc_prefix(record)
    err = _clip(str(record.get("error") or "-"), 72)
    attempted_credentials = record.get("attempted_credentials")
    has_attempt_details = isinstance(attempted_credentials, list) and bool(attempted_credentials)

    if (
        record.get("provided_credentials")
        and not has_attempt_details
        and record.get("provided_credentials_ok") is None
        and record.get("credential_verdict") in {"unverified", "unverified_anonymous", "unsupported_sasl"}
    ):
        if record.get("credential_verdict") == "unsupported_sasl":
            return f"{prefix} [*] digest credential verification unsupported: SASL required"
        if _credential_attempt_denied_on_protected_nodes(record, record):
            return f"{prefix} [*] {_credentials_label(record)} (no access to protected znodes; credentials unverified)"
        return f"{prefix} [*] credential verification inconclusive; see --debug/JSON"

    if status == "open_no_auth":
        return ""

    if status == "invalid_credentials_anonymous":
        if has_attempt_details:
            return ""
        return f"{prefix} [-] {_credentials_label(record)}"

    if status in {"valid_credentials", "weak_default_creds"}:
        if has_attempt_details:
            return ""
        caps = _credential_znode_caps_suffix(
            record,
            username=str(record.get("provided_username") or "").strip() or None,
        )
        return _with_optional_znodes(record, f"{prefix} [+] {_credentials_label(record)}{caps}")

    if status == "auth_required":
        if has_attempt_details:
            return ""
        if record.get("provided_credentials"):
            credential_verdict = str(record.get("credential_verdict") or "").strip().lower()
            if credential_verdict == "unsupported_sasl":
                return f"{prefix} [*] digest credential verification unsupported: SASL required"
            if record.get("provided_credentials_ok") is False or credential_verdict == "rejected":
                return f"{prefix} [-] {_credentials_label(record)}"
            return ""
        return ""

    if status == "fail" and record.get("provided_credentials") and err.lower().startswith("authentication failed"):
        return f"{prefix} [-] {_credentials_label(record)}"

    line = f"{prefix} [!] connection failed"
    if err != "-":
        return f"{line} err={err}"
    return line


def _credential_attempt_denied_on_protected_nodes(record: Mapping[str, Any], attempt: Mapping[str, Any]) -> bool:
    anonymous = record.get("anonymous_auth_probe_results")
    authenticated = attempt.get("credential_auth_probe_results")
    if not isinstance(anonymous, Mapping) or not isinstance(authenticated, Mapping):
        return False
    protected_paths = [path for path, result in anonymous.items() if result == "noauth"]
    return bool(protected_paths) and all(authenticated.get(path) == "noauth" for path in protected_paths)


def _format_credential_attempts_records(record: dict[str, Any], output_format: str) -> list[str]:
    attempts = record.get("attempted_credentials")
    if output_format == "json" or not isinstance(attempts, list):
        return []

    prefix = _nxc_prefix(record)
    lines: list[str] = []
    credential_caps_rendered = False
    inconclusive = 0
    unsupported_sasl = 0
    for attempt in attempts:
        if not isinstance(attempt, dict):
            continue
        username = str(attempt.get("username") or "user")
        password = attempt.get("password")
        if password is None:
            password_text = "<no-password>"
        elif password == "":
            password_text = "<empty>"
        else:
            password_text = str(password)
        verified = attempt.get("provided_credentials_ok") is True
        explicitly_rejected = (
            attempt.get("provided_credentials_ok") is False
            or str(attempt.get("credential_verdict") or "").strip().lower() == "rejected"
        )
        status = str(attempt.get("status") or "")
        accepted = verified or status in {"valid_credentials", "weak_default_creds"}
        if explicitly_rejected:
            lines.append(f"{prefix} [-] {username}:{password_text}")
            continue
        if not accepted:
            if _credential_attempt_denied_on_protected_nodes(record, attempt):
                lines.append(
                    f"{prefix} [*] {username}:{password_text} (no access to protected znodes; credentials unverified)"
                )
            elif attempt.get("credential_verdict") == "unsupported_sasl":
                unsupported_sasl += 1
            else:
                inconclusive += 1
            continue
        caps = "" if credential_caps_rendered else _credential_znode_caps_suffix(record, username=username)
        if caps:
            credential_caps_rendered = True
        lines.append(f"{prefix} [+] {username}:{password_text}{caps}")
    if inconclusive:
        lines.append(f"{prefix} [*] {inconclusive} credential check(s) inconclusive; see --debug/JSON")
    if unsupported_sasl:
        lines.append(f"{prefix} [*] digest verification unsupported: SASL required ({unsupported_sasl} pair(s))")
    skipped = record.get("credential_attempts_skipped")
    if isinstance(skipped, int) and skipped > 0 and record.get("credential_verification_status") != "unavailable":
        lines.append(f"{prefix} [*] {skipped} credential pair(s) not attempted (checks stopped)")
    return lines


def _format_credential_verification_records(
    record: dict[str, Any], output_format: str, *, debug: bool = False
) -> list[str]:
    if output_format == "json" or record.get("credential_verification_status") != "unavailable":
        return []
    if not bool(record.get("credential_verification_requested")):
        return []
    prefix = _nxc_prefix(record)
    reason = str(record.get("credential_verification_reason") or "no protected znode found")
    skipped = record.get("credential_attempts_skipped")
    reason_text = "no protected znodes for verification" if reason == "no protected znode found" else reason
    skipped_note = f" ({skipped} pair(s) not attempted)" if isinstance(skipped, int) and skipped > 0 else ""
    line = f"{prefix} [*] credential verification unavailable ({reason_text}){skipped_note}"
    return [line]


def _format_znode_capability_records(record: dict[str, Any], output_format: str) -> list[str]:
    if output_format == "json" or not bool(record.get("probe_write_requested")):
        return []
    prefix = _nxc_prefix(record)
    identity = str(record.get("znode_capability_identity") or "").strip()
    if not identity:
        error = str(record.get("znode_capability_error") or "no verified identity available")
        return [f"{prefix} [!] znode permissions unavailable err={_clip(error, 72)}"]
    if identity != "anonymous":
        # Authenticated capabilities are rendered directly beside the
        # corresponding successful credential line.
        return []
    label = "Anonymous znode permissions"
    suffix = _znode_caps_suffix(record)
    error = str(record.get("znode_capability_error") or "").strip()
    tail = f" err={_clip(error, 72)}" if error else ""
    return [f"{prefix} [*] {label} {suffix}{tail}"]


def _format_znodes_detail_records(record: dict[str, Any], output_format: str, *, debug: bool = False) -> list[str]:
    if record.get("_zookeeper_discovery_streamed"):
        return []
    show_znodes = bool(record.get("show_znodes"))
    dump = bool(record.get("dump"))
    query_znode = str(record.get("query_znode") or "").strip()
    query_znode_value = record.get("query_znode_value")
    query_znode_dump = record.get("query_znode_dump")
    query_znode_dump_error = str(record.get("query_znode_dump_error") or "").strip()
    query_error = str(record.get("query_error") or "").strip()
    dump_error = str(record.get("dump_error") or "").strip()

    znodes_raw = record.get("znodes")
    znode_details_raw = record.get("znode_details")
    znode_values_raw = record.get("znode_values")

    znodes: list[str] = []
    if isinstance(znodes_raw, list):
        znodes = sorted(str(item) for item in znodes_raw)

    znode_details: list[dict[str, Any]] = []
    if isinstance(znode_details_raw, list):
        for item in znode_details_raw:
            if not isinstance(item, dict):
                continue
            znode_details.append(
                {
                    "path": str(item.get("path") or ""),
                    "state": str(item.get("state") or "unknown"),
                    "children": item.get("children"),
                    "bytes": item.get("bytes"),
                    "error": str(item.get("error") or "").strip() or None,
                }
            )
        znode_details = sorted(znode_details, key=lambda item: str(item.get("path") or ""))
    elif znodes:
        znode_details = [
            {"path": path, "state": "unknown", "children": None, "bytes": None, "error": None} for path in znodes
        ]

    znode_values: list[str] = []
    if isinstance(znode_values_raw, list):
        znode_values = [str(item) for item in znode_values_raw]

    znode_count = record.get("znode_count")
    max_znodes = record.get("max_znodes")
    truncated = bool(record.get("znodes_truncated"))
    truncated_reason = str(record.get("znode_truncated_reason") or "")
    znode_count_unknown = bool(record.get("znode_count_unknown"))
    znode_count_partial = bool(record.get("znode_count_partial"))
    stage2_error = str(record.get("stage2_error") or "").strip()
    attempt_timeouts_raw = record.get("znode_count_attempt_timeouts")
    attempt_timeouts: list[float] = []
    if isinstance(attempt_timeouts_raw, list):
        for item in attempt_timeouts_raw:
            if isinstance(item, (int, float)):
                attempt_timeouts.append(float(item))
    shown_count = len(znode_details) if znode_details else len(znodes)
    truncation_note = None
    if truncated_reason == "noauth":
        truncation_note = "scan partial: one or more znode subtrees are access denied"
    elif truncated and isinstance(znode_count, int) and isinstance(max_znodes, int):
        if znode_count_partial:
            truncation_note = f"scanned first {shown_count} znodes; more may exist (max_znodes={max_znodes})"
        else:
            truncation_note = f"showing first {shown_count} of {znode_count} znodes (max_znodes={max_znodes})"
    unknown_note = None
    if znode_count_unknown:
        unknown_note = "znode count unknown"
        if znode_count_partial:
            unknown_note += " (partial)"
        if attempt_timeouts:
            timeout_text = ",".join(f"{value:g}s" for value in attempt_timeouts)
            unknown_note += f" (timeouts={timeout_text})"
        if stage2_error:
            unknown_note += f" reason={stage2_error}"

    if not show_znodes and not dump and not query_znode:
        return []

    if output_format == "json":
        lines: list[str] = []
        if show_znodes and znodes:
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "znodes_list",
                        "service": _record_service(record),
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "znode_count": record.get("znode_count"),
                        "znodes": znodes,
                        "znodes_shown": shown_count,
                        "znodes_truncated": truncated,
                        "znode_count_partial": znode_count_partial,
                        "znode_count_unknown": znode_count_unknown,
                        "znode_truncated_reason": record.get("znode_truncated_reason"),
                        "max_znodes": max_znodes,
                        "znode_details": znode_details,
                    },
                    ensure_ascii=False,
                )
            )
        if query_znode:
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "znode_detail",
                        "service": _record_service(record),
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "znode": query_znode,
                        "value": query_znode_value,
                        "error": query_error or None,
                    },
                    ensure_ascii=False,
                )
            )
        if dump and query_znode:
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "znode_dump",
                        "service": _record_service(record),
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "znode": query_znode,
                        "data": query_znode_dump,
                        "error": query_znode_dump_error or None,
                    },
                    ensure_ascii=False,
                )
            )
        if dump and not query_znode and (znode_values_raw is not None or dump_error):
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "znodes_dump",
                        "service": _record_service(record),
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "znode_count": record.get("znode_count"),
                        "znode_values": znode_values,
                        "error": dump_error or None,
                    },
                    ensure_ascii=False,
                )
            )
        return lines

    prefix = _nxc_prefix(record)
    lines = []
    grouped_dump = bool(show_znodes and dump and not query_znode and znode_details and znode_values)
    grouped_target = bool(
        show_znodes and query_znode and any(item.get("path") == query_znode for item in znode_details)
    )
    values_by_path: dict[str, list[str]] = {}
    unmatched_values: list[str] = []
    if grouped_dump:
        known_paths = {str(item.get("path") or "") for item in znode_details}
        max_path_length = max((len(path) for path in known_paths), default=0)
        for value in znode_values:
            path = ""
            for position, char in enumerate(value[: max_path_length + 1]):
                if char == ":" and value[:position] in known_paths:
                    path = value[:position]
            if path:
                values_by_path.setdefault(path, []).append(value)
            else:
                unmatched_values.append(value)
    if show_znodes and znode_details:
        lines.append(f"{prefix} [*] Znodes Enumeration (Count:{shown_count})")
        if grouped_dump:
            lines.append(f"{prefix} [*] Dump Znodes")
        if debug and unknown_note:
            lines.append(f"{prefix} [*] {unknown_note}")
        if debug and truncation_note:
            lines.append(f"{prefix} [*] {truncation_note}")
        for item in znode_details:
            path = str(item.get("path") or "")
            state = str(item.get("state") or "unknown")
            error = str(item.get("error") or "").strip()
            if error:
                lines.append(f"{prefix} {path}:<{error}>")
            elif state == "empty":
                lines.append(f"{prefix} {path}:<empty>")
            else:
                children = item.get("children")
                data_length = item.get("bytes")
                if isinstance(children, int) and isinstance(data_length, int):
                    lines.append(f"{prefix} {path} (children:{children},bytes:{data_length})")
                else:
                    lines.append(f"{prefix} {path}")
            for value in values_by_path.get(path, []):
                lines.append(f"{prefix} {value}")
            if grouped_target and path == query_znode:
                lines.append(f"{prefix} [*] Znode {query_znode}")
                if isinstance(query_znode_value, str):
                    lines.append(f"{prefix} {query_znode_value}")
                if dump:
                    lines.append(f"{prefix} [*] Dump Znode {query_znode}")
                    if isinstance(query_znode_dump, str):
                        lines.append(f"{prefix} {query_znode_dump}")
                    elif query_znode_dump_error:
                        lines.append(f"{prefix} [-] {query_znode_dump_error}")
                    else:
                        lines.append(f"{prefix} <no data>")
        for value in unmatched_values:
            lines.append(f"{prefix} {value}")
    if query_znode and not grouped_target:
        lines.append(f"{prefix} [*] Znode {query_znode}")
        if isinstance(query_znode_value, str):
            lines.append(f"{prefix} {query_znode_value}")
    if dump and query_znode and not grouped_target:
        lines.append(f"{prefix} [*] Dump Znode {query_znode}")
        if isinstance(query_znode_dump, str):
            lines.append(f"{prefix} {query_znode_dump}")
        elif query_znode_dump_error:
            lines.append(f"{prefix} [-] {query_znode_dump_error}")
        else:
            lines.append(f"{prefix} <no data>")
    if dump and not query_znode and (znode_values_raw is not None or dump_error):
        if not grouped_dump:
            lines.append(f"{prefix} [*] Dump Znodes")
        if debug and unknown_note:
            lines.append(f"{prefix} [*] {unknown_note}")
        if debug and truncation_note:
            lines.append(f"{prefix} [*] {truncation_note}")
        if not grouped_dump:
            for item in znode_values:
                lines.append(f"{prefix} {item}")
        if dump_error and not znode_values:
            lines.append(f"{prefix} [-] {dump_error}")
    dump_section_rendered = bool(dump and not query_znode and (znode_values_raw is not None or dump_error))
    if (
        debug
        and unknown_note
        and not znode_details
        and not znode_values
        and (show_znodes or dump)
        and not dump_section_rendered
    ):
        lines.append(f"{prefix} [*] {unknown_note}")
    return lines


def _render_colored_zookeeper_line(console: Console, line: str) -> bool:
    for tag in ("ZOOKEEPER", "KEEPER"):
        if line.startswith(tag) and any(marker in line for marker in (" [*] ", " [-] ")):
            marker = " [*] " if " [*] " in line else " [-] "
            payload = line.split(marker, 1)[1]
            if payload.endswith("(no access to protected znodes; credentials unverified)") or payload.startswith(
                "credential verification unavailable ("
            ):
                reason_start = payload.find(" (") + 2
                reason_end = payload.find(")", reason_start)
                return render_module_marker_line(
                    console,
                    line,
                    tag=tag,
                    spans=((reason_start, reason_end, "orange"),),
                    marker_colors={"[*]": "white", "[+]": "bright_green", "[-]": "true_red", "[!]": "yellow"},
                )
        if (
            line.startswith(tag)
            and " [*] " in line
            and any(
                marker in line
                for marker in (
                    "credential verification unavailable",
                    "credential verification inconclusive",
                    "credential check(s) inconclusive",
                    "verification inconclusive",
                    "digest credential verification unsupported",
                    "digest verification unsupported",
                    "not attempted",
                )
            )
        ):
            payload = line.split(" [*] ", 1)[1]
            return render_module_marker_line(
                console,
                line,
                tag=tag,
                spans=((0, len(payload), "orange"),),
                marker_colors={"[*]": "white", "[+]": "bright_green", "[-]": "true_red", "[!]": "yellow"},
            )
        literals: tuple[tuple[str, str], ...] = (
            ("(transport:plaintext)", "yellow"),
            ("(transport:tls)", "bright_green"),
        )
        if tag == "KEEPER":
            literals += (
                ("(ddl access:Write)", "true_red"),
                ("(ddl access:Read)", "orange"),
                ("(ddl access:Denied)", "bright_green"),
                ("(ddl access:Absent)", "bright_green"),
                ("(ddl access:Unknown)", "orange"),
            )
        if render_colored_marker_line(
            console,
            line,
            tag=tag,
            literals=literals,
            booleans=(BooleanColorRule("create"), BooleanColorRule("delete")),
            counts=(
                CountColorRule("znodes", "true_red", unknown_color="orange", zero_color="bright_green"),
                CountColorRule("Count", "true_red", unknown_color="orange", zero_color="bright_green"),
            ),
            extra_spans=lambda marker, payload: (
                [(0, len(payload.split(" (", 1)[0]), "true_red" if marker == "[+]" else "white")]
                if marker in {"[+]", "[-]"} and ":" in payload.split(" (", 1)[0]
                else []
            ),
        ):
            return True
        if line.startswith(tag) and "\t" in line:
            return render_tagged_detail_line(
                console,
                line,
                tag=tag,
                default_color="orange",
                count_pattern_color="white",
                strip_paren_wrappers=False,
            )
    return False


def _update_debug_stats(debug_stats: dict[str, Any], record: dict[str, Any]) -> None:
    status_counts = debug_stats.setdefault("status_counts", Counter())
    status_counts[str(record.get("status") or "fail")] += 1

    auth_sources = debug_stats.setdefault("auth_sources", Counter())
    auth_sources[str(record.get("auth_inference_source") or "not_run")] += 1

    timing_sums = debug_stats.setdefault("timing_sums", Counter())
    timing_counts = debug_stats.setdefault("timing_counts", Counter())
    timing_max = debug_stats.setdefault("timing_max", Counter())
    for key in ("connect_ms", "auth_ms", "enumerate_ms", "dump_ms", "elapsed_ms"):
        value = record.get(key)
        if isinstance(value, int) and value >= 0:
            timing_sums[key] += value
            timing_counts[key] += 1
            timing_max[key] = max(int(timing_max.get(key, 0)), value)

    error_counts = debug_stats.setdefault("error_counts", Counter())
    for field, label in (
        ("connect_error", "connect"),
        ("auth_error", "auth"),
        ("enum_error", "enumerate"),
        ("query_error", "query"),
        ("dump_error", "dump"),
    ):
        value = str(record.get(field) or "").strip()
        if value:
            error_counts[f"{label}:{value}"] += 1

    fallback_error = str(record.get("error") or "").strip()
    if fallback_error:
        error_counts[f"error:{fallback_error}"] += 1


# Typed runner boundary -----------------------------------------------------
host_stage = _call_audit_host_with_thread_debug


# Exact synchronous wrappers are the compatibility/override identities.
_ASYNC_RETAINED_STEPS = {
    _run_anonymous_auth_probe: _run_anonymous_auth_probe_detect_steps,
    _infer_auth_required_from_anonymous_probes: _infer_auth_required_from_anonymous_probes_detect_steps,
    _collect_session_auth_probes: _collect_session_auth_probes_detect_steps,
    _collect_anonymous_verifier_probes: _collect_anonymous_verifier_probes_detect_steps,
    detect_zookeeper: _detect_zookeeper_detect_steps,
}
