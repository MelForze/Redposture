"""Bounded, opt-in transfer of completed direct audit HTTP transports.

No response, verdict, failed attempt or lifecycle is cached. Effective headers
are retained only in a private in-memory equality key; they are never applied to
another request. The caller owns Scan's origin gate and supplies part of its
existing spare FD budget. Only a job boundary can publish a socket; a socket-free
retry pause cannot.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
from collections import OrderedDict
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from ..async_detection import async_detection_allowed
from ..http_headers import merge_custom_http_headers
from .http_api import HttpResponse
from .http_session import HttpSessionPool
from .scan_http_sessions import _Identity


@dataclass(frozen=True)
class AuditHandoffKey:
    scheme: str
    host: str
    port: int
    mount: str
    tls: _Identity = field(repr=False)
    route: _Identity = field(repr=False)
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    timeout: float
    retries: int

    @property
    def endpoint(self) -> tuple[str, int]:
        return self.host, self.port

    @property
    def origin(self) -> tuple[str, str, int]:
        return self.scheme, self.host, self.port


@dataclass(eq=False)
class _Job:
    owner: ScanAuditHandoff
    endpoint: tuple[str, int]
    mount: str
    pools: set[HttpSessionPool] = field(default_factory=set)
    tainted: set[HttpSessionPool] = field(default_factory=set)
    contexts: dict[HttpSessionPool, AuditHandoffKey] = field(default_factory=dict)
    completed: dict[tuple[HttpSessionPool, tuple[str, str, int]], tuple[AuditHandoffKey, Any, int]] = field(
        default_factory=dict
    )


@dataclass
class _Idle:
    key: AuditHandoffKey
    sock: socket.socket


_CURRENT: ContextVar[_Job | None] = ContextVar("scan_audit_handoff_job", default=None)


def _close_sockets(entries: list[_Idle]) -> None:
    for entry in entries:
        try:
            entry.sock.close()
        except OSError:
            pass


def _origin(url: str) -> tuple[str, str, int] | None:
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in {"http", "https"} or parsed.username is not None or parsed.password is not None:
            return None
        if not parsed.hostname or parsed.query or parsed.fragment:
            return None
        # Existing HttpSessionPool.adopt_socket validates the exact IP peer.
        # Do not silently add DNS resolution or weaken that invariant.
        host = str(ipaddress.ip_address(parsed.hostname))
        return parsed.scheme, host, int(parsed.port or (443 if parsed.scheme == "https" else 80))
    except (ValueError, TypeError):
        return None


class ScanAuditHandoff:
    """Command-owned idle sockets; never enable this for proxies/interposers."""

    def __init__(self, *, args: Any, workers: int, idle_fd_allowance: int, max_idle: int | None = None) -> None:
        self.args = args
        self.capacity = max(
            0,
            min(
                max(1, int(workers)),
                max(0, int(idle_fd_allowance)),
                int(max_idle) if max_idle is not None else max(1, int(workers)),
            ),
        )
        self.route_context = object()
        self._idle: OrderedDict[tuple[str, int], _Idle] = OrderedDict()
        self._jobs: set[_Job] = set()
        self._lock = threading.RLock()
        self._closed = False
        self._stats = dict(
            offered=0, adopted=0, claimed=0, misses=0, context_mismatch=0, stale=0, evictions=0, invalidations=0
        )

    def _allowed(self, pool: HttpSessionPool | None = None) -> bool:
        return bool(
            self.capacity
            and not self._closed
            and async_detection_allowed(self.args)
            and (pool is None or type(pool) is HttpSessionPool and pool.proxy is None)
        )

    @contextmanager
    def scope(self, endpoint: tuple[str, int], *, mount: str = "") -> Iterator[None]:
        """Use only while holding this endpoint's common OriginGate lease."""
        try:
            normalized = str(ipaddress.ip_address(endpoint[0])), int(endpoint[1])
        except (ValueError, TypeError):
            # Unsupported hosts retain their ordinary client, without DNS.
            token = _CURRENT.set(None)
            try:
                yield
            finally:
                _CURRENT.reset(token)
            return
        job = _Job(self, normalized, str(mount or ""))
        with self._lock:
            self._jobs.add(job)
        token = _CURRENT.set(job)
        try:
            yield
        except BaseException:
            self.invalidate(normalized)
            raise
        else:
            self._publish(job)
        finally:
            _CURRENT.reset(token)
            with self._lock:
                self._jobs.discard(job)

    def _key(
        self,
        job: _Job,
        pool: HttpSessionPool,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None,
        timeout: float | None,
        retries: int | None,
        body: bytes | str | None,
        replay_safe: bool | None,
        prepare_request: Any,
    ) -> AuditHandoffKey | None:
        if (
            pool in job.tainted
            or not self._allowed(pool)
            or method.upper() not in {"GET", "HEAD"}
            or body not in (None, b"", "")
            or replay_safe is False
            or prepare_request is not None
        ):
            return None
        origin = _origin(url)
        if origin is None or origin[1:] != job.endpoint:
            return None
        path = urlsplit(url).path or "/"
        mount = job.mount.rstrip("/")
        if mount and not (path == mount or path.startswith(mount + "/")):
            return None
        effective = merge_custom_http_headers(headers)
        normalized = tuple(sorted((str(k).lower(), str(v)) for k, v in effective.items()))
        if len({k for k, _ in normalized}) != len(normalized):
            return None
        try:
            tls_context = pool._target_context() if origin[0] == "https" else None
            return AuditHandoffKey(
                *origin,
                job.mount,
                _Identity(tls_context),
                _Identity(self.route_context),
                normalized,
                pool.timeout if timeout is None else max(0.001, float(timeout)),
                pool.default_retries if retries is None else max(0, int(retries)),
            )
        except (OSError, ValueError, TypeError):
            return None

    def _touch(self, job: _Job, pool: HttpSessionPool) -> bool:
        with self._lock:
            closed = self._closed
            if not closed:
                job.pools.add(pool)
        # A retained-claim callback takes the owner lock while the pool lock
        # is held. Never close a pool while holding the owner lock in reverse.
        if closed:
            pool.close()
        return not closed

    def before(
        self,
        job: _Job,
        pool: HttpSessionPool,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None,
        timeout: float | None,
        retries: int | None,
        body: bytes | str | None,
        replay_safe: bool | None,
        prepare_request: Any,
    ) -> None:
        if type(pool) is not HttpSessionPool or pool.proxy is not None:
            self.invalidate(job.endpoint)
            return
        known_pool = pool in job.pools
        if not self._touch(job, pool):
            return
        with pool._lock:
            requests = pool._stats["requests"]
        if not known_pool and requests:
            job.tainted.add(pool)
        # A later unsupported URL/verb/context may reuse the same local
        # connection. Never publish an earlier anonymous request's metadata.
        for item in tuple(job.completed):
            if item[0] is pool:
                if job.completed[item][2] != requests:
                    # A public request_once/stream bypassed these hooks.
                    job.tainted.add(pool)
                job.completed.pop(item)
        key = self._key(
            job,
            pool,
            method,
            url,
            headers=headers,
            timeout=timeout,
            retries=retries,
            body=body,
            replay_safe=replay_safe,
            prepare_request=prepare_request,
        )
        if key is None or pool in job.contexts and job.contexts[pool] != key:
            job.tainted.add(pool)
            key = None
        else:
            job.contexts[pool] = key
        with self._lock:
            entry = self._idle.pop(job.endpoint, None)
        if entry is None:
            with self._lock:
                self._stats["misses"] += 1
            return
        if key is None or entry.key != key:
            _close_sockets([entry])
            with self._lock:
                self._stats["context_mismatch"] += 1
            return
        with pool._lock:
            occupied = (
                pool._closed
                or bool(pool._idle.get(key.origin))
                or bool(pool._active_sockets)
                or bool(pool._retained_claims)
            )
        if occupied or not pool._retained_socket_alive(entry.sock, key.timeout):
            _close_sockets([entry])
            with self._lock:
                self._stats["stale"] += 1
            return

        def claimed() -> None:
            with self._lock:
                self._stats["claimed"] += 1

        if pool.adopt_socket(key.origin, entry.sock, tls_context=key.tls.value, on_claim=claimed):
            with self._lock:
                self._stats["adopted"] += 1
        else:
            _close_sockets([entry])

    def after(
        self,
        job: _Job,
        pool: HttpSessionPool,
        method: str,
        url: str,
        response: HttpResponse,
        *,
        headers: Mapping[str, str] | None,
        timeout: float | None,
        retries: int | None,
        body: bytes | str | None,
        replay_safe: bool | None,
        prepare_request: Any,
    ) -> None:
        for item in tuple(job.completed):
            if item[0] is pool:
                job.completed.pop(item)
        key = self._key(
            job,
            pool,
            method,
            url,
            headers=headers,
            timeout=timeout,
            retries=retries,
            body=body,
            replay_safe=replay_safe,
            prepare_request=prepare_request,
        )
        if (
            key is None
            or response.error
            or response.truncated
            or response.redirected
            or not 200 <= response.status < 600
        ):
            job.tainted.add(pool)
            return
        # Conservatively exclude connection-oriented login and session changes.
        response_headers = {name.lower(): value for name, value in response.headers.items()}
        challenge = response_headers.get("www-authenticate", "").lower()
        if (
            "set-cookie" in response_headers
            or "proxy-authenticate" in response_headers
            or "ntlm" in challenge
            or "negotiate" in challenge
        ):
            job.tainted.add(pool)
            return
        with pool._lock:
            bucket = pool._idle.get(key.origin)
            if pool._closed or pool._active_sockets or not bucket or len(bucket) != 1:
                return
            connection = bucket[-1]
            if connection.sock is None or connection in pool._retained_claims:
                return
            requests = pool._stats["requests"]
        job.completed[(pool, key.origin)] = key, connection, requests

    def _publish(self, job: _Job) -> None:
        # Drop an unclaimed older socket even when this job made no eligible call.
        self.invalidate(job.endpoint)
        for (pool, origin), (key, connection, requests) in job.completed.items():
            if pool in job.tainted or not self._allowed(pool):
                continue
            with pool._lock:
                bucket = pool._idle.get(origin, [])
                if (
                    pool._closed
                    or pool._active_sockets
                    or pool._stats["requests"] != requests
                    or bucket != [connection]
                    or connection not in pool._connections
                    or connection in pool._retained_claims
                    or connection.sock is None
                ):
                    continue
                # The body reader already closed its HTTPResponse and placed this
                # connection in idle. Detach exactly one socket before close().
                bucket.remove(connection)
                pool._connections.discard(connection)
                sock, connection.sock = connection.sock, None
                connection.close()
            entry = _Idle(key, sock)
            close = []
            with self._lock:
                if not self._allowed():
                    close.append(entry)
                else:
                    old = self._idle.pop(key.endpoint, None)
                    if old is not None:
                        close.append(old)
                    self._idle[key.endpoint] = entry
                    self._stats["offered"] += 1
                    while len(self._idle) > self.capacity:
                        close.append(self._idle.popitem(last=False)[1])
                        self._stats["evictions"] += 1
            _close_sockets(close)

    def invalidate(self, endpoint: tuple[str, int]) -> None:
        with self._lock:
            entry = self._idle.pop(endpoint, None)
            if entry is not None:
                self._stats["invalidations"] += 1
        if entry is not None:
            _close_sockets([entry])

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {**self._stats, "idle": len(self._idle), "active_jobs": len(self._jobs), "capacity": self.capacity}

    def close(self) -> None:
        with self._lock:
            self._closed = True
            entries = list(self._idle.values())
            self._idle.clear()
            pools = {pool for job in self._jobs for pool in job.pools}
        _close_sockets(entries)
        for pool in pools:
            pool.close()


def before_request(
    pool: HttpSessionPool,
    method: str,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    timeout: float | None = None,
    retries: int | None = None,
    body: bytes | str | None = None,
    replay_safe: bool | None = None,
    prepare_request: Any = None,
) -> None:
    job = _CURRENT.get()
    if job is not None:
        job.owner.before(
            job,
            pool,
            method,
            url,
            headers=headers,
            timeout=timeout,
            retries=retries,
            body=body,
            replay_safe=replay_safe,
            prepare_request=prepare_request,
        )


def after_request(
    pool: HttpSessionPool,
    method: str,
    url: str,
    response: HttpResponse,
    *,
    headers: Mapping[str, str] | None = None,
    timeout: float | None = None,
    retries: int | None = None,
    body: bytes | str | None = None,
    replay_safe: bool | None = None,
    prepare_request: Any = None,
) -> None:
    job = _CURRENT.get()
    if job is not None:
        job.owner.after(
            job,
            pool,
            method,
            url,
            response,
            headers=headers,
            timeout=timeout,
            retries=retries,
            body=body,
            replay_safe=replay_safe,
            prepare_request=prepare_request,
        )


__all__ = ["ScanAuditHandoff", "after_request", "before_request"]
