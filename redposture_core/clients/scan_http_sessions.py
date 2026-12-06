"""Bounded command-owned HTTP reuse candidate for sequential Scan API jobs.

The caller still owns origin admission and the fixed startup FD reservation.
Only direct, identical transport/header/route contexts can share a client. No
protocol is inferred here, and a non-API job must invalidate its endpoint first.
"""

from __future__ import annotations

import asyncio
import ssl
import threading
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from ..async_detection import async_detection_allowed
from ..http_headers import merge_custom_http_headers
from .http_session import HttpSessionPool
from .scan_api_async import NativeApiHttp


class SessionReuseUnavailable(RuntimeError):
    """Existing runtime/proxy policy requires an independently owned client."""


class SessionLeaseBusy(RuntimeError):
    """The caller must hold common origin admission before taking a lease."""


@dataclass(frozen=True, eq=False)
class _Identity:
    value: Any = field(repr=False)

    def __hash__(self) -> int:
        return id(self.value)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Identity) and self.value is other.value


@dataclass(frozen=True)
class ScanHttpSessionKey:
    scopes: tuple[tuple[str, str, int, str], ...]
    tls: _Identity = field(repr=False)
    route: _Identity = field(repr=False)
    headers: tuple[tuple[str, str], ...] = field(repr=False)
    timeout: float
    retries: int

    @classmethod
    def create(
        cls,
        bases: tuple[str, ...],
        *,
        tls_context: ssl.SSLContext | None,
        route_context: object | None,
        timeout: float,
        retries: int,
        effective_headers: Mapping[str, str] | None = None,
    ) -> ScanHttpSessionKey:
        """Bind exact allowed scopes; never serialize header values in repr."""
        scopes = []
        for base in bases:
            parsed = urlsplit(base)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError("HTTP session reuse requires explicit HTTP(S) base URLs")
            if parsed.scheme == "https" and tls_context is None:
                raise ValueError("HTTPS session reuse requires the exact configured SSLContext")
            scopes.append(
                (
                    parsed.scheme,
                    parsed.hostname.lower(),
                    parsed.port or (443 if parsed.scheme == "https" else 80),
                    parsed.path.rstrip("/"),
                )
            )
        if not scopes or len(scopes) > 2 or len({(host, port, path) for _, host, port, path in scopes}) != 1:
            raise ValueError("HTTP session reuse scopes must belong to one endpoint and mount")
        headers = merge_custom_http_headers(effective_headers)
        return cls(
            tuple(scopes),
            _Identity(tls_context),
            _Identity(route_context),
            tuple((name.lower(), value) for name, value in headers.items()),
            max(0.1, float(timeout)),
            max(0, int(retries)),
        )

    @property
    def endpoint(self) -> tuple[str, int]:
        return self.scopes[0][1:3]


def _capacity(requested: int, workers: int, idle_fd_allowance: int, fd_cost: int) -> int:
    return max(0, min(int(requested), max(1, int(workers)), max(0, int(idle_fd_allowance)) // fd_cost))


def _sync_idle_alive(pool: HttpSessionPool) -> bool:
    """Apply the existing retained-socket liveness rule before cross-job reuse."""
    with pool._lock:
        if pool._closed:
            return False
        sockets = [connection.sock for bucket in pool._idle.values() for connection in bucket]
    return all(pool._retained_socket_alive(sock, pool.timeout) for sock in sockets)


def _close_sync_all(clients: list[HttpSessionPool]) -> None:
    first: BaseException | None = None
    for pool in clients:
        try:
            pool.close()
        except BaseException as error:
            if first is None:
                first = error
    if first is not None:
        raise first


async def _close_native_all(clients: list[NativeApiHttp]) -> None:
    first: BaseException | None = None
    for pool in clients:
        try:
            await pool.close()
        except BaseException as error:
            if first is None:
                first = error
        finally:
            # Even an overridden/failing/cancelled close cannot leave this
            # registry's raw sockets alive. Visit every other owner as well.
            try:
                io = getattr(pool, "_io", None)
                if io is not None:
                    io.close()
            except BaseException as error:
                if first is None:
                    first = error
    if first is not None:
        raise first


class SyncHttpLease:
    def __init__(self, owner: SyncScanHttpSessions, key: ScanHttpSessionKey, client: HttpSessionPool) -> None:
        self.owner, self.key, self.client = owner, key, client
        self._released = False

    def __enter__(self) -> HttpSessionPool:
        return self.client

    def __exit__(self, kind: Any, *_: Any) -> None:
        self.release(reusable=kind is None)

    def release(self, *, reusable: bool = True) -> None:
        if not self._released:
            self._released = True
            self.owner._release(self, reusable=reusable)


class SyncScanHttpSessions:
    """Thread-safe, bounded idle pools; the common origin gate serializes jobs."""

    def __init__(
        self,
        *,
        args: object,
        workers: int,
        idle_fd_allowance: int,
        factory: Callable[[ScanHttpSessionKey], HttpSessionPool],
        max_idle: int | None = None,
    ) -> None:
        # A synchronous sweep may leave one HTTP and one HTTPS socket idle.
        self.capacity = _capacity(workers if max_idle is None else max_idle, workers, idle_fd_allowance, 2)
        self.args, self.factory = args, factory
        self._idle: OrderedDict[ScanHttpSessionKey, HttpSessionPool] = OrderedDict()
        self._active: dict[tuple[str, int], SyncHttpLease] = {}
        self._lock = threading.RLock()
        self._closed = False
        self._stats = dict(hits=0, misses=0, evictions=0, invalidations=0, stale=0)

    def acquire(self, key: ScanHttpSessionKey) -> SyncHttpLease:
        with self._lock:
            if self._closed:
                raise SessionReuseUnavailable("Scan HTTP session registry is closed")
            if not async_detection_allowed(self.args):
                raise SessionReuseUnavailable("Scan HTTP reuse follows existing direct/runtime guards")
            if key.endpoint in self._active:
                raise SessionLeaseBusy("Scan HTTP lease requires common endpoint admission")
            obsolete = [
                self._idle.pop(old_key)
                for old_key in tuple(self._idle)
                if old_key.endpoint == key.endpoint and old_key != key
            ]
            _close_sync_all(obsolete)
            pool = self._idle.pop(key, None)
            if pool is not None and not _sync_idle_alive(pool):
                pool.close()
                pool = None
                self._stats["stale"] += 1
            if pool is None:
                pool = self.factory(key)
                self._stats["misses"] += 1
            else:
                self._stats["hits"] += 1
            if pool.proxy is not None:
                pool.close()
                raise SessionReuseUnavailable("Scan HTTP reuse does not retain proxy clients")
            try:
                tls_matches = (
                    not any(scheme == "https" for scheme, *_ in key.scopes) or pool._target_context() is key.tls.value
                )
            except BaseException:
                # The pool was removed from idle (or newly constructed), but
                # has no active lease yet. A changed/broken certificate file
                # must not orphan its existing sockets on validation failure.
                try:
                    _close_sync_all([pool])
                except BaseException:
                    pass
                raise
            if not tls_matches:
                pool.close()
                raise SessionReuseUnavailable("Scan synchronous TLS context differs from its reuse key")
            lease = SyncHttpLease(self, key, pool)
            self._active[key.endpoint] = lease
            return lease

    def _release(self, lease: SyncHttpLease, *, reusable: bool) -> None:
        close = []
        with self._lock:
            self._active.pop(lease.key.endpoint, None)
            if self._closed or not reusable or not self.capacity or not async_detection_allowed(self.args):
                close.append(lease.client)
            else:
                # Different auth/TLS/route contexts never share a socket. Drop
                # any older idle context on this endpoint before caching it.
                for key in tuple(self._idle):
                    if key.endpoint == lease.key.endpoint:
                        close.append(self._idle.pop(key))
                self._idle[lease.key] = lease.client
                while len(self._idle) > self.capacity:
                    close.append(self._idle.popitem(last=False)[1])
                    self._stats["evictions"] += 1
        try:
            _close_sync_all(close)
        except BaseException:
            with self._lock:
                cached = self._idle.pop(lease.key, None) if self._idle.get(lease.key) is lease.client else None
            if cached is not None:
                try:
                    _close_sync_all([cached])
                except BaseException:
                    pass
            raise

    def invalidate(self, endpoint: tuple[str, int]) -> None:
        close = []
        with self._lock:
            if endpoint in self._active:
                raise SessionLeaseBusy("invalidate HTTP only after obtaining endpoint admission")
            for key in tuple(self._idle):
                if key.endpoint == endpoint:
                    close.append(self._idle.pop(key))
                    self._stats["invalidations"] += 1
        _close_sync_all(close)

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {**self._stats, "active": len(self._active), "idle": len(self._idle), "capacity": self.capacity}

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            clients = list(self._idle.values()) + [lease.client for lease in self._active.values()]
            self._idle.clear()
            self._active.clear()
        _close_sync_all(clients)


class NativeHttpLease:
    def __init__(self, owner: NativeScanHttpSessions, key: ScanHttpSessionKey, client: NativeApiHttp) -> None:
        self.owner, self.key, self.client = owner, key, client
        self._released = False

    async def __aenter__(self) -> NativeApiHttp:
        return self.client

    async def __aexit__(self, kind: Any, *_: Any) -> None:
        await self.release(reusable=kind is None)

    async def release(self, *, reusable: bool = True) -> None:
        if not self._released:
            self._released = True
            await self.owner._release(self, reusable=reusable)


class NativeScanHttpSessions:
    """Loop-confined leases with awaited eviction; no proxy pooling candidate."""

    def __init__(
        self,
        *,
        args: object,
        workers: int,
        idle_fd_allowance: int,
        factory: Callable[[ScanHttpSessionKey], NativeApiHttp],
        max_idle: int | None = None,
    ) -> None:
        self.loop = asyncio.get_running_loop()
        self.capacity = _capacity(workers if max_idle is None else max_idle, workers, idle_fd_allowance, 1)
        self.args, self.factory = args, factory
        self._idle: OrderedDict[ScanHttpSessionKey, NativeApiHttp] = OrderedDict()
        self._active: dict[tuple[str, int], NativeHttpLease] = {}
        self._closed = False
        self._stats = dict(hits=0, misses=0, evictions=0, invalidations=0)

    def _check_loop(self) -> None:
        if asyncio.get_running_loop() is not self.loop:
            raise SessionReuseUnavailable("Scan native HTTP clients cannot cross event loops")

    async def acquire(self, key: ScanHttpSessionKey) -> NativeHttpLease:
        self._check_loop()
        if self._closed:
            raise SessionReuseUnavailable("Scan HTTP session registry is closed")
        if not async_detection_allowed(self.args):
            raise SessionReuseUnavailable("Scan HTTP reuse follows existing direct/runtime guards")
        if key.endpoint in self._active:
            raise SessionLeaseBusy("Scan HTTP lease requires common endpoint admission")
        obsolete = [old_key for old_key in self._idle if old_key.endpoint == key.endpoint and old_key != key]
        pool = self._idle.pop(key, None)
        if pool is None:
            pool = self.factory(key)
            self._stats["misses"] += 1
        else:
            self._stats["hits"] += 1
        if any(scheme == "https" for scheme, *_ in key.scopes) and pool.ssl_context is not key.tls.value:
            await _close_native_all([pool])
            raise SessionReuseUnavailable("Scan native TLS context differs from its reuse key")
        lease = NativeHttpLease(self, key, pool)
        self._active[key.endpoint] = lease
        close = [self._idle.pop(old_key) for old_key in obsolete]
        try:
            await _close_native_all(close)
        except BaseException:
            self._active.pop(key.endpoint, None)
            lease._released = True
            try:
                await _close_native_all([lease.client])
            except BaseException:
                pass
            raise
        return lease

    async def _release(self, lease: NativeHttpLease, *, reusable: bool) -> None:
        self._check_loop()
        self._active.pop(lease.key.endpoint, None)
        close = []
        if self._closed or not reusable or not self.capacity or not async_detection_allowed(self.args):
            close.append(lease.client)
        else:
            for key in tuple(self._idle):
                if key.endpoint == lease.key.endpoint:
                    close.append(self._idle.pop(key))
            self._idle[lease.key] = lease.client
            while len(self._idle) > self.capacity:
                close.append(self._idle.popitem(last=False)[1])
                self._stats["evictions"] += 1
        try:
            await _close_native_all(close)
        except BaseException:
            cached = self._idle.pop(lease.key, None) if self._idle.get(lease.key) is lease.client else None
            if cached is not None:
                try:
                    await _close_native_all([cached])
                except BaseException:
                    pass
            raise

    async def invalidate(self, endpoint: tuple[str, int]) -> None:
        self._check_loop()
        if endpoint in self._active:
            raise SessionLeaseBusy("invalidate HTTP only after obtaining endpoint admission")
        close = []
        for key in tuple(self._idle):
            if key.endpoint == endpoint:
                close.append(self._idle.pop(key))
                self._stats["invalidations"] += 1
        await _close_native_all(close)

    def stats(self) -> dict[str, int]:
        self._check_loop()
        return {**self._stats, "active": len(self._active), "idle": len(self._idle), "capacity": self.capacity}

    async def close(self) -> None:
        self._check_loop()
        self._closed = True
        clients = list(self._idle.values()) + [lease.client for lease in self._active.values()]
        self._idle.clear()
        self._active.clear()
        await _close_native_all(clients)
