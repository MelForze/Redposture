"""Command-owned direct native HTTP reuse, bounded by spare startup FDs.

This never lowers the selected fixed detect limit. Sync/proxy/other-protocol
jobs invalidate idle endpoint connections under Scan's common origin gate.
"""

from __future__ import annotations

import asyncio
import ssl
import threading
from concurrent.futures import Future
from typing import Any

from .clients.scan_api_async import NativeApiHttp
from .clients.scan_http_sessions import NativeScanHttpSessions, ScanHttpSessionKey, SessionReuseUnavailable


class ScanHttpReuse:
    def __init__(self, *, args: Any, workers: int, idle_fd_allowance: int) -> None:
        self.args = args
        self.workers = workers
        self.idle_fd_allowance = idle_fd_allowance
        self.route_context = object()
        self.loop: asyncio.AbstractEventLoop | None = None
        self.manager: NativeScanHttpSessions | None = None
        self._lock = threading.Lock()
        self._closed = False
        self._barriers: set[Future[None]] = set()
        self._final_stats: dict[str, int] | None = None

    def _manager(self) -> NativeScanHttpSessions:
        if self._closed:
            raise SessionReuseUnavailable("Scan HTTP command resources are closed")
        if self.manager is None:
            self.loop = asyncio.get_running_loop()
            self.manager = NativeScanHttpSessions(
                args=self.args,
                workers=self.workers,
                idle_fd_allowance=self.idle_fd_allowance,
                factory=lambda key: NativeApiHttp(args=self.args, timeout=key.timeout, ssl_context=key.tls.value),
            )
        return self.manager

    async def acquire(self, bases: tuple[str, ...], ns: Any, context: ssl.SSLContext | None) -> Any:
        scope = ScanHttpSessionKey.create(
            bases,
            tls_context=context,
            route_context=self.route_context,
            timeout=ns.timeout,
            retries=ns.retries,
        )
        return await self._manager().acquire(scope)

    async def invalidate(self, endpoint: tuple[str, int]) -> None:
        if self.manager is not None:
            await self.manager.invalidate(endpoint)

    def invalidate_from_worker(self, endpoint: tuple[str, int]) -> None:
        # Called only by the sync finish worker after its origin lease is
        # granted. The scheduler loop stays alive until these workers drain.
        with self._lock:
            if self._closed or self.manager is None:
                return
            assert self.loop is not None
            future = asyncio.run_coroutine_threadsafe(self.invalidate(endpoint), self.loop)
            self._barriers.add(future)
        try:
            future.result()
        finally:
            with self._lock:
                self._barriers.discard(future)

    async def close(self) -> None:
        with self._lock:
            self._closed = True
            barriers = tuple(self._barriers)
        # A cancelled scheduler must not strand a worker waiting for a future
        # submitted just as its loop stops accepting work.
        for future in barriers:
            future.cancel()
        if self.manager is not None:
            try:
                await self.manager.close()
            finally:
                self._final_stats = self.manager.stats()

    def stats(self) -> dict[str, int]:
        if self._final_stats is not None:
            return dict(self._final_stats)
        if self.manager is None:
            return {}
        try:
            if asyncio.get_running_loop() is self.loop:
                return self.manager.stats()
        except RuntimeError:
            pass
        return {"snapshot_pending": 1}
