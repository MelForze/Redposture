"""Cancellation bridge between VMware API session owners and bounded scheduling."""

from __future__ import annotations

import threading
import time
from contextvars import ContextVar
from typing import Any

CURRENT_RUN: ContextVar[VmwareRun | None] = ContextVar("vmware_run", default=None)


class VmwareRun:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._owners: dict[Any, threading.Event] = {}
        self._cancelled = False

    def register(self, client: Any) -> None:
        with self._lock:
            self._owners[client] = threading.Event()
            cancelled = self._cancelled
        if cancelled:
            client.cancelled = True
            client.pool.close()

    def finish(self, client: Any) -> None:
        with self._lock:
            event = self._owners.pop(client, None)
        if event is not None:
            event.set()

    def cancel(self) -> None:
        with self._lock:
            self._cancelled = True
            owners = list(self._owners.items())
        for client, _done in owners:
            client.cancelled = True
            client.pool.close()
        deadline = time.monotonic() + 8.0
        for _client, done in owners:
            done.wait(max(0.0, deadline - time.monotonic()))
