"""Cooperative, cancellation-safe per-origin admission for scan only.

A lease's Future is a readiness notification, never a worker-blocking lock.
Only its owner may start a probe after readiness and must close the lease in
its finally block. Idle origins are removed rather than cached across targets.
"""

from __future__ import annotations

import asyncio
import threading
import weakref
from collections import OrderedDict, deque
from concurrent.futures import Future, InvalidStateError
from dataclasses import dataclass, field
from typing import Any

Origin = tuple[str, int]


class OriginLease:
    def __init__(self, gate: OriginGate, origin: Origin) -> None:
        self._gate = gate
        self.origin = origin
        self.future: Future[None] = Future()
        self._closed = False
        self._granted = False
        reference = weakref.ref(self)

        def cancelled(future: Future[None]) -> None:
            lease = reference()
            if future.cancelled() and lease is not None:
                lease.close()

        self.future.add_done_callback(cancelled)

    @property
    def closed(self) -> bool:
        with self._gate._lock:
            return self._closed

    @property
    def granted(self) -> bool:
        with self._gate._lock:
            return self._granted and not self._closed

    def close(self) -> None:
        self._gate._release(self)


@dataclass
class _OriginState:
    owner: OriginLease | None = None
    waiters: OrderedDict[OriginLease, None] = field(default_factory=OrderedDict)


class OriginGate:
    """One outstanding logical probe per exact (host, port).

    The scheduler bounds the number of leases. The gate stores only active or
    queued origins; it does not retain historical targets. Standard Future.cancel
    withdraws a queued lease automatically, including asyncio.wrap_future cancel.
    Future callbacks must be nonblocking, as with the scheduler's wake callbacks.
    They may reenter this gate; notification draining is iterative, not recursive.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._origins: dict[Origin, _OriginState] = {}
        self._notifications: deque[OriginLease] = deque()
        self._publisher: object | None = None
        self._closed = False

    @property
    def origin_count(self) -> int:
        with self._lock:
            return len(self._origins)

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._closed

    def acquire(self, origin: Origin) -> OriginLease:
        lease = OriginLease(self, origin)
        with self._lock:
            if self._closed:
                lease._closed = True
            else:
                state = self._origins.setdefault(origin, _OriginState())
                if state.owner is None:
                    state.owner = lease
                    lease._granted = True
                    self._notifications.append(lease)
                else:
                    state.waiters[lease] = None
        if lease.closed:
            lease.future.cancel()
        self._drain()
        return lease

    def _next_locked(self, origin: Origin, state: _OriginState) -> None:
        while state.waiters:
            candidate, _ = state.waiters.popitem(last=False)
            if candidate._closed or candidate.future.cancelled():
                candidate._closed = True
                continue
            candidate._granted = True
            state.owner = candidate
            self._notifications.append(candidate)
            return
        if self._origins.get(origin) is state:
            del self._origins[origin]

    def _release_locked(self, lease: OriginLease) -> None:
        if lease._closed:
            return
        lease._closed = True
        state = self._origins.get(lease.origin)
        if state is None:
            return
        if state.owner is lease:
            state.owner = None
            self._next_locked(lease.origin, state)
        else:
            state.waiters.pop(lease, None)

    def _release(self, lease: OriginLease) -> None:
        with self._lock:
            self._release_locked(lease)
        # A concurrent publication either wins before close or observes the
        # closed lease. Queued futures are cancelled even on explicit withdraw.
        lease.future.cancel()
        self._drain()

    def _drain(self) -> None:
        marker = object()
        with self._lock:
            if self._publisher is not None:
                return
            self._publisher = marker
        try:
            while True:
                with self._lock:
                    if not self._notifications:
                        self._publisher = None
                        return
                    lease = self._notifications.popleft()
                    state = self._origins.get(lease.origin)
                    if self._closed or lease._closed or state is None or state.owner is not lease:
                        continue
                    try:
                        # Linearize completion with close. RLock permits the
                        # readiness callbacks to reenter acquire/close; their
                        # next grants enter this queue instead of recursing.
                        lease.future.set_result(None)
                    except InvalidStateError:
                        # Future.cancel can win without the gate lock. Its
                        # callback may be waiting here; releasing is idempotent.
                        self._release_locked(lease)
        finally:
            with self._lock:
                if self._publisher is marker:
                    self._publisher = None

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            leases = [
                lease
                for state in self._origins.values()
                for lease in ((state.owner,) if state.owner is not None else ()) + tuple(state.waiters)
            ]
            self._origins.clear()
            self._notifications.clear()
            for lease in leases:
                lease._closed = True
        for lease in leases:
            lease.future.cancel()


class AsyncOriginAdmission:
    """One task's resumable origin ownership, only at socket-free boundaries.

    Initial admission precedes any transport. Retry admission is called only
    by detect_backoff after its explicit socket-free/retained/owner guards.
    Waiting for an origin must not retain an IO slot needed by its current
    owner. Job credits remain bounded by the existing scheduler.
    """

    def __init__(self, gate: OriginGate, origin: Origin) -> None:
        self.gate = gate
        self.origin = origin
        self.owner: asyncio.Task[Any] | None = asyncio.current_task()
        self._lease: OriginLease | None = None

    async def acquire(self) -> None:
        from .detect_backoff import current_detect_lease

        if self._lease is not None:
            raise RuntimeError("origin admission is already held")
        self._lease = self.gate.acquire(self.origin)
        slot = current_detect_lease.get()
        paused = (
            not self._lease.future.done()
            and slot is not None
            and slot.held
            and slot.owner is asyncio.current_task()
            and not slot.retained_socket
        )
        if paused:
            assert slot is not None
            slot.release()
            slot.replace_waiter()
        try:
            await asyncio.wrap_future(self._lease.future)
            if paused:
                assert slot is not None
                await slot.acquire()
        except BaseException:
            self.release()
            raise

    def release(self) -> None:
        if self._lease is not None:
            self._lease.close()
            self._lease = None
