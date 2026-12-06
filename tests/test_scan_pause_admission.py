"""Socket-free Scan pauses release origin ownership without overlapping I/O."""

from __future__ import annotations

import asyncio
import socket
from types import SimpleNamespace

import pytest

from redposture_core.async_detection import AsyncDetectScheduler
from redposture_core.detect_backoff import current_detect_origin, detect_backoff, retain_detect_slot
from redposture_core.scan_admission import AsyncOriginAdmission, OriginGate


@pytest.mark.parametrize(
    "socket_free,retained,child",
    [(True, False, False), (False, False, False), (True, True, False), (True, False, True)],
)
@pytest.mark.parametrize("inflight", [1, 2, 6])
def test_origin_yields_only_on_an_owned_socket_free_pause(socket_free, retained, child, inflight):
    gate = OriginGate()
    events = []
    active = peak = 0

    async def detect(job):
        nonlocal active, peak
        admission = AsyncOriginAdmission(gate, ("qa", 80))
        token = current_detect_origin.set(admission)
        try:
            await admission.acquire()
            for attempt in range(2):
                active += 1
                peak = max(peak, active)
                events.append((job, attempt))
                await asyncio.sleep(0.001)
                active -= 1
                if attempt == 0:
                    if retained:
                        retain_detect_slot()
                    pause = detect_backoff(0.01, socket_free=socket_free)
                    await (asyncio.create_task(pause) if child else pause)
            return job
        finally:
            current_detect_origin.reset(token)
            admission.release()

    got = list(
        AsyncDetectScheduler(detect_workers=2, deep_workers=1, max_inflight=inflight).iter_completed(
            range(6), detect, lambda job, value: value
        )
    )
    assert sorted(got) == [(i, i) for i in range(6)]
    assert peak == 1 and active == 0 and gate.origin_count == 0
    assert ((1, 0) in events[: events.index((0, 1))]) is (socket_free and not retained and not child and inflight > 1)


@pytest.mark.parametrize("grant_first", [False, True])
def test_origin_cancellation_before_and_after_grant_does_not_leak(grant_first):
    async def run():
        gate = OriginGate()
        owner = AsyncOriginAdmission(gate, ("qa", 80))
        waiting = AsyncOriginAdmission(gate, ("qa", 80))
        await owner.acquire()
        task = asyncio.create_task(waiting.acquire())
        await asyncio.sleep(0)
        if grant_first:
            owner.release()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        owner.release()
        assert gate.origin_count == 0
        gate.close()

    asyncio.run(run())


def test_http_continuation_checks_socket_ownership_before_releasing(monkeypatch):
    from redposture_core import detection_io

    calls = []

    async def pause(seconds, *, socket_free):
        calls.append(socket_free)

    monkeypatch.setattr(detection_io, "detect_backoff", pause)

    def steps():
        yield detection_io.DetectDelay(0.2)
        return 42

    for http in (None, SimpleNamespace(socket_free=lambda: False), SimpleNamespace(socket_free=lambda: True)):
        assert asyncio.run(detection_io.run_async(steps(), http, {})) == 42
    assert calls == [False, False, True]


def test_unclaimed_raw_socket_prevents_http_socket_free_pause():
    from redposture_core.clients.async_retained_socket import RetainedSocketIO
    from redposture_core.clients.http_handoff import HttpHandoffBudget, RetainedDetectionHttp

    async def run():
        http = RetainedDetectionHttp(budget=HttpHandoffBudget(1), timeout=1, retries=0, max_bytes=1024)
        http._io = RetainedSocketIO()
        left, right = socket.socketpair()
        try:
            http._io.sockets[left] = None
            assert http.socket_free() is False
            left.close()
            assert http.socket_free() is True
        finally:
            await http.close()
            right.close()

    asyncio.run(run())


def test_origin_wait_cannot_consume_an_existing_http_request_deadline():
    import time

    from redposture_core.clients.async_http_detect import AsyncDetectionHttp
    from redposture_core.clients.http_api import HttpResponse

    gate = OriginGate()
    attempts = []

    class RetryingHTTP(AsyncDetectionHttp):
        async def _once(
            self, url: str, timeout: float, headers: dict[str, str], *, method: str = "GET", body: bytes | None = None
        ) -> HttpResponse:
            assert method == "GET" and body is None
            attempts.append(url)
            if len(attempts) == 1:
                raise ConnectionResetError("connection reset")
            return HttpResponse(200, b"ok", {})

    async def detect(job):
        admission = AsyncOriginAdmission(gate, ("qa", 80))
        token = current_detect_origin.set(admission)
        try:
            await admission.acquire()
            if job == 1:
                # If admitted during the first request's backoff, this
                # unrelated operation consumes its remaining .5s deadline.
                await asyncio.sleep(0.6)
                return 200
            async with RetryingHTTP(timeout=0.5, retries=1, max_bytes=1024) as http:
                response = await http.get("http://qa/", deadline=time.monotonic() + 0.5)
                return response.status
        finally:
            current_detect_origin.reset(token)
            admission.release()

    got = list(
        AsyncDetectScheduler(detect_workers=2, deep_workers=1, max_inflight=2).iter_completed(
            [0, 1], detect, lambda job, value: value
        )
    )
    assert sorted(got) == [(0, 200), (1, 200)]
    assert len(attempts) == 2 and gate.origin_count == 0
