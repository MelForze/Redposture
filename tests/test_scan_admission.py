"""Per-origin scan admission without occupying blocked worker slots."""

from __future__ import annotations

import asyncio
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from redposture_core.scan_admission import OriginGate


def test_first_owner_and_independent_origin_are_immediately_ready():
    gate = OriginGate()
    first = gate.acquire(("host", 80))
    waiting = gate.acquire(("host", 80))
    other_port = gate.acquire(("host", 443))
    other_host = gate.acquire(("other", 80))
    assert first.future.result(timeout=0) is None and first.granted
    assert not waiting.future.done() and not waiting.granted
    assert other_port.granted and other_host.granted
    assert gate.origin_count == 3
    first.close()
    assert waiting.future.result(timeout=0) is None and waiting.granted
    for lease in (waiting, other_port, other_host):
        lease.close()
    assert gate.origin_count == 0


def test_fifo_withdraw_and_future_cancel_do_not_lose_the_next_token():
    gate = OriginGate()
    owner, withdrawn, cancelled, next_owner = [gate.acquire(("host", 80)) for _ in range(4)]
    withdrawn.close()
    assert cancelled.future.cancel()
    assert withdrawn.closed and cancelled.closed
    assert withdrawn.future.cancelled() and cancelled.future.cancelled()
    assert not next_owner.future.done()
    owner.close()
    assert next_owner.granted and next_owner.future.done()
    owner.close()
    assert next_owner.granted
    next_owner.close()
    assert gate.origin_count == 0


def test_completed_future_cannot_cancel_its_still_owned_token():
    gate = OriginGate()
    owner = gate.acquire(("host", 80))
    waiting = gate.acquire(("host", 80))
    assert not owner.future.cancel()
    assert owner.granted and not waiting.future.done()
    owner.close()
    assert waiting.granted
    waiting.close()
    assert gate.origin_count == 0


def test_close_cancels_waiters_and_future_acquisitions_without_resurrection():
    gate = OriginGate()
    owner = gate.acquire(("host", 80))
    waiting = gate.acquire(("host", 80))
    gate.close()
    assert gate.closed and gate.origin_count == 0
    assert owner.closed and waiting.closed and waiting.future.cancelled()
    owner.close()
    waiting.close()
    gate.close()
    rejected = gate.acquire(("new", 443))
    assert rejected.closed and rejected.future.cancelled()
    assert gate.origin_count == 0


def test_idle_origin_keys_are_not_historical_cache():
    gate = OriginGate()
    for i in range(10_000):
        owner = gate.acquire((f"host{i}", 80))
        waiting = gate.acquire((f"host{i}", 80))
        assert waiting.future.cancel()
        owner.close()
        assert gate.origin_count == 0


def test_reentrant_readiness_callbacks_drain_iteratively_not_recursively():
    gate = OriginGate()
    owner = gate.acquire(("host", 80))
    waiting = [gate.acquire(("host", 80)) for _ in range(3000)]
    order = []
    for i, lease in enumerate(waiting):

        def ready(future, index=i, current=lease):
            assert future.result() is None
            order.append(index)
            current.close()

        lease.future.add_done_callback(ready)
    owner.close()
    assert order == list(range(3000))
    assert gate.origin_count == 0
    assert all(lease.closed for lease in waiting)


def test_callback_can_reenter_another_origin_without_blocking_publication():
    gate = OriginGate()
    owner = gate.acquire(("host", 80))
    waiting = gate.acquire(("host", 80))
    called = []

    def ready(_):
        other = gate.acquire(("other", 443))
        other.future.add_done_callback(lambda future: called.append(future.result()))
        # The iterative drain will publish this newly admitted origin after
        # this callback returns, rather than recursing through callbacks.
        other.future.add_done_callback(lambda _: other.close())
        waiting.close()

    waiting.future.add_done_callback(ready)
    owner.close()
    assert called == [None] and gate.origin_count == 0


def test_asyncio_wrap_future_cancellation_withdraws_queued_lease():
    async def scenario():
        gate = OriginGate()
        owner = gate.acquire(("host", 80))
        cancelled = gate.acquire(("host", 80))
        following = gate.acquire(("host", 80))
        wrapped = asyncio.wrap_future(cancelled.future)
        wrapped.cancel()
        for _ in range(3):
            await asyncio.sleep(0)
        assert cancelled.closed and cancelled.future.cancelled()
        owner.close()
        assert await asyncio.wrap_future(following.future) is None
        following.close()
        assert gate.origin_count == 0

    asyncio.run(scenario())


def test_future_cancel_racing_grant_publication_returns_token(monkeypatch):
    gate = OriginGate()
    owner = gate.acquire(("host", 80))
    cancelled = gate.acquire(("host", 80))
    following = gate.acquire(("host", 80))
    publishing = threading.Event()
    allow_publish = threading.Event()
    original = cancelled.future.set_result
    errors = []

    def set_result(value):
        publishing.set()
        assert allow_publish.wait(2)
        original(value)

    monkeypatch.setattr(cancelled.future, "set_result", set_result)

    def release():
        try:
            owner.close()
        except BaseException as exc:
            errors.append(exc)

    releaser = threading.Thread(target=release)
    canceler = threading.Thread(target=cancelled.future.cancel)
    releaser.start()
    assert publishing.wait(2)
    canceler.start()
    deadline = time.monotonic() + 2
    while not cancelled.future.cancelled() and time.monotonic() < deadline:
        time.sleep(0.001)
    assert cancelled.future.cancelled()
    allow_publish.set()
    releaser.join(2)
    canceler.join(2)
    assert not releaser.is_alive() and not canceler.is_alive() and not errors
    assert cancelled.closed and following.granted
    following.close()
    assert gate.origin_count == 0


def test_competing_threads_never_own_one_origin_simultaneously():
    gate = OriginGate()
    lock = threading.Lock()
    active = {}

    def work(worker):
        for i in range(200):
            key = (f"host{(worker + i) % 4}", 80)
            lease = gate.acquire(key)
            try:
                lease.future.result(timeout=3)
                with lock:
                    active[key] = active.get(key, 0) + 1
                    assert active[key] == 1
                time.sleep(0)
                with lock:
                    active[key] -= 1
            finally:
                lease.close()

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(work, range(8)))
    assert gate.origin_count == 0 and not any(active.values())
