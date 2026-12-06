"""Loop-owned detect resources close once, after task drain on every exit."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Iterator

import pytest

from redposture_core.async_detection import AsyncDetectScheduler


class CleanupProbe:
    def __init__(self, *, error: BaseException | None = None):
        self.active: set[int] = set()
        self.finished: set[int] = set()
        self.detect_loops: list[asyncio.AbstractEventLoop] = []
        self.cleanup_loops: list[asyncio.AbstractEventLoop] = []
        self.cleanup_threads: list[int] = []
        self.active_at_cleanup: list[set[int]] = []
        self.live_detect_at_cleanup: list[set[str]] = []
        self.done = threading.Event()
        self.error = error

    async def close(self):
        self.cleanup_loops.append(asyncio.get_running_loop())
        self.cleanup_threads.append(threading.get_ident())
        self.active_at_cleanup.append(set(self.active))
        self.live_detect_at_cleanup.append(
            {
                task.get_coro().__qualname__
                for task in asyncio.all_tasks()
                if not task.done()
                and task is not asyncio.current_task()
                and "AsyncDetectScheduler.iter_completed" in task.get_coro().__qualname__
            }
        )
        try:
            assert not self.active, "cleanup raced a detect task's finally"
            assert all(loop is self.cleanup_loops[0] for loop in self.detect_loops)
            # The callback must be awaited, not just called or scheduled for
            # loop shutdown. Verify it may yield on its owning loop.
            await asyncio.sleep(0)
            assert not self.active
            if self.error is not None:
                raise self.error
        finally:
            self.done.set()

    async def detect(self, item):
        self.detect_loops.append(asyncio.get_running_loop())
        self.active.add(item)
        try:
            await asyncio.sleep(0)
            return item * 2
        finally:
            self.active.remove(item)
            self.finished.add(item)

    def assert_closed_once(self):
        assert self.done.wait(2), "scheduler never awaited detect_cleanup"
        assert len(self.cleanup_loops) == len(self.cleanup_threads) == 1
        assert self.cleanup_threads[0] != threading.get_ident()
        assert self.active_at_cleanup == [set()]
        assert self.live_detect_at_cleanup == [set()]
        assert all(loop is self.cleanup_loops[0] for loop in self.detect_loops)
        assert not self.active


@pytest.mark.parametrize("count", [0, 7])
@pytest.mark.parametrize("inline", [False, True])
def test_cleanup_after_complete_or_empty_source_runs_once_on_detect_loop(count, inline):
    probe = CleanupProbe()
    scheduler = AsyncDetectScheduler(detect_workers=3, deep_workers=2)
    stream = scheduler.iter_completed(
        range(count),
        probe.detect,
        lambda item, value: value,
        inline_finish=(lambda item, value: True) if inline else None,
        detect_cleanup=probe.close,
    )
    assert dict(stream) == {item: item * 2 for item in range(count)}
    stream.close()
    stream.close()
    probe.assert_closed_once()
    assert probe.finished == set(range(count))


@pytest.mark.parametrize("external_cancel", [False, True])
def test_cleanup_waits_for_cancelled_detect_finally_and_runs_exactly_once(external_cancel):
    probe = CleanupProbe()
    cancel = threading.Event()
    blockers_started = threading.Event()

    async def detect(item):
        probe.detect_loops.append(asyncio.get_running_loop())
        probe.active.add(item)
        try:
            if item == 0:
                while len(probe.active) < 3:
                    await asyncio.sleep(0)
                blockers_started.set()
                return item
            await asyncio.Event().wait()
            pytest.fail("blocked detect returned without cancellation")
        finally:
            # Cleanup must wait for async finally bodies, not merely send a
            # cancellation signal and close the loop immediately.
            await asyncio.sleep(0)
            probe.active.remove(item)
            probe.finished.add(item)

    stream = AsyncDetectScheduler(detect_workers=3, deep_workers=1).iter_completed(
        range(3), detect, lambda item, value: value, cancel_event=cancel, detect_cleanup=probe.close
    )
    assert next(stream) == (0, 0) and blockers_started.is_set()
    if external_cancel:
        cancel.set()
        assert list(stream) == []
    else:
        stream.close()
    probe.assert_closed_once()
    assert probe.finished == {0, 1, 2}
    stream.close()
    assert len(probe.cleanup_loops) == 1


@pytest.mark.parametrize("where", ["detect", "finish", "source"])
@pytest.mark.parametrize("cleanup_fails", [False, True])
def test_primary_failure_is_preserved_if_cleanup_also_fails(where, cleanup_fails):
    primary = ValueError(f"original {where} failure")
    cleanup_error = RuntimeError("secondary cleanup failure") if cleanup_fails else None
    probe = CleanupProbe(error=cleanup_error)

    def source() -> Iterator[int]:
        yield 0
        if where == "source":
            raise primary

    async def detect(item):
        probe.detect_loops.append(asyncio.get_running_loop())
        probe.active.add(item)
        try:
            await asyncio.sleep(0)
            if where == "detect":
                raise primary
            return item
        finally:
            try:
                await asyncio.sleep(0)
            finally:
                # A sibling's source failure may cancel this task while it is
                # already in its normal async finally. The fixture's ownership
                # marker must still be released; task drain cannot replay an
                # interrupted finally body for application code.
                probe.active.remove(item)
                probe.finished.add(item)

    def finish(item, value):
        if where == "finish":
            raise primary
        return value

    stream = AsyncDetectScheduler(detect_workers=2, deep_workers=1).iter_completed(
        source(), detect, finish, detect_cleanup=probe.close
    )
    with pytest.raises(ValueError) as raised:
        list(stream)
    assert raised.value is primary
    probe.assert_closed_once()
    stream.close()
    assert len(probe.cleanup_loops) == 1


def test_cleanup_failure_without_primary_error_is_reported_once():
    failure = RuntimeError("cleanup failed")
    probe = CleanupProbe(error=failure)
    stream = AsyncDetectScheduler(detect_workers=1, deep_workers=1).iter_completed(
        (), probe.detect, lambda item, value: value, detect_cleanup=probe.close
    )
    with pytest.raises(RuntimeError) as raised:
        list(stream)
    assert raised.value is failure
    probe.assert_closed_once()
    stream.close()
    assert len(probe.cleanup_loops) == 1
