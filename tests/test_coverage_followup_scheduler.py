"""Opt-in bounded scheduler lifecycle regressions with inert local jobs."""

from __future__ import annotations

import os
import threading
import time

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run scheduler lifecycle follow-up", allow_module_level=True)

from redposture_core.scheduler import BoundedScheduler, SharedNestedScheduler  # noqa: E402


def _source_that_fails_after_worker_finishes(worker_finished: threading.Event):
    yield 7
    assert worker_finished.wait(timeout=2)
    # Let the worker publish its outcome before the coordinator asks for the
    # next source item. The source failure must not discard that queued result.
    time.sleep(0.02)
    raise LookupError("controlled iterator failure")


@pytest.mark.parametrize("scheduler_kind", ["bounded", "shared"], ids=["bounded", "nested-shared"])
def test_source_failure_is_reported_after_already_submitted_result(scheduler_kind: str) -> None:
    worker_finished = threading.Event()
    scheduler = (
        BoundedScheduler[int, int](max_workers=1, max_inflight=2)
        if scheduler_kind == "bounded"
        else SharedNestedScheduler(max_workers=1)
    )

    def worker(value: int) -> int:
        worker_finished.set()
        return value * 10

    try:
        results = scheduler.iter_completed(_source_that_fails_after_worker_finishes(worker_finished), worker)
        assert next(results) == (7, 70)
        with pytest.raises(LookupError, match="controlled iterator failure"):
            next(results)
    finally:
        if isinstance(scheduler, SharedNestedScheduler):
            scheduler.close()


def test_expanding_scheduler_runs_pending_child_before_reporting_source_failure() -> None:
    worker_finished = threading.Event()
    scheduler = BoundedScheduler[int, int](max_workers=1, max_inflight=2)

    def worker(value: int) -> int:
        if value == 7:
            worker_finished.set()
        return value

    results = scheduler.iter_expanding(
        _source_that_fails_after_worker_finishes(worker_finished),
        worker,
        lambda item, _result: (item + 1,) if item == 7 else (),
    )

    assert next(results) == (7, 7)
    assert next(results) == (8, 8)
    with pytest.raises(LookupError, match="controlled iterator failure"):
        next(results)


@pytest.mark.parametrize("workers", [1, 2])
def test_paused_scheduler_drains_active_generator_before_reporting_source_failure(workers: int) -> None:
    worker_finished = threading.Event()
    scheduler = BoundedScheduler[int, int](max_workers=workers, max_inflight=2)

    def worker(value: int):
        worker_finished.set()
        yield 0
        return value * 10

    results = scheduler.iter_paused(
        _source_that_fails_after_worker_finishes(worker_finished),
        worker,
    )

    assert next(results) == (7, 70)
    with pytest.raises(LookupError, match="controlled iterator failure"):
        next(results)


def test_shared_dynamic_scheduler_preserves_completed_parent_and_child_on_source_failure() -> None:
    worker_finished = threading.Event()
    observed = []

    def worker(value: int) -> int:
        worker_finished.set()
        return value * 10

    def completed(item: int, value: int):
        observed.append((item, value))
        return (8,) if item == 7 else ()

    scheduler = SharedNestedScheduler(max_workers=1)
    try:
        with pytest.raises(LookupError, match="controlled iterator failure"):
            scheduler.run_dynamic(_source_that_fails_after_worker_finishes(worker_finished), worker, completed)
    finally:
        scheduler.close()

    assert observed == [(7, 70), (8, 80)]


@pytest.mark.parametrize("scheduler_kind", ["bounded", "shared"])
def test_source_keyboard_interrupt_does_not_wait_for_pending_worker(scheduler_kind: str) -> None:
    started = threading.Event()
    release = threading.Event()
    completed = threading.Event()
    scheduler = (
        BoundedScheduler[int, int](max_workers=1, max_inflight=2)
        if scheduler_kind == "bounded"
        else SharedNestedScheduler(max_workers=1)
    )
    interruption = KeyboardInterrupt()

    def source():
        yield 1
        assert started.wait(2)
        raise interruption

    def worker(value: int) -> int:
        started.set()
        try:
            assert release.wait(5)
            return value
        finally:
            completed.set()

    results = scheduler.iter_completed(source(), worker)
    try:
        with pytest.raises(KeyboardInterrupt) as raised:
            next(results)
        assert raised.value is interruption
        assert not completed.is_set()
    finally:
        release.set()
        assert completed.wait(2)
        results.close()
        if isinstance(scheduler, SharedNestedScheduler):
            scheduler.close()
