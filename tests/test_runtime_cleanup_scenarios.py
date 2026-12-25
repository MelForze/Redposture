"""Opt-in lifecycle fault scenarios using only local inert fixtures."""

from __future__ import annotations

import os
import threading
from collections.abc import Generator, Iterator
from concurrent.futures import Future
from contextvars import ContextVar
from io import StringIO
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run opt-in lifecycle fault scenarios", allow_module_level=True)

from redposture_core import scheduler as scheduler_module  # noqa: E402
from redposture_core.console import Console  # noqa: E402
from redposture_core.progress import ProgressBar  # noqa: E402
from redposture_core.scheduler import BoundedScheduler, WorkPause  # noqa: E402


class _TTY(StringIO):
    def __init__(self) -> None:
        super().__init__()
        self.fail_next_write = False

    def isatty(self) -> bool:
        return True

    def write(self, text: str) -> int:
        if self.fail_next_write:
            self.fail_next_write = False
            raise BrokenPipeError("controlled TTY write failure")
        return super().write(text)


def test_progress_terminal_failure_releases_lock_for_close() -> None:
    stream = _TTY()
    progress = ProgressBar("scan", 3, stream=stream)
    progress.advance()
    stream.fail_next_write = True

    with pytest.raises(BrokenPipeError, match="controlled TTY write failure"):
        Console().plain("neutral local fixture", stream=stream)

    close_errors: list[BaseException] = []

    def close_progress() -> None:
        try:
            progress.close()
        except BaseException as exc:  # noqa: BLE001 - expose a worker-thread failure
            close_errors.append(exc)

    closer = threading.Thread(target=close_progress, daemon=True)
    closer.start()
    closer.join(timeout=1)
    assert not closer.is_alive(), "terminal failure left the progress lock held"
    assert close_errors == []


def test_nested_progress_restores_nearest_live_parent_after_out_of_order_close() -> None:
    stream = _TTY()
    outer = ProgressBar("outer", 3, stream=stream)
    outer.advance()
    middle = ProgressBar("middle", 3, stream=stream, allow_nested=True)
    middle.advance()
    inner = ProgressBar("inner", 3, stream=stream, allow_nested=True)
    inner.advance()

    # Closing a non-top parent keeps the nearest live child registered.
    middle.close()
    observed: list[str] = []
    original_inner_begin = inner.begin_output

    def record_inner_begin() -> bool:
        observed.append("inner")
        return original_inner_begin()

    inner.begin_output = record_inner_begin  # type: ignore[method-assign]
    Console().plain("child remains live", stream=stream)
    assert "child remains live" in stream.getvalue()
    assert observed == ["inner"]

    # Once the child closes, the still-live outer bar becomes the nearest one.
    inner.close()
    original_begin = outer.begin_output

    def record_outer_begin() -> bool:
        observed.append("outer")
        return original_begin()

    outer.begin_output = record_outer_begin  # type: ignore[method-assign]
    before = len(stream.getvalue())
    Console().plain("outer resumes", stream=stream)
    assert observed == ["inner", "outer"]
    assert "outer resumes\n\r" in stream.getvalue()[before:]
    assert "Running redposture against 3 targets" in stream.getvalue()[before:]
    outer.close()


def test_nested_progress_removed_parent_does_not_resurface_after_child_close() -> None:
    stream = _TTY()
    outer = ProgressBar("outer", 3, stream=stream)
    outer.advance()
    inner = ProgressBar("inner", 3, stream=stream, allow_nested=True)
    inner.advance()
    outer.close()

    observed: list[str] = []
    original_begin = inner.begin_output

    def record_inner_begin() -> bool:
        observed.append("inner")
        return original_begin()

    inner.begin_output = record_inner_begin  # type: ignore[method-assign]
    Console().plain("child remains live", stream=stream)
    assert observed == ["inner"]
    inner.close()

    # The closed outer object must not be revived as the active stream owner.
    before = len(stream.getvalue())
    Console().plain("no progress remains", stream=stream)
    assert stream.getvalue()[before:] == "no progress remains\n"


def test_nested_progress_close_failure_releases_stream_to_parent() -> None:
    stream = _TTY()
    outer = ProgressBar("outer", 5, stream=stream)
    outer.advance()
    inner = ProgressBar("inner", 3, stream=stream, allow_nested=True)
    inner.advance()
    stream.fail_next_write = True

    with pytest.raises(BrokenPipeError, match="controlled TTY write failure"):
        inner.close()
    before = len(stream.getvalue())
    Console().plain("outer resumes", stream=stream)
    assert not inner.enabled and outer.enabled
    assert "Running redposture against 5 targets" in stream.getvalue()[before:]
    outer.close()


def test_iter_paused_worker_error_survives_source_and_job_cleanup_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    context = ContextVar("cleanup-context", default="unset")
    closed: list[tuple[int, str]] = []
    pool_cancellations: list[bool] = []

    class RecordingPool(scheduler_module._DaemonWorkerPool[int, tuple[bool, Any]]):
        def cancel(self) -> None:
            pool_cancellations.append(True)
            super().cancel()

    monkeypatch.setattr(scheduler_module, "_DaemonWorkerPool", RecordingPool)

    class Source:
        def __init__(self) -> None:
            self.values = iter((0, 1))
            self.close_called = False

        def __iter__(self) -> Source:
            return self

        def __next__(self) -> int:
            return next(self.values)

        def close(self) -> None:
            self.close_called = True
            raise OSError("controlled source close failure")

    source = Source()

    def source_wakeup(_callback: object) -> None:
        if _callback is None:
            raise RuntimeError("controlled source deregistration failure")

    def worker(item: int) -> Generator[WorkPause, None, int]:
        token = context.set(f"job-{item}")
        try:
            if item == 0:
                yield 60
                return item
            raise ValueError("controlled primary worker failure")
        finally:
            closed.append((item, context.get()))
            context.reset(token)
            if item == 0:
                raise RuntimeError("controlled idle job close failure")

    scheduler = BoundedScheduler[int, int](max_workers=1, max_inflight=2)
    with pytest.raises(ValueError, match="controlled primary worker failure") as raised:
        list(scheduler.iter_paused(source, worker, poll_source=True, source_wakeup=source_wakeup))

    assert source.close_called
    assert set(closed) == {(0, "job-0"), (1, "job-1")}
    assert pool_cancellations == [True]
    notes = getattr(raised.value, "__notes__", [])
    assert any("source wakeup deregistration" in note for note in notes)
    assert any("owned source close" in note for note in notes)
    assert any("controlled idle job close failure" in note for note in notes)


def test_iter_paused_explicit_close_attempts_owned_source_and_all_idle_jobs() -> None:
    closed: list[int] = []
    parked_jobs_started: Future[None] = Future()

    class Source:
        def __init__(self) -> None:
            self.values = iter((0, 1, 2))
            self.close_called = False

        def __iter__(self) -> Source:
            return self

        def __next__(self) -> int:
            return next(self.values)

        def close(self) -> None:
            self.close_called = True
            raise OSError("controlled owned source close failure")

    source = Source()

    def worker(item: int) -> Generator[WorkPause, None, int]:
        try:
            if item == 2:
                parked_jobs_started.set_result(None)
            yield parked_jobs_started if item == 0 else 60
            return item
        finally:
            closed.append(item)
            if item == 1:
                raise RuntimeError("controlled idle job close failure")

    scheduler = BoundedScheduler[int, int](max_workers=1, max_inflight=3)
    results = scheduler.iter_paused(source, worker, poll_source=True)
    try:
        assert next(results) == (0, 0)
        with pytest.raises(OSError, match="controlled owned source close failure") as raised:
            results.close()
        assert source.close_called
        assert set(closed) == {0, 1, 2}
        notes = getattr(raised.value, "__notes__", [])
        assert any("paused job close" in note for note in notes)
    finally:
        results.close()


def test_iter_paused_does_not_close_caller_owned_source() -> None:
    closed: list[str] = []

    def source() -> Iterator[int]:
        try:
            yield 1
            yield 2
        finally:
            closed.append("source")

    def worker(item: int) -> Generator[WorkPause, None, int]:
        yield 0
        return item

    values = source()
    results = BoundedScheduler[int, int](max_workers=1, max_inflight=1).iter_paused(values, worker, poll_source=False)
    assert next(results) == (1, 1)
    results.close()
    assert closed == []
    values.close()
    assert closed == ["source"]
