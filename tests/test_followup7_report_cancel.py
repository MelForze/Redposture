"""Integrated producer, persisted-report, and cancellation regressions.

These tests use only inert in-memory audit records.  Set REDPOSTURE_INPUT_FUZZ=1
to run this Advanced-only failure-injection module.
"""

from __future__ import annotations

import errno
import json
import os
import threading
from types import SimpleNamespace
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline report cancellation cases", allow_module_level=True)

from redposture_core import stage_runtime as runtime  # noqa: E402


class _OwnedState:
    def __init__(self, host: str, closed: list[str]) -> None:
        self.host = host
        self.closed = closed


class _TwoProducerScheduler:
    """Run both neutral producers concurrently; release beta after alpha saves."""

    def __init__(self, *, saved_first: threading.Event | None = None, closed: list[str] | None = None) -> None:
        self.saved_first = saved_first
        self.closed = closed if closed is not None else []

    def iter_completed(self, items, run):
        items = list(items)

        # A generator makes close() observable through its finally block while
        # leaving the runner's ordinary iterator consumption and cleanup active.
        def outcomes():
            barrier = threading.Barrier(2)
            results: dict[str, Any] = {}
            errors: list[BaseException] = []

            def produce(item):
                try:
                    barrier.wait(timeout=5)
                    results[item[1]] = run(item)
                except BaseException as exc:  # carried back to the coordinator
                    errors.append(exc)

            workers = [threading.Thread(target=produce, args=(item,), daemon=True) for item in items]
            for worker in workers:
                worker.start()
            try:
                # Both producers complete together; the coordinator persists alpha
                # first and does not yield beta until alpha's durable flush.
                for worker in workers:
                    worker.join(timeout=5)
                if any(worker.is_alive() for worker in workers):
                    raise AssertionError("neutral producer did not finish")
                if errors:
                    raise errors[0]
                alpha = next(item for item in items if item[1] == "alpha")
                beta = next(item for item in items if item[1] == "beta")
                yield alpha, results["alpha"]
                if self.saved_first is not None:
                    assert self.saved_first.wait(timeout=5), "first JSONL row was not durably flushed"
                yield beta, results["beta"]
            finally:
                self.closed.append("outcomes")

        return outcomes()


def _record(ctx) -> runtime.AuditRecord:
    return runtime.AuditRecord(
        host=ctx.host,
        port=7000,
        module="fixture",
        service="fixture",
        status="open_no_auth",
        auth_required=False,
        extra={"producer": ctx.host},
    )


def _setup(monkeypatch: pytest.MonkeyPatch, path, *, scheduler: _TwoProducerScheduler):
    closed = scheduler.closed
    monkeypatch.setattr(runtime, "BoundedScheduler", lambda **_kwargs: scheduler)
    monkeypatch.setattr(runtime, "start_command_progress", lambda *_args, **_kwargs: _Progress())
    spec = runtime.ModuleAuditSpec(
        module="fixture",
        label="FIXTURE",
        default_port=7000,
        detect=_record,
        lifecycle_state_factory=lambda ctx: _OwnedState(ctx.host, closed),
        lifecycle_state_close=lambda state: closed.append(state.host),
    )
    runner = runtime.AuditCommandRunner(
        args=SimpleNamespace(debug=False, enum_cve=False), spec=spec, emit_line=lambda _line: None
    )
    plan = runtime.AuditCommandPlan(
        targets_by_port={7000: ("alpha", "beta")},
        workers=2,
        output_format="json",
        output_path=str(path),
    )
    return runner, plan, closed


class _Progress:
    def advance(self, _step: int = 1) -> None:
        pass

    def set_total(self, _total: int) -> None:
        pass

    def add_total(self, _step: int = 1) -> None:
        pass

    def close(self) -> None:
        pass


@pytest.mark.parametrize("phase", ["short-write", "flush"], ids=["interrupted-second-row", "second-row-flush-error"])
def test_two_producers_cancel_during_second_jsonl_row_roll_back_and_preserve_primary(
    phase: str, tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "report.jsonl"
    first_saved = threading.Event()
    second_inflight = threading.Event()
    release_second = threading.Event()
    cleanup_failure = OSError(errno.EBADF, "controlled close failure")
    primary = OSError(errno.ENOSPC, f"controlled {phase} failure")
    scheduler = _TwoProducerScheduler(saved_first=first_saved)
    runner, plan, closed = _setup(monkeypatch, path, scheduler=scheduler)
    original_sink = runtime.LineOutputSink
    handles: list[Any] = []

    class FaultHandle:
        def __init__(self, handle) -> None:
            self.handle = handle
            self.flush_count = 0
            self.write_count = 0

        def __getattr__(self, name: str) -> Any:
            return getattr(self.handle, name)

        def write(self, text: str) -> int:
            self.write_count += 1
            if phase == "short-write" and first_saved.is_set():
                second_inflight.set()
                assert release_second.wait(timeout=5), "cancellation did not release the second write"
                self.handle.write(text[: max(1, len(text) // 3)])
                raise primary
            return self.handle.write(text)

        def flush(self) -> None:
            self.flush_count += 1
            if not first_saved.is_set():
                self.handle.flush()
                first_saved.set()
                return
            second_inflight.set()
            assert release_second.wait(timeout=5), "cancellation did not release the second flush"
            if self.flush_count == 2:
                raise primary
            self.handle.flush()

        def close(self) -> None:
            self.handle.close()
            raise cleanup_failure

    def sink_factory(*args, **kwargs):
        sink = original_sink(*args, **kwargs)
        sink.prepare()
        wrapped = FaultHandle(sink._handle)
        sink._handle = wrapped
        handles.append((sink, wrapped))
        return sink

    monkeypatch.setattr(runtime, "LineOutputSink", sink_factory)
    errors: list[BaseException] = []

    def execute() -> None:
        try:
            runner.run_plan(plan)
        except BaseException as exc:
            errors.append(exc)

    command = threading.Thread(target=execute, daemon=True)
    command.start()
    try:
        assert second_inflight.wait(timeout=5), "second producer never entered the injected I/O failure"
        runner._audit_cancelled.set()
    finally:
        release_second.set()
        command.join(timeout=5)

    assert not command.is_alive()
    assert errors == [primary]
    assert any("controlled close failure" in note for note in getattr(primary, "__notes__", ()))
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [row["host"] for row in rows] == ["alpha"]
    assert len(rows) == 1
    assert handles[0][0].output_written is True  # sticky ack for the complete first row
    assert handles[0][1].handle.closed
    assert sorted(closed) == ["alpha", "beta", "outcomes"]


def test_two_producers_full_jsonl_run_persists_each_record_once(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "complete.jsonl"
    scheduler = _TwoProducerScheduler()
    runner, plan, closed = _setup(monkeypatch, path, scheduler=scheduler)

    result = runner.run_plan(plan)

    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [row["host"] for row in rows] == ["alpha", "beta"]
    assert len(rows) == 2
    assert [record["host"] for record in result.records] == ["alpha", "beta"]
    assert sorted(closed) == ["alpha", "beta", "outcomes"]


def test_close_failure_after_successful_rows_still_propagates(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "complete-close-error.jsonl"
    scheduler = _TwoProducerScheduler()
    runner, plan, _closed = _setup(monkeypatch, path, scheduler=scheduler)
    original_sink = runtime.LineOutputSink
    cleanup_failure = OSError(errno.EBADF, "controlled close failure after successful report")

    class CloseFailingHandle:
        def __init__(self, handle) -> None:
            self.handle = handle

        def __getattr__(self, name: str) -> Any:
            return getattr(self.handle, name)

        def close(self) -> None:
            self.handle.close()
            raise cleanup_failure

    def sink_factory(*args, **kwargs):
        sink = original_sink(*args, **kwargs)
        sink.prepare()
        sink._handle = CloseFailingHandle(sink._handle)
        return sink

    monkeypatch.setattr(runtime, "LineOutputSink", sink_factory)
    with pytest.raises(OSError) as raised:
        runner.run_plan(plan)

    assert raised.value is cleanup_failure
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [row["host"] for row in rows] == ["alpha", "beta"]
