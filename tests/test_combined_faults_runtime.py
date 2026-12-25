"""Advanced-only inert producer failures combined with cancellation and sink faults."""

from __future__ import annotations

import errno
import json
import os
import threading
from types import SimpleNamespace
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 for combined offline runtime faults", allow_module_level=True)

from redposture_core import stage_runtime as runtime  # noqa: E402


class _Progress:
    def __init__(self) -> None:
        self.advanced = 0
        self.closed = 0

    def advance(self, step: int = 1) -> None:
        self.advanced += step

    def set_total(self, _total: int) -> None:
        pass

    def add_total(self, _step: int = 1) -> None:
        pass

    def close(self) -> None:
        self.closed += 1


class _Scheduler:
    """Complete producers before yielding, with explicit observable handoff events."""

    def __init__(self, trace: list[str], first_saved: threading.Event) -> None:
        self.trace = trace
        self.first_saved = first_saved

    def iter_completed(self, items, run):
        def outcomes():
            try:
                completed = [(item, run(item)) for item in items]
                self.trace.append("producers-complete")
                yield completed[0]
                assert self.first_saved.is_set(), "second outcome preceded the first durable record"
                yield completed[1]
            finally:
                self.trace.append("outcomes-closed")

        return outcomes()


def _setup(monkeypatch, path, *, upstream: str):
    trace: list[str] = []
    observed: list[dict[str, Any]] = []
    saved = threading.Event()
    progress = _Progress()
    scheduler = _Scheduler(trace, saved)
    monkeypatch.setattr(runtime, "BoundedScheduler", lambda **_kwargs: scheduler)
    monkeypatch.setattr(runtime, "start_command_progress", lambda *_args, **_kwargs: progress)

    def produce(ctx):
        trace.append("produce:" + ctx.host)
        if ctx.host == "alpha" and upstream == "exception":
            raise RuntimeError("inert upstream producer unavailable")
        failed = ctx.host == "alpha" and upstream == "record"
        return runtime.AuditRecord(
            host=ctx.host,
            port=7000,
            module="fixture",
            service="fixture",
            status="fail" if failed else "not_fixture",
            extra=(
                {"error": "inert upstream producer unavailable", "operational_failure": True}
                if failed
                else {"payload": "complete 雪"}
            ),
        )

    spec = runtime.ModuleAuditSpec(
        module="fixture",
        label="FIXTURE",
        default_port=7000,
        detect=produce,
        lifecycle_state_factory=lambda ctx: SimpleNamespace(host=ctx.host),
        lifecycle_state_close=lambda state: trace.append("closed:" + state.host),
    )
    args = SimpleNamespace(debug=False, enum_cve=False, timeout=7, record_callback=observed.append)
    runner = runtime.AuditCommandRunner(args=args, spec=spec, emit_line=lambda _line: None)
    plan = runtime.AuditCommandPlan(
        targets_by_port={7000: ("alpha", "beta")},
        workers=1,
        output_format="json",
        output_path=str(path),
    )
    return runner, plan, trace, observed, saved, progress


def _rows(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _assert_cleanup(trace, progress):
    assert trace.count("closed:alpha") == 1
    assert trace.count("closed:beta") == 1
    assert trace.count("outcomes-closed") == 1
    assert progress.closed == 1
    assert progress.advanced == 2


@pytest.mark.parametrize("upstream", ["record", "exception"])
@pytest.mark.parametrize("phase", ["write", "flush"])
def test_upstream_failure_then_cancelled_second_save_preserves_first_record_and_cause(
    tmp_path, monkeypatch, upstream: str, phase: str
) -> None:
    path = tmp_path / "combined.jsonl"
    runner, plan, trace, observed, first_saved, progress = _setup(monkeypatch, path, upstream=upstream)
    real_sink = runtime.LineOutputSink
    primary = OSError(errno.ENOSPC, "inert second record save failure")
    secondary = OSError(errno.EBADF, "inert sink cleanup failure")
    captured = []

    class Handle:
        def __init__(self, handle):
            self.handle = handle
            self.flushes = 0
            self.injected = False

        def __getattr__(self, name):
            return getattr(self.handle, name)

        def fail(self):
            assert first_saved.is_set()
            assert "producers-complete" in trace
            assert [row["host"] for row in observed] == ["alpha", "beta"]
            self.injected = True
            runner._audit_cancelled.set()
            raise primary

        def write(self, text):
            if phase == "write" and first_saved.is_set() and not self.injected:
                self.handle.write(text[:3])
                self.fail()
            return self.handle.write(text)

        def flush(self):
            self.flushes += 1
            if phase == "flush" and self.flushes == 2:
                self.fail()
            self.handle.flush()
            first_saved.set()

        def close(self):
            self.handle.close()
            raise secondary

    def sink_factory(*args, **kwargs):
        sink = real_sink(*args, **kwargs)
        sink.prepare()
        sink._handle = Handle(sink._handle)
        captured.append(sink)
        return sink

    monkeypatch.setattr(runtime, "LineOutputSink", sink_factory)
    with pytest.raises(OSError) as raised:
        runner.run_plan(plan)
    assert raised.value is primary
    assert any("inert sink cleanup failure" in note for note in getattr(primary, "__notes__", ()))
    rows = _rows(path)
    assert len(rows) == 1
    assert rows[0]["host"] == "alpha"
    assert rows[0]["status"] == "fail"
    assert rows[0]["error"] == "inert upstream producer unavailable"
    assert rows[0]["operational_failure"] is True
    assert [row["host"] for row in observed] == ["alpha", "beta"]
    assert sum(row.get("operational_failure") is True for row in observed) == 1
    assert captured[0].output_written is True
    assert captured[0]._handle.handle.closed
    assert runner._audit_cancelled.is_set()
    _assert_cleanup(trace, progress)

    # A runner is one-shot. A new command with a fresh runner must replace the
    # old report without inheriting cancellation, ACK state or producer failure.
    monkeypatch.setattr(runtime, "LineOutputSink", real_sink)
    fresh, fresh_plan, fresh_trace, fresh_observed, fresh_saved, fresh_progress = _setup(
        monkeypatch, path, upstream="complete"
    )
    fresh_saved.set()  # handoff is synchronous; no injected storage wrapper now
    result = fresh.run_plan(fresh_plan)
    assert [row["host"] for row in _rows(path) if "host" in row] == ["alpha", "beta"]
    assert result.record_count == 2
    assert result.status_counts == {"not_fixture": 2}
    assert result.operational_failure_count == 0
    assert [row["host"] for row in fresh_observed] == ["alpha", "beta"]
    _assert_cleanup(fresh_trace, fresh_progress)


@pytest.mark.parametrize("upstream", ["record", "complete"])
def test_successful_sink_keeps_exact_summary_counters(tmp_path, monkeypatch, upstream: str) -> None:
    path = tmp_path / "upstream-only.jsonl"
    runner, plan, trace, observed, saved, progress = _setup(monkeypatch, path, upstream=upstream)
    saved.set()
    result = runner.run_plan(plan)
    rows = _rows(path)
    records = [row for row in rows if "host" in row]
    summaries = [row for row in rows if row.get("type") == "summary"]
    assert [row["host"] for row in records] == ["alpha", "beta"]
    failed = upstream == "record"
    assert [row["status"] for row in records] == (["fail", "not_fixture"] if failed else ["not_fixture"] * 2)
    assert result.record_count == 2
    assert result.status_counts == ({"fail": 1, "not_fixture": 1} if failed else {"not_fixture": 2})
    assert result.detected_count == 0
    assert result.operational_failure_count == int(failed)
    if failed:
        assert len(summaries) == 1
        assert summaries[0]["status"] == "inconclusive"
        assert summaries[0]["record_count"] == 2
        assert summaries[0]["operational_failure_count"] == 1
        assert summaries[0]["conclusive_negative_count"] == 1
    else:
        assert summaries == []
    assert observed == result.records
    _assert_cleanup(trace, progress)
