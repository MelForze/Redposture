"""Own-child neutral runtime soak; invoked only by its opt-in parent test."""

from __future__ import annotations

import gc
import json
import os
import resource
import sys
import tempfile
import threading
import weakref
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace

from redposture_core import stage_runtime as runtime


def _fd_count() -> int:
    directory = Path("/proc/self/fd") if sys.platform.startswith("linux") else Path("/dev/fd")
    return len(list(directory.iterdir()))


def _peak_bytes() -> int:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(peak if sys.platform == "darwin" else peak * 1024)


def work(count: int) -> dict:
    assert count == 1000
    assert sys.platform == "darwin" or sys.platform.startswith("linux")
    per_command = 40
    warmup_commands = 3
    measured_commands = count // per_command
    owned = Path(tempfile.gettempdir()) / "runtime-owned"
    owned.mkdir()
    active_states: set[str] = set()
    active_progress: set[int] = set()
    runners = weakref.WeakSet()
    states = weakref.WeakSet()
    sinks = weakref.WeakSet()
    progresses = weakref.WeakSet()
    totals = {"states_opened": 0, "states_closed": 0, "progress_closed": 0, "sinks_closed": 0}
    lock = threading.Lock()
    real_sink = runtime.LineOutputSink
    real_progress = runtime.start_command_progress

    class State:
        def __init__(self, key):
            self.key = key

    def open_state(ctx):
        key = f"{ctx.args.fixture_command}:{ctx.host}"
        state = State(key)
        with lock:
            assert key not in active_states
            active_states.add(key)
            states.add(state)
            totals["states_opened"] += 1
        return state

    def close_state(state):
        with lock:
            active_states.remove(state.key)
            totals["states_closed"] += 1

    class Sink(runtime.LineOutputSink):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            sinks.add(self)

        def close(self):
            handle = self._handle
            super().close()
            assert handle is not None and handle.closed
            assert self.output_written is True
            totals["sinks_closed"] += 1

    class Progress:
        def __init__(self, inner):
            self.inner = inner
            self.steps = 0
            progresses.add(self)
            active_progress.add(id(self))

        def advance(self, step=1):
            self.steps += step
            self.inner.advance(step)

        def set_total(self, total):
            self.inner.set_total(total)

        def add_total(self, step=1):
            self.inner.add_total(step)

        def close(self):
            assert self.steps == per_command
            self.inner.close()
            active_progress.remove(id(self))
            totals["progress_closed"] += 1

    def progress_factory(*args, **kwargs):
        return Progress(real_progress(*args, **kwargs))

    def produce(ctx):
        return runtime.AuditRecord(
            host=ctx.host,
            port=7000,
            module="fixture",
            service="fixture",
            status="not_fixture",
            extra={"command": ctx.args.fixture_command, "metadata": "雪" + "x" * 32768},
        )

    spec = runtime.ModuleAuditSpec(
        module="fixture",
        label="FIXTURE",
        default_port=7000,
        detect=produce,
        lifecycle_state_factory=open_state,
        lifecycle_state_close=close_state,
    )
    expected_hosts = [f"fixture-{index:03d}" for index in range(per_command)]

    def command(index):
        # Alternate replacement of one report and a newly named report. Delete
        # unique reports immediately; the reused file must never accumulate rows.
        path = owned / ("overwrite.jsonl" if index % 2 == 0 else f"new-{index}.jsonl")
        args = SimpleNamespace(debug=False, enum_cve=False, timeout=7, fixture_command=index)
        runner = runtime.AuditCommandRunner(args=args, spec=spec, emit_line=lambda _line: None)
        runners.add(runner)
        plan = runtime.AuditCommandPlan(
            targets_by_port={7000: tuple(expected_hosts)},
            workers=1,
            output_format="json",
            output_path=str(path),
        )
        result = runner.run_plan(plan)
        assert result.record_count == per_command
        assert result.status_counts == {"not_fixture": per_command}
        assert result.detected_count == 0 and result.operational_failure_count == 0
        assert len(result.records) == per_command
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        assert sorted(row["host"] for row in rows) == expected_hosts
        assert len(rows) == per_command
        assert all(row["command"] == index and row["metadata"] == "雪" + "x" * 32768 for row in rows)
        assert not active_states and not active_progress
        if index % 2:
            path.unlink()

    samples = []
    vars(runtime)["LineOutputSink"] = Sink
    runtime.start_command_progress = progress_factory
    try:
        with open(os.devnull, "w", encoding="utf-8") as quiet, redirect_stdout(quiet):
            for index in range(warmup_commands):
                command(index)
            gc.collect()
            assert not runners and not states and not sinks and not progresses
            baseline_fd = _fd_count()
            baseline_peak = _peak_bytes()
            baseline_threads = threading.active_count()
            for offset in range(measured_commands):
                command(warmup_commands + offset)
                if (offset + 1) % 5 == 0:
                    gc.collect()
                    assert not runners and not states and not sinks and not progresses
                    samples.append({"commands": offset + 1, "fd": _fd_count(), "peak_bytes": _peak_bytes()})
            gc.collect()
            final_fd = _fd_count()
            final_peak = _peak_bytes()
            assert final_fd == baseline_fd, (baseline_fd, final_fd, samples)
            assert all(sample["fd"] == baseline_fd for sample in samples), samples
            assert final_peak - baseline_peak <= 16 * 1024 * 1024, (baseline_peak, final_peak, samples)
            assert threading.active_count() <= baseline_threads
            assert not runners and not states and not sinks and not progresses
    finally:
        vars(runtime)["LineOutputSink"] = real_sink
        runtime.start_command_progress = real_progress
        for path in owned.iterdir():
            path.unlink()
        owned.rmdir()

    total_commands = warmup_commands + measured_commands
    assert totals == {
        "states_opened": total_commands * per_command,
        "states_closed": total_commands * per_command,
        "progress_closed": total_commands,
        "sinks_closed": total_commands,
    }
    assert not list(Path(tempfile.gettempdir()).iterdir()), "owned child TMPDIR contains leaked artifacts"
    return {
        "count": count,
        "warmup_records": warmup_commands * per_command,
        "commands": measured_commands,
        "records_per_command": per_command,
        "baseline_fd": baseline_fd,
        "final_fd": final_fd,
        "baseline_peak_bytes": baseline_peak,
        "final_peak_bytes": final_peak,
        "peak_growth_limit_bytes": 16 * 1024 * 1024,
        "samples": samples,
        "totals": totals,
        "owned_tmp_empty": True,
    }
