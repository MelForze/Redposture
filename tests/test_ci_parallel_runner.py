from __future__ import annotations

import json
import signal
import subprocess
import sys
from pathlib import Path
from typing import BinaryIO

import pytest

import scripts.run_ci_parallel as parallel
from scripts.run_ci_parallel import Job, run_jobs


def test_parallel_runner_starts_all_versions_and_preserves_each_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def stats(pids: set[int]) -> tuple[dict[int, tuple[int, float]], dict[int, set[int]]]:
        return {pid: (1024, 0.0) for pid in pids}, {pid: {pid} for pid in pids}

    monkeypatch.setattr(parallel, "_process_stats", stats)
    probe = (
        "import json, pathlib, sys, time; "
        "tag, root, code = sys.argv[1:]; "
        "started = time.monotonic(); "
        "time.sleep(0.3); "
        "finished = time.monotonic(); "
        "pathlib.Path(root, tag + '.json').write_text(json.dumps([started, finished])); "
        "print('result=' + tag, flush=True); "
        "sys.exit(int(code))"
    )
    jobs = [
        Job(tag, (sys.executable, "-c", probe, tag, str(tmp_path), str(exit_code)))
        for tag, exit_code in (("py312", 0), ("py313", 7), ("py314", 0))
    ]

    results = run_jobs(jobs, tmp_path / "artifacts", sample_interval=0.05, max_rss_bytes=512 * 1024 * 1024)

    assert {tag: result.exit_code for tag, result in results.items()} == {"py312": 0, "py313": 7, "py314": 0}
    assert all(result.sampled_peak_rss_mib == 1 and result.sampled_peak_cpu_percent == 0 for result in results.values())
    intervals = [json.loads((tmp_path / f"{tag}.json").read_text()) for tag in results]
    assert max(start for start, _ in intervals) < min(end for _, end in intervals)
    for tag in results:
        assert f"result={tag}" in (tmp_path / "artifacts" / f"{tag}.log").read_text()
    report = json.loads((tmp_path / "artifacts" / "results.json").read_text())
    assert report["overall_status"] == "failed"
    assert {tag: item["exit_code"] for tag, item in report["jobs"].items()} == {
        "py312": 0,
        "py313": 7,
        "py314": 0,
    }


def test_ci_scripts_expose_parallel_mode_without_removing_serial_fallback() -> None:
    root = Path(__file__).resolve().parents[1]
    for script in ("check_ci_matrix.sh", "check_before_push.sh"):
        help_text = subprocess.check_output(["bash", f"scripts/{script}", "--help"], cwd=root, text=True)
        assert "--parallel-tests" in help_text
        assert "--sequential-tests" in help_text


class _FakeProcess:
    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.returncode: int | None = None
        self.terminated = False

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        assert self.terminated
        self.returncode = -signal.SIGTERM
        return self.returncode


def test_aggregate_rss_guard_stops_all_jobs_and_writes_resource_result(tmp_path: Path, monkeypatch) -> None:
    processes: list[_FakeProcess] = []
    rss_samples_mib = iter((6, 4, 6, 6))
    sample_count = 0

    def launch(*args, **kwargs):
        process = _FakeProcess(100 + len(processes))
        processes.append(process)
        return process

    def stats(pids: set[int]):
        nonlocal sample_count
        rss_mib = next(rss_samples_mib, None)
        assert rss_mib is not None, "resource guard failed to stop after two successive high samples"
        sample_count += 1
        return {pid: (rss_mib * 1024, 1.0) for pid in pids}, {pid: {pid} for pid in pids}

    def terminate(pid: int, sig: int) -> None:
        process = next(item for item in processes if item.pid == pid)
        if sig == 0:
            if process.terminated:
                raise ProcessLookupError
            return
        assert sig == signal.SIGTERM
        process.terminated = True

    monkeypatch.setattr(parallel.subprocess, "Popen", launch)
    monkeypatch.setattr(parallel, "child_exited_unreaped", lambda _process, _timeout=0: False)
    monkeypatch.setattr(parallel, "_process_stats", stats)
    monkeypatch.setattr(parallel, "_fd_counts", lambda trees: {})
    monkeypatch.setattr(parallel.os, "killpg", terminate)
    elapsed = 0.0

    def advance_clock(seconds: float) -> None:
        nonlocal elapsed
        elapsed += seconds

    monkeypatch.setattr(parallel.time, "sleep", advance_clock)
    monkeypatch.setattr(parallel.time, "monotonic", lambda: elapsed)

    results = run_jobs(
        [Job("py312", ("unused",)), Job("py313", ("unused",))],
        tmp_path / "artifacts",
        sample_interval=1,
        max_rss_bytes=10 * 1024**2,
    )

    assert sample_count == 4
    expected = {"py312": -signal.SIGTERM, "py313": -signal.SIGTERM}
    assert {tag: result.exit_code for tag, result in results.items()} == expected
    report = json.loads((tmp_path / "artifacts" / "results.json").read_text())
    assert report["overall_status"] == "resource_limit"
    assert {tag: row["exit_code"] for tag, row in report["jobs"].items()} == expected


def test_failed_job_launch_terminates_started_child_and_closes_artifact_logs(tmp_path: Path, monkeypatch) -> None:
    processes: list[_FakeProcess] = []
    streams: list[BinaryIO] = []

    def launch(*args, stdout: BinaryIO, **kwargs):
        streams.append(stdout)
        if processes:
            raise OSError("synthetic launch failure")
        process = _FakeProcess(321)
        processes.append(process)
        return process

    def terminate(pid: int, sig: int) -> None:
        assert pid == processes[0].pid
        if sig == 0:
            if processes[0].terminated:
                raise ProcessLookupError
            return
        assert sig == signal.SIGTERM
        processes[0].terminated = True

    monkeypatch.setattr(parallel.subprocess, "Popen", launch)
    monkeypatch.setattr(parallel, "child_exited_unreaped", lambda _process, _timeout=0: False)
    monkeypatch.setattr(parallel.os, "killpg", terminate)

    artifact_dir = tmp_path / "artifacts"
    with pytest.raises(OSError, match="synthetic launch failure"):
        run_jobs([Job("first", ("unused",)), Job("second", ("unused",))], artifact_dir)

    assert processes[0].returncode == -signal.SIGTERM
    assert len(streams) == 2 and all(stream.closed for stream in streams)
    assert (artifact_dir / "first.log").is_file()
    assert (artifact_dir / "second.log").is_file()
    assert not (artifact_dir / "results.json").exists()
