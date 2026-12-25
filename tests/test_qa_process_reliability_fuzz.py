"""Opt-in local process and telemetry reliability scenarios for QA tooling."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline QA process reliability cases", allow_module_level=True)

from scripts import qa_process_group as process_groups  # noqa: E402
from scripts import run_ci_parallel as parallel  # noqa: E402
from scripts import run_qa_handoff as handoff  # noqa: E402
from scripts.run_ci_parallel import Job  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TIMEOUT_RUNNER = ROOT / "scripts" / "run_qa_with_timeout.py"


def _wait_for_file(path: Path, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.01)
    raise AssertionError(f"timed out waiting for {path.name}")


def _assert_heartbeat_stopped(marker: Path) -> None:
    count = marker.stat().st_size
    assert count > 0
    time.sleep(0.25)
    assert marker.stat().st_size == count, "owned descendant kept running after supervisor finished"


def _kill_owned_group(path: Path) -> None:
    if not path.exists():
        return
    evidence = json.loads(path.read_text())
    pid, pgid, leader = (int(evidence[key]) for key in ("pid", "pgid", "leader"))
    if pgid != leader:
        return
    try:
        if os.getpgid(pid) == pgid:
            os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _stubborn_child_program(
    pid_file: Path, marker: Path, *, leader_handles_term: bool = False, leader_exit: int | None = None
) -> str:
    child = (
        "import json,os,pathlib,signal,time; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        f"heartbeat=pathlib.Path({str(marker)!r}).open('ab', buffering=0); heartbeat.write(b'.'); "
        f"ready=pathlib.Path({str(pid_file)!r}); temporary=ready.with_suffix('.tmp'); "
        "temporary.write_text(json.dumps({'pid':os.getpid(),'pgid':os.getpgrp(),'leader':os.getppid()})); "
        "temporary.replace(ready); "
        "[(time.sleep(.02), heartbeat.write(b'.')) for _ in range(1500)]"
    )
    handler = "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0)); " if leader_handles_term else ""
    tail = "time.sleep(30)"
    if leader_exit is not None:
        tail = (
            f"ready = pathlib.Path({str(pid_file)!r})\n"
            "for _ in range(150):\n"
            "    if ready.exists():\n"
            f"        sys.exit({leader_exit})\n"
            "    time.sleep(.01)\n"
            "raise RuntimeError('descendant never signalled readiness')\n"
        )
    return (
        "import pathlib,signal,subprocess,sys,time; "
        + handler
        + f"subprocess.Popen([sys.executable,'-c',{child!r}])\n"
        + tail
    )


def test_timeout_kills_descendant_after_leader_exits(tmp_path: Path) -> None:
    pid_file = tmp_path / "child.pid"
    marker = tmp_path / "survived"
    supervisor = subprocess.Popen(
        [
            sys.executable,
            str(TIMEOUT_RUNNER),
            "2",
            "--",
            sys.executable,
            "-c",
            _stubborn_child_program(pid_file, marker),
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        _wait_for_file(pid_file)
        output, _ = supervisor.communicate(timeout=10)
        assert supervisor.returncode == 124, output
        _assert_heartbeat_stopped(marker)
    finally:
        _kill_owned_group(pid_file)
        if supervisor.poll() is None:
            supervisor.kill()
            supervisor.communicate(timeout=3)


def test_normal_qa_exit_preserves_leader_code_and_cleans_descendant(tmp_path: Path) -> None:
    pid_file = tmp_path / "normal-exit-child.pid"
    marker = tmp_path / "normal-exit-heartbeat"
    with subprocess.Popen(
        [
            sys.executable,
            str(TIMEOUT_RUNNER),
            "3",
            "--",
            sys.executable,
            "-c",
            _stubborn_child_program(pid_file, marker, leader_exit=7),
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    ) as supervisor:
        try:
            output, _ = supervisor.communicate(timeout=5)
            assert supervisor.returncode == 7, output
            _assert_heartbeat_stopped(marker)
        finally:
            _kill_owned_group(pid_file)
            if supervisor.poll() is None:
                supervisor.kill()
                supervisor.communicate(timeout=3)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="requires Linux waitid(WNOWAIT) and /proc")
@pytest.mark.parametrize("with_descendant", [False, True], ids=["leader-only", "surviving-owned-descendant"])
def test_linux_unreaped_exit_pins_owned_pgid_until_group_cleanup(tmp_path: Path, with_descendant: bool) -> None:
    pid_file = tmp_path / "waitid-child.pid"
    marker = tmp_path / "waitid-heartbeat"
    if with_descendant:
        command = [sys.executable, "-c", _stubborn_child_program(pid_file, marker, leader_exit=7)]
    else:
        command = [sys.executable, "-c", "import sys; sys.exit(7)"]
    child = subprocess.Popen(command, cwd=ROOT, start_new_session=True)
    try:
        if with_descendant:
            _wait_for_file(pid_file)
            descendant = json.loads(pid_file.read_text())
            assert descendant["pgid"] == child.pid == descendant["leader"]
            assert descendant["pid"] != child.pid
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not process_groups.child_exited_unreaped(child, 0.02):
            pass
        assert process_groups.child_exited_unreaped(child)
        assert child.returncode is None, "exit observation must leave leader unreaped and its PGID pinned"
        waitid = getattr(os, "waitid", None)
        assert waitid is not None
        exit_info = waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        assert exit_info is not None and exit_info.si_pid == child.pid and exit_info.si_status == 7

        cleanup_started = time.monotonic()
        process_groups.stop_process_group(child, signal.SIGTERM, grace=0.25 if with_descendant else 2.0)
        assert child.wait(timeout=2) == 7
        with pytest.raises(ChildProcessError):
            waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if with_descendant:
            _assert_heartbeat_stopped(marker)
        else:
            assert time.monotonic() - cleanup_started < 1
    finally:
        if child.returncode is None:
            process_groups.stop_process_group(child, signal.SIGKILL, grace=0)
            child.wait(timeout=2)
        _kill_owned_group(pid_file)


def test_timeout_runner_signal_kills_child_group_without_handler_escape(tmp_path: Path) -> None:
    pid_file = tmp_path / "signal-child.pid"
    marker = tmp_path / "signal-survived"
    supervisor = subprocess.Popen(
        [
            sys.executable,
            str(TIMEOUT_RUNNER),
            "30",
            "--",
            sys.executable,
            "-c",
            _stubborn_child_program(pid_file, marker),
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        _wait_for_file(pid_file)
        supervisor.send_signal(signal.SIGTERM)
        time.sleep(0.1)
        supervisor.send_signal(signal.SIGTERM)
        supervisor.communicate(timeout=8)
        assert supervisor.returncode == 128 + signal.SIGTERM
        _assert_heartbeat_stopped(marker)
    finally:
        if supervisor.poll() is None:
            supervisor.kill()
            supervisor.communicate(timeout=3)
        _kill_owned_group(pid_file)


@pytest.mark.parametrize("value", ["nan", "inf", "-inf"])
def test_timeout_rejects_nonfinite_deadline_before_launch(tmp_path: Path, value: str) -> None:
    marker = tmp_path / "launched"
    result = subprocess.run(
        [
            sys.executable,
            str(TIMEOUT_RUNNER),
            value,
            "--",
            sys.executable,
            "-c",
            f"from pathlib import Path; Path({str(marker)!r}).touch()",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=3,
    )
    assert result.returncode == 2
    assert "timeout must be a positive number" in result.stderr
    assert not marker.exists()


def test_parallel_resource_stop_kills_descendant_after_leader_exits(tmp_path: Path, monkeypatch) -> None:
    pid_file = tmp_path / "parallel-child.pid"
    marker = tmp_path / "parallel-survived"
    command = (sys.executable, "-c", _stubborn_child_program(pid_file, marker))

    def high_rss(pids: set[int]):
        _wait_for_file(pid_file)
        return {pid: (1024, 1.0) for pid in pids}, {pid: {pid} for pid in pids}

    monkeypatch.setattr(parallel, "_process_stats", high_rss)
    results = parallel.run_jobs([Job("probe", command)], tmp_path / "artifacts", sample_interval=0.01, max_rss_bytes=1)
    try:
        assert pid_file.exists()
        report = json.loads((tmp_path / "artifacts" / "results.json").read_text())
        assert results["probe"].exit_code < 0
        assert report["overall_status"] == "resource_limit"
        _assert_heartbeat_stopped(marker)
    finally:
        _kill_owned_group(pid_file)


def test_parallel_sigterm_cleans_group_and_preserves_interruption_reason(tmp_path: Path) -> None:
    artifact_dir = tmp_path / "parallel-signal"
    pid_file = tmp_path / "parallel-signal-child.pid"
    marker = tmp_path / "parallel-signal-survived"
    wrapper = """
import sys
from pathlib import Path
from scripts import run_ci_parallel as parallel
from scripts.run_ci_parallel import Job
artifact_dir, child_program = sys.argv[1:]
real_run_jobs = parallel.run_jobs
parallel._process_stats = lambda pids: ({pid: (1024, 0.0) for pid in pids}, {pid: {pid} for pid in pids})
def run_one_job(_jobs, out_dir, **_kwargs):
    return real_run_jobs(
        [Job('probe', (sys.executable, '-c', child_program))],
        Path(out_dir), sample_interval=0.01, max_rss_bytes=10**9
    )
parallel.run_jobs = run_one_job
sys.argv = [
    'run_ci_parallel.py', '--venv-root', artifact_dir, '--source-root', artifact_dir,
    '--out', artifact_dir, '--versions', '3.12'
]
raise SystemExit(parallel.main())
"""
    supervisor = subprocess.Popen(
        [
            sys.executable,
            "-c",
            wrapper,
            str(artifact_dir),
            _stubborn_child_program(pid_file, marker, leader_handles_term=True),
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        _wait_for_file(pid_file)
        supervisor.send_signal(signal.SIGTERM)
        time.sleep(0.1)
        supervisor.send_signal(signal.SIGTERM)
        output, _ = supervisor.communicate(timeout=8)
        assert supervisor.returncode == 1, output
        report = json.loads((artifact_dir / "results.json").read_text())
        assert report["overall_status"] == "interrupted"
        assert report["termination_signal"] == signal.SIGTERM
        assert report["jobs"]["probe"]["exit_code"] == 0
        assert report["jobs"]["probe"]["run_status"] == "interrupted"
        _assert_heartbeat_stopped(marker)
    finally:
        if supervisor.poll() is None:
            supervisor.kill()
            supervisor.communicate(timeout=3)
        _kill_owned_group(pid_file)


def test_unavailable_rss_telemetry_stops_jobs_and_is_not_reported_as_zero(tmp_path: Path, monkeypatch) -> None:
    def denied(*_args: object, **_kwargs: object) -> str:
        raise PermissionError("controlled process stats failure")

    monkeypatch.setattr(parallel.subprocess, "check_output", denied)
    results = parallel.run_jobs(
        [Job("probe", (sys.executable, "-c", "import time; time.sleep(30)"))],
        tmp_path / "artifacts",
        sample_interval=0.01,
        max_rss_bytes=10**9,
    )

    report = json.loads((tmp_path / "artifacts" / "results.json").read_text())
    assert report["overall_status"] == "telemetry_unavailable"
    assert results["probe"].rss_telemetry_available is False
    assert "RSS telemetry unavailable" in (results["probe"].rss_telemetry_error or "")
    assert results["probe"].sampled_peak_rss_mib is None
    assert results["probe"].sampled_peak_cpu_percent is None
    assert results["probe"].exit_code < 0


def test_parallel_cli_returns_failure_for_unavailable_telemetry(tmp_path: Path, monkeypatch) -> None:
    result = parallel.JobResult(
        exit_code=0,
        wall_seconds=0.1,
        sampled_peak_rss_mib=None,
        sampled_peak_cpu_percent=None,
        sampled_peak_fd=None,
        rss_telemetry_available=False,
        rss_telemetry_error="RSS telemetry unavailable for active process IDs: [42]",
    )
    monkeypatch.setattr(parallel, "run_jobs", lambda *_args, **_kwargs: {"py312": result})
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_ci_parallel.py",
            "--venv-root",
            str(tmp_path / "venvs"),
            "--source-root",
            str(tmp_path),
            "--out",
            str(tmp_path / "out"),
            "--versions",
            "3.12",
        ],
    )

    assert parallel.main() == 1


@pytest.mark.parametrize("run_status", ["interrupted", "resource_limit"])
def test_parallel_cli_returns_failure_when_runner_stops_zero_exit_job(
    tmp_path: Path, monkeypatch, run_status: str
) -> None:
    result = parallel.JobResult(
        exit_code=0,
        wall_seconds=0.1,
        sampled_peak_rss_mib=1.0,
        sampled_peak_cpu_percent=0.0,
        sampled_peak_fd=None,
        run_status=run_status,
    )
    monkeypatch.setattr(parallel, "run_jobs", lambda *_args, **_kwargs: {"py312": result})
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "run_ci_parallel.py",
            "--venv-root",
            str(tmp_path / "venvs"),
            "--source-root",
            str(tmp_path),
            "--out",
            str(tmp_path / "out"),
            "--versions",
            "3.12",
        ],
    )

    assert parallel.main() == 1


def test_empty_python_matrix_is_failed_with_reason(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(handoff, "ROOT", tmp_path)
    (tmp_path / "requirements").mkdir()

    result = handoff._python_matrix(tmp_path / "matrix")

    assert result == {
        "status": "failed",
        "reason": "no supported Python CI lockfiles were found",
        "results": [],
    }


def test_sigterm_handoff_cleans_child_group_and_records_interrupted(tmp_path: Path) -> None:
    artifact_dir = tmp_path / "handoff"
    pid_file = tmp_path / "handoff-child.pid"
    marker = tmp_path / "handoff-survived"
    wrapper = """
import sys
from scripts import run_qa_handoff as handoff
command = [sys.executable, '-c', sys.argv[2]]
handoff._run_stage = lambda _name, destination, _prefix, _python: handoff._run_logged(
    command, destination / 'run.log', timeout=30
)
sys.argv = ['run_qa_handoff.py', sys.argv[1], '--only', 'full']
raise SystemExit(handoff.main())
"""
    supervisor = subprocess.Popen(
        [
            sys.executable,
            "-c",
            wrapper,
            str(artifact_dir),
            _stubborn_child_program(pid_file, marker),
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        _wait_for_file(pid_file)
        supervisor.send_signal(signal.SIGTERM)
        time.sleep(0.1)
        supervisor.send_signal(signal.SIGTERM)
        output, _ = supervisor.communicate(timeout=6)
        assert supervisor.returncode == 128 + signal.SIGTERM, output
        report = json.loads((artifact_dir / "report.json").read_text())
        assert report["status"] == "interrupted"
        assert all(stage.get("status") != "passed" for stage in report["stages"].values())
        _assert_heartbeat_stopped(marker)
    finally:
        if supervisor.poll() is None:
            supervisor.kill()
            supervisor.communicate(timeout=3)
        _kill_owned_group(pid_file)
