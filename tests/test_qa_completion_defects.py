"""Opt-in mock-only checks for QA leader completion and lsof evidence."""

from __future__ import annotations

import os
import signal
from collections.abc import Callable
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline QA completion defect cases", allow_module_level=True)

from scripts import qa_process_group as groups  # noqa: E402
from scripts import run_ci_parallel as parallel  # noqa: E402
from scripts import run_qa_handoff as handoff  # noqa: E402
from scripts import run_qa_with_timeout as timeout_runner  # noqa: E402
from scripts.run_ci_parallel import Job  # noqa: E402


class _ExitedLeader:
    def __init__(self, pid: int, code: int) -> None:
        self.pid = pid
        self.expected_code = code
        self.returncode: int | None = None

    def wait(self, timeout: float | None = None) -> int:
        self.returncode = self.expected_code
        return self.returncode


def test_group_cleanup_only_addresses_the_pinned_owned_pgid(monkeypatch: pytest.MonkeyPatch) -> None:
    leader = _ExitedLeader(1101, 0)
    calls: list[tuple[int, int]] = []

    def killpg(pgid: int, signum: int) -> None:
        calls.append((pgid, signum))
        if signum in (0, signal.SIGTERM):
            raise ProcessLookupError

    monkeypatch.setattr(groups.os, "killpg", killpg)
    monkeypatch.setattr(groups, "_group_has_live_members", lambda _pgid: None)

    groups.stop_process_group(leader, signal.SIGTERM)

    assert calls == [(leader.pid, signal.SIGTERM)]


def test_group_cleanup_signals_only_a_present_owned_pgid(monkeypatch: pytest.MonkeyPatch) -> None:
    leader = _ExitedLeader(1102, 0)
    calls: list[tuple[int, int]] = []
    probes = 0

    def killpg(pgid: int, signum: int) -> None:
        nonlocal probes
        calls.append((pgid, signum))
        if signum == 0:
            probes += 1
            if probes == 2:
                raise ProcessLookupError

    monkeypatch.setattr(groups.os, "killpg", killpg)
    monkeypatch.setattr(groups, "_group_has_live_members", lambda _pgid: None)

    groups.stop_process_group(leader, signal.SIGTERM, grace=0.1)

    assert calls == [(leader.pid, signal.SIGTERM), (leader.pid, 0), (leader.pid, 0)]


def test_linux_group_liveness_ignores_zombies_and_unrelated_processes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stat_files = {
        1101: b"1101 (name with \xff and ) parenthesis) Z 1 1101 1101",
        1102: b"1102 (worker) S 1 1102 1102",
        1103: b"1103 (worker) X 1 1101 1101",
    }
    for pid, payload in stat_files.items():
        pid_dir = tmp_path / str(pid)
        pid_dir.mkdir()
        (pid_dir / "stat").write_bytes(payload)

    scan = os.scandir
    with monkeypatch.context() as patch:
        patch.setattr(groups.sys, "platform", "linux")
        patch.setattr(groups.os, "scandir", lambda _path: scan(tmp_path))
        assert groups._group_has_live_members(1101) is False
        (tmp_path / "1103" / "stat").write_bytes(b"1103 (worker) S 1 1101 1101")
        assert groups._group_has_live_members(1101) is True


def _timeout_exit_code(_tmp_path: Path) -> int:
    return timeout_runner.main(["runner", "2", "--", "inert-command"])


def _handoff_exit_code(tmp_path: Path) -> int:
    return handoff._run_logged(["inert-command"], tmp_path / "stage.log", timeout=3)[0]


def _parallel_exit_code(tmp_path: Path) -> int:
    results = parallel.run_jobs([Job("probe", ("inert-command",))], tmp_path / "artifacts")
    return results["probe"].exit_code


@pytest.mark.parametrize(
    "run", [_timeout_exit_code, _handoff_exit_code, _parallel_exit_code], ids=["timeout", "handoff", "parallel"]
)
@pytest.mark.parametrize("leader_code", [0, 9], ids=["success", "error"])
@pytest.mark.parametrize(
    ("descendant_running", "ignore_term"),
    [(False, False), (True, False), (True, True)],
    ids=["leader-only", "descendant-stops-on-term", "descendant-ignores-term"],
)
def test_qa_completion_stops_only_its_surviving_group_and_preserves_leader_code(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    run: Callable[[Path], int],
    leader_code: int,
    descendant_running: bool,
    ignore_term: bool,
) -> None:
    leader = _ExitedLeader(1201, leader_code)
    started = False

    def fake_launch(*_args: object, start_new_session: bool, **_kwargs: object) -> _ExitedLeader:
        nonlocal started
        if started or not start_new_session:
            pytest.fail("QA must launch one dedicated session for this fixture")
        started = True
        return leader

    def fake_killpg(pgid: int, signum: int) -> None:
        nonlocal descendant_running
        if not started or pgid != leader.pid:
            pytest.fail("the supervisor addressed a group outside the fixture")
        if not descendant_running:
            raise ProcessLookupError
        if signum == signal.SIGKILL or (signum == signal.SIGTERM and not ignore_term):
            descendant_running = False

    def unexpected_kill(*_args: object) -> None:
        pytest.fail("the supervisor sent a signal outside the fake group model")

    monkeypatch.setattr(parallel.subprocess, "Popen", fake_launch)
    monkeypatch.setattr(groups, "child_exited_unreaped", lambda _child, _timeout=0: True)
    monkeypatch.setattr(timeout_runner, "child_exited_unreaped", lambda _child, _timeout=0: True)
    monkeypatch.setattr(handoff, "child_exited_unreaped", lambda _child, _timeout=0: True)
    monkeypatch.setattr(parallel, "child_exited_unreaped", lambda _child, _timeout=0: True)
    monkeypatch.setattr(groups, "_group_has_live_members", lambda _pgid: descendant_running)
    monkeypatch.setattr(os, "killpg", fake_killpg)
    monkeypatch.setattr(os, "kill", unexpected_kill)

    assert run(tmp_path) == leader_code
    assert not descendant_running


def test_parallel_job_can_exit_during_resource_measurement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    leader = _ExitedLeader(1401, 0)
    measurement_started = False

    def finish_during_sample(pids: set[int]) -> tuple[dict[int, tuple[int, float]], dict[int, set[int]]]:
        nonlocal measurement_started
        assert pids == {leader.pid}
        measurement_started = True
        return {}, {}

    def empty_group(pgid: int, _signum: int) -> None:
        assert pgid == leader.pid
        raise ProcessLookupError

    monkeypatch.setattr(parallel.subprocess, "Popen", lambda *_args, **_kwargs: leader)
    monkeypatch.setattr(parallel, "child_exited_unreaped", lambda _leader: measurement_started)
    monkeypatch.setattr(parallel, "_process_stats", finish_during_sample)
    monkeypatch.setattr(groups.os, "killpg", empty_group)

    result = parallel.run_jobs([Job("probe", ("inert-command",))], tmp_path, sample_interval=0.01)["probe"]

    assert measurement_started
    assert result.exit_code == 0
    assert result.run_status == "passed"
    assert result.sampled_peak_rss_mib is None


def test_fd_counts_complete_lsof_rows_include_zero_fd_process_records(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        parallel.subprocess,
        "check_output",
        lambda *_args, **_kwargs: "p1501\nf0\nf1\np1502\n",
    )

    assert parallel._fd_counts({1501: {1501, 1502}}) == {1501: 2}


def test_fd_counts_marks_incomplete_lsof_process_set_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(parallel.subprocess, "check_output", lambda *_args, **_kwargs: "p1501\nf0\n")

    assert parallel._fd_counts({1501: {1501, 1502}}) == {1501: None}


def test_fd_counts_control_counts_complete_numeric_descriptor_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(parallel.subprocess, "check_output", lambda *_args, **_kwargs: "p1601\nf0\nf1\n")

    assert parallel._fd_counts({1601: {1601}}) == {1601: 2}


def test_fd_counts_resets_after_malformed_process_field(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        parallel.subprocess,
        "check_output",
        lambda *_args, **_kwargs: "p1701\nf0\nf\u00b2\np\u00b2\nf99\np1702\nf1\n",
    )

    assert parallel._fd_counts({1701: {1701, 1702}}) == {1701: 2}


def test_fd_counts_excludes_lsof_pseudo_descriptors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        parallel.subprocess,
        "check_output",
        lambda *_args, **_kwargs: "p1602\nf0\nfcwd\nfrtd\nftxt\nf1\n",
    )

    assert parallel._fd_counts({1602: {1602}}) == {1602: 2}
