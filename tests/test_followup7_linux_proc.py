"""Opt-in regression cases for Linux /proc process-group cleanup evidence."""

from __future__ import annotations

import errno
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run Linux /proc QA cases", allow_module_level=True)

from scripts import qa_process_group as groups  # noqa: E402


class _Entry:
    def __init__(self, name: str, path: str | Path | None = None) -> None:
        self.name = name
        self.path = str(path if path is not None else f"/proc/{name}")


def _stat_entry(monkeypatch: pytest.MonkeyPatch, entries: list[_Entry], files: dict[str, bytes], errors=None) -> None:
    errors = errors or {}

    class _Scan:
        def __enter__(self):
            return iter(entries)

        def __exit__(self, *_args):
            return False

    def fake_open(path: str, mode: str = "r", *args, **kwargs):
        del mode, args, kwargs
        if path in errors:
            raise errors[path]
        return _BytesContext(files[path])

    monkeypatch.setattr(groups.sys, "platform", "linux")
    monkeypatch.setattr(groups.os, "scandir", lambda _path: _Scan())
    monkeypatch.setattr("builtins.open", fake_open)


class _BytesContext:
    def __init__(self, value: bytes) -> None:
        self.value = value

    def __enter__(self):
        from io import BytesIO

        self.stream = BytesIO(self.value)
        return self.stream

    def __exit__(self, *_args):
        self.stream.close()
        return False


def test_proc_enumeration_failure_is_unknown(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(_path):
        raise PermissionError(errno.EACCES, "proc unavailable")

    monkeypatch.setattr(groups.sys, "platform", "linux")
    monkeypatch.setattr(groups.os, "scandir", fail)

    assert groups._group_has_live_members(2101) is None


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("permission", None),
        ("malformed", None),
        ("disappeared", False),
        ("zombie", False),
        ("live", True),
    ],
    ids=["stat-permission", "malformed-stat", "pid-disappeared", "zombie-only", "live-member"],
)
def test_proc_stat_evidence_preserves_unknown_false_and_true(
    monkeypatch: pytest.MonkeyPatch, case: str, expected: bool | None
) -> None:
    entry = _Entry("2102")
    path = f"{entry.path}/stat"
    files = {
        path: {
            "malformed": b"not a proc stat record",
            "zombie": b"2102 (worker name) Z 1 2101 2101",
            "live": b"2102 (worker ) with parens) S 1 2101 2101",
        }.get(case, b"")
    }
    errors = (
        {path: PermissionError(errno.EACCES, "stat denied")}
        if case == "permission"
        else {path: FileNotFoundError(errno.ENOENT, "process disappeared")}
        if case == "disappeared"
        else {}
    )
    _stat_entry(monkeypatch, [entry], files, errors)

    assert groups._group_has_live_members(2101) is expected


@pytest.mark.parametrize(
    ("error", "expected"),
    [(ProcessLookupError(), False), (PermissionError(errno.EPERM, "denied"), None)],
    ids=["absent-is-false", "permission-is-unknown"],
)
def test_group_exists_keeps_false_distinct_from_unknown(
    monkeypatch: pytest.MonkeyPatch, error: OSError, expected: bool | None
) -> None:
    def fail(_pgid: int, _signum: int) -> None:
        raise error

    monkeypatch.setattr(groups.os, "killpg", fail)
    assert groups._group_exists(2103) is expected


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="requires Linux /proc and waitid(WNOWAIT)")
def test_linux_partial_proc_evidence_cleans_owned_sessions_and_preserves_control(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Incomplete unrelated proc entries do not hide an owned live group member."""
    if not hasattr(os, "waitid") or not hasattr(os, "WNOWAIT"):
        pytest.skip("requires waitid(WNOWAIT)")

    ready = tmp_path / "owned-ready"
    heartbeat = tmp_path / "owned-heartbeat"
    control_ready = tmp_path / "control-ready"
    control_stop = tmp_path / "control-stop"
    leader_code = 23

    descendant_program = "\n".join(
        [
            "import os, pathlib, signal, time",
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)",
            f"p = pathlib.Path({str(heartbeat)!r}).open('ab', buffering=0)",
            "p.write(b'.')",
            f"pathlib.Path({str(ready)!r}).write_text(str(os.getpid()))",
            "while True:",
            "    time.sleep(.02)",
            "    p.write(b'.')",
        ]
    )
    leader_program = (
        "import pathlib,subprocess,sys,time; "
        f"subprocess.Popen([sys.executable,'-c',{descendant_program!r}]); "
        f"ready=pathlib.Path({str(ready)!r}); deadline=time.monotonic()+3; "
        'exec("while not ready.exists() and time.monotonic()<deadline: time.sleep(.01)"); '
        "sys.exit(" + str(leader_code) + ")"
    )
    control_program = (
        "import pathlib,signal,time; "
        f"ready=pathlib.Path({str(control_ready)!r}); stop=pathlib.Path({str(control_stop)!r}); "
        "ready.write_text('ready'); "
        'exec("while not stop.exists(): time.sleep(.01)")'
    )
    real_scandir = os.scandir
    partial_reads = 0

    def proc_with_one_unreadable_unrelated_entry(path: str):
        nonlocal partial_reads
        actual = list(real_scandir(path))
        matching = []
        for entry in actual:
            if entry.name.isdigit():
                try:
                    raw = Path(entry.path, "stat").read_bytes()
                except OSError:
                    continue
                suffix = raw.rpartition(b") ")[2].split()
                if len(suffix) >= 3 and suffix[2] == str(owned.pid).encode():
                    matching.append(entry)
        if matching:
            partial_reads += 1
            # Encounter the denied entry before a known live member so the
            # assertion exercises incomplete evidence instead of early return.
            actual = [_Entry("999999999"), *matching]

        class _Scan:
            def __enter__(self):
                return iter(actual)

            def __exit__(self, *_args):
                return False

        return _Scan()

    real_open = open

    def open_with_unrelated_denial(path, mode="r", *args, **kwargs):
        if str(path) == "/proc/999999999/stat":
            raise PermissionError(errno.EACCES, "synthetic unrelated proc denial")
        return real_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(groups.os, "scandir", proc_with_one_unreadable_unrelated_entry)
    monkeypatch.setattr("builtins.open", open_with_unrelated_denial)

    owned = None
    owned_aux = None
    control = None
    try:
        owned = subprocess.Popen([sys.executable, "-c", leader_program], start_new_session=True)
        owned_aux = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"], start_new_session=True)
        control = subprocess.Popen([sys.executable, "-c", control_program], start_new_session=True)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and (not ready.exists() or not control_ready.exists()):
            time.sleep(0.01)
        assert ready.exists() and control_ready.exists(), "fixture processes did not reach their ready barriers"
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not groups.child_exited_unreaped(owned, 0.02):
            pass
        assert groups.child_exited_unreaped(owned)
        assert owned.returncode is None, "leader must remain unreaped while its session is addressed"
        child_pid = int(ready.read_text())
        assert os.getpgid(child_pid) == owned.pid
        assert os.getpgid(control.pid) == control.pid

        assert groups._group_has_live_members(owned.pid) is True
        groups.stop_process_groups([owned, owned_aux], signal.SIGTERM, grace=0.15)
        assert owned.returncode == leader_code
        assert owned_aux.returncode == -signal.SIGTERM
        assert control.returncode is None, "separate control session must survive owned cleanup"
        assert partial_reads > 0

        # The stubborn owned child is stopped by cleanup; bounded polling
        # avoids relying on a fixed timing sleep for process disappearance.
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            try:
                os.kill(child_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.01)
        else:
            # A killed orphan can briefly remain as a zombie until init reaps it.
            stat = Path(f"/proc/{child_pid}/stat")
            assert stat.exists() and stat.read_bytes().rpartition(b") ")[2].startswith(b"Z ")

        control_stop.touch()
        assert control.wait(timeout=2) == 0
    finally:
        # Only groups launched and pinned by this fixture may be signalled.
        for child in (owned, owned_aux, control):
            if child is not None and child.returncode is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
        control_stop.touch()
