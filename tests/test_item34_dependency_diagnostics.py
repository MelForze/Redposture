"""Opt-in regression coverage for dependency-profile timeout diagnostics."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run dependency diagnostics", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "scripts/run_dependency_tests.py"


def _run(tmp_path: Path, source: str, *, timeout: str = "180") -> subprocess.CompletedProcess[str]:
    target = tmp_path / "test_profile.py"
    target.write_text(source, encoding="utf-8")
    return subprocess.run(
        [sys.executable, "-u", str(RUNNER), "--color=no", str(target)],
        cwd=tmp_path,
        env={**os.environ, "REDPOSTURE_DEPENDENCY_TEST_TIMEOUT": timeout},
        capture_output=True,
        text=True,
        timeout=15,
    )


def test_dependency_watchdog_preserves_success_and_every_selected_case(tmp_path: Path) -> None:
    result = _run(tmp_path, "def test_first():\n assert 2 + 2 == 4\ndef test_second():\n assert True\n")

    assert result.returncode == 0, result.stdout + result.stderr
    assert "test_profile.py::test_first PASSED" in result.stdout
    assert "test_profile.py::test_second PASSED" in result.stdout
    assert "2 passed" in result.stdout


def test_dependency_watchdog_preserves_failed_assertion_and_nodeid(tmp_path: Path) -> None:
    result = _run(tmp_path, "def test_failed():\n assert False, 'profile failure stays visible'\n")

    assert result.returncode == 1, result.stdout + result.stderr
    assert "test_profile.py::test_failed FAILED" in result.stdout
    assert "profile failure stays visible" in result.stdout
    assert "Timeout" not in result.stderr


@pytest.mark.parametrize("phase", ["setup", "call", "teardown"])
def test_dependency_watchdog_emits_uncaptured_stack_and_exits_for_each_hung_phase(tmp_path: Path, phase: str) -> None:
    result = _run(
        tmp_path,
        "import time\nimport pytest\n"
        "@pytest.fixture(autouse=True)\n"
        "def profile_fixture():\n"
        f" if {phase!r} == 'setup': time.sleep(30)\n"
        " yield\n"
        f" if {phase!r} == 'teardown': time.sleep(30)\n"
        "def test_stalled_profile():\n"
        f" if {phase!r} == 'call': time.sleep(30)\n",
        timeout="0.2",
    )

    assert result.returncode == 1, result.stdout + result.stderr
    assert "test_profile.py::test_stalled_profile" in result.stdout
    assert "Timeout" in result.stderr
    assert "test_profile.py" in result.stderr
    assert ("profile_fixture" if phase != "call" else "test_stalled_profile") in result.stderr


@pytest.mark.parametrize("timeout", ["0", "-1", "nan", "inf", "invalid"])
def test_dependency_watchdog_rejects_invalid_deadline_before_collection(tmp_path: Path, timeout: str) -> None:
    result = _run(tmp_path, "raise AssertionError('must not collect')\n", timeout=timeout)

    assert result.returncode == 2, result.stdout + result.stderr
    assert "positive finite" in result.stderr
    assert "must not collect" not in result.stdout + result.stderr


def test_dependency_watchdog_closes_original_stderr_descriptor_on_collection_error(tmp_path: Path) -> None:
    target = tmp_path / "test_broken_profile.py"
    target.write_text("this is invalid Python syntax !\n", encoding="utf-8")
    program = """
import importlib.util, json, os, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location('profile_runner', sys.argv[1])
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
owned = []
original_dup, original_close = runner.os.dup, runner.os.close
def duplicate(fd):
    result = original_dup(fd)
    if fd == 2:
        owned.append(result)
    return result
runner.os.dup = duplicate
closed = []
def close(fd):
    closed.append(fd)
    return original_close(fd)
runner.os.close = close
code = runner.main([sys.argv[2]])
Path(sys.argv[3]).write_text(json.dumps({'exit':code, 'owned':owned, 'closed':closed}))
"""
    state = tmp_path / "descriptor-state.json"
    result = subprocess.run(
        [sys.executable, "-c", program, str(RUNNER), str(target), str(state)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    evidence = json.loads(state.read_text())
    assert evidence["exit"] == 2
    assert evidence["owned"] and evidence["owned"][0] in evidence["closed"]
