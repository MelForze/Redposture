"""Offline follow-up cases for QA wrapper artifact ownership."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline QA wrapper cases", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]


def test_full_local_qa_rejects_reused_summary_before_appending_a_new_run(tmp_path: Path) -> None:
    """A reused summary must not make a new run publish a mixed-generation report."""
    artifact_dir = tmp_path / "artifacts"
    sections_dir = artifact_dir / "sections"
    sections_dir.mkdir(parents=True)
    summary = sections_dir / "summary.tsv"
    previous = "section\tstatus\texit_code\tduration_seconds\tlog\nold\tfailed\t9\t1\told.log\n"
    summary.write_text(previous, encoding="utf-8")
    report = artifact_dir / "report.md"
    report.write_text("previous report\n", encoding="utf-8")

    # The fixtures section's only executable is replaced with an inert success
    # stub, so this test never contacts a service or starts CI/Docker.
    fake_python = tmp_path / "python"
    fake_python.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_python.chmod(0o755)
    result = subprocess.run(
        [
            "bash",
            str(ROOT / "scripts/run_full_local_qa.sh"),
            str(artifact_dir),
            "--section",
            "fixtures",
        ],
        cwd=ROOT,
        env={**os.environ, "PYTHON_BIN": str(fake_python)},
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    assert result.returncode == 2, result.stdout + result.stderr
    assert summary.read_text(encoding="utf-8") == previous
    assert report.read_text(encoding="utf-8") == "previous report\n"


def test_full_local_qa_accepts_precreated_empty_artifact_dir_and_sibling_log(tmp_path: Path) -> None:
    artifact_dir = tmp_path / "artifacts"
    (artifact_dir / "sections").mkdir(parents=True)
    parent_log = tmp_path / "console.log"
    parent_log.write_text("handoff log\n", encoding="utf-8")
    fake_python = tmp_path / "python"
    fake_python.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_python.chmod(0o755)

    result = subprocess.run(
        ["bash", str(ROOT / "scripts/run_full_local_qa.sh"), str(artifact_dir), "--section", "fixtures"],
        cwd=ROOT,
        env={**os.environ, "PYTHON_BIN": str(fake_python)},
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert parent_log.read_text(encoding="utf-8") == "handoff log\n"
    assert "fixtures\tpassed\t0\t" in (artifact_dir / "sections/summary.tsv").read_text(encoding="utf-8")


def test_full_local_qa_serializes_simultaneous_first_reservation(tmp_path: Path) -> None:
    artifact_dir = tmp_path / "concurrent-artifacts"
    started = tmp_path / "runner-started"
    fake_python = tmp_path / "python"
    fake_python.write_text(
        f"#!{sys.executable}\nimport pathlib, time\npathlib.Path({str(started)!r}).touch()\ntime.sleep(0.6)\n",
        encoding="utf-8",
    )
    fake_python.chmod(0o755)
    env = {**os.environ, "PYTHON_BIN": str(fake_python)}
    first = subprocess.Popen(
        ["bash", str(ROOT / "scripts/run_full_local_qa.sh"), str(artifact_dir), "--section", "fixtures"],
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        deadline = time.monotonic() + 3
        while not started.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert started.exists(), "first runner did not reach its inert section stub"
        second = subprocess.run(
            ["bash", str(ROOT / "scripts/run_full_local_qa.sh"), str(artifact_dir), "--section", "cli-fuzz"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        output, _ = first.communicate(timeout=5)
        assert second.returncode == 2, second.stdout + second.stderr
        assert "already reserved" in second.stderr
        assert first.returncode == 0, output
        assert not (artifact_dir / ".run_full_local_qa.active").exists()
    finally:
        if first.poll() is None:
            first.kill()
            first.communicate(timeout=3)


def test_dependency_compat_propagates_expired_profile_test_and_cleans_venv(tmp_path: Path) -> None:
    captured_venv = tmp_path / "venv-path"
    bootstrap = tmp_path / "bootstrap-python"
    bootstrap.write_text(
        f"#!{sys.executable}\n"
        "import os, pathlib, sys\n"
        "assert sys.argv[1:3] == ['-m', 'venv']\n"
        "venv = pathlib.Path(sys.argv[3])\n"
        "(venv / 'bin').mkdir(parents=True)\n"
        f"pathlib.Path({str(captured_venv)!r}).write_text(str(venv))\n"
        "python = venv / 'bin' / 'python'\n"
        'python.write_text("#!/usr/bin/env python3\\nimport sys\\n'
        "if sys.argv[1:3] == ['-m', 'pytest'] or sys.argv[1].endswith('run_qa_with_timeout.py'):\\n"
        " print('QA timeout: tests/test_example.py::test_stalled_profile', flush=True)\\n"
        ' raise SystemExit(124)\\n")\n'
        "python.chmod(0o755)\n",
        encoding="utf-8",
    )
    bootstrap.chmod(0o755)

    result = subprocess.run(
        ["bash", str(ROOT / "scripts/run_dependency_compat.sh"), "min"],
        cwd=ROOT,
        env={**os.environ, "PYTHON_BOOTSTRAP": str(bootstrap), "TMPDIR": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    assert result.returncode == 124, result.stdout + result.stderr
    assert "QA timeout: tests/test_example.py::test_stalled_profile" in result.stdout
    assert captured_venv.exists()
    assert not Path(captured_venv.read_text(encoding="utf-8")).exists(), "compatibility venv was not cleaned"
