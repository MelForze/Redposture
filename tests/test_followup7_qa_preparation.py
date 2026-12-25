"""Preparation-failure regressions for offline QA entry points.

These tests never install packages or start project test jobs. Set
REDPOSTURE_INPUT_FUZZ=1 to run this Advanced-only failure-injection module.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline QA preparation cases", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]


def _executable(path: Path, source: str) -> Path:
    path.write_text(source, encoding="utf-8")
    path.chmod(0o755)
    return path


def _compat_env(tmp_path: Path, bootstrap: Path) -> dict[str, str]:
    return {**os.environ, "PYTHON_BOOTSTRAP": str(bootstrap), "TMPDIR": str(tmp_path)}


def _fake_python_source(events: Path, *, fail_pip: bool = False) -> str:
    failure = ""
    if fail_pip:
        failure = (
            "if sys.argv[1:3] == ['-m', 'pip']:\n"
            "    print('controlled pip preparation failure', file=sys.stderr, flush=True)\n"
            "    raise SystemExit(29)\n"
        )
    return (
        "import pathlib, sys\n"
        f"events = pathlib.Path({str(events)!r})\n"
        "with events.open('a') as handle: handle.write(' '.join(sys.argv[1:]) + '\\n')\n"
        + failure
        + "if sys.argv[1:3] == ['-m', 'pip'] and sys.argv[3] == 'check':\n"
        "    raise SystemExit(0)\n"
        "if sys.argv[1].endswith('run_qa_with_timeout.py'):\n"
        "    raise SystemExit(0)\n"
        "if sys.argv[1:2] == ['--version']:\n"
        "    print('redposture 1.0.0')\n"
        "    raise SystemExit(0)\n"
        "raise SystemExit(0)\n"
    )


def test_dependency_compat_venv_failure_cleans_only_its_partial_environment(tmp_path: Path) -> None:
    captured = tmp_path / "created-venv-path"
    sibling = tmp_path / "sibling-output.txt"
    sibling.write_text("keep this output\n", encoding="utf-8")
    bootstrap = _executable(
        tmp_path / "bootstrap-python",
        "#!" + sys.executable + "\n"
        "import pathlib, sys\n"
        "assert sys.argv[1:3] == ['-m', 'venv']\n"
        "venv = pathlib.Path(sys.argv[3])\n"
        "(venv / 'bin').mkdir(parents=True)\n"
        "(venv / 'sentinel').write_text('partial owned environment')\n"
        f"pathlib.Path({str(captured)!r}).write_text(str(venv))\n"
        "raise SystemExit(37)\n",
    )

    result = subprocess.run(
        ["bash", str(ROOT / "scripts/run_dependency_compat.sh"), "min"],
        cwd=ROOT,
        env=_compat_env(tmp_path, bootstrap),
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    assert result.returncode == 37, result.stdout + result.stderr
    assert "pip install" not in result.stdout
    assert "QA timeout" not in result.stdout
    assert "--version" not in result.stdout
    assert captured.exists()
    assert not Path(captured.read_text(encoding="utf-8")).exists(), "partial owned compatibility venv survived failure"
    assert sibling.read_text(encoding="utf-8") == "keep this output\n"


def test_dependency_compat_pip_preparation_error_stops_before_tests_and_cleans_venv(tmp_path: Path) -> None:
    captured = tmp_path / "created-venv-path"
    events = tmp_path / "python-events"
    bootstrap = _executable(
        tmp_path / "bootstrap-python",
        "#!" + sys.executable + "\n"
        "import pathlib, sys\n"
        "assert sys.argv[1:3] == ['-m', 'venv']\n"
        "venv = pathlib.Path(sys.argv[3])\n"
        "(venv / 'bin').mkdir(parents=True)\n"
        f"pathlib.Path({str(captured)!r}).write_text(str(venv))\n"
        "python = venv / 'bin' / 'python'\n"
        f"source = {_fake_python_source(events, fail_pip=True)!r}\n"
        "python.write_text('#!' + sys.executable + '\\n' + source, encoding='utf-8')\n"
        "python.chmod(0o755)\n",
    )

    result = subprocess.run(
        ["bash", str(ROOT / "scripts/run_dependency_compat.sh"), "min"],
        cwd=ROOT,
        env=_compat_env(tmp_path, bootstrap),
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    assert result.returncode == 29, result.stdout + result.stderr
    assert "controlled pip preparation failure" in result.stderr
    observed = events.read_text(encoding="utf-8").splitlines()
    assert observed == ["-m pip install --upgrade pip"]
    assert not Path(captured.read_text(encoding="utf-8")).exists(), "pip failure left its owned venv behind"


def test_dependency_compat_mktemp_enospc_is_nonzero_and_does_not_claim_success(tmp_path: Path) -> None:
    tools = tmp_path / "tools"
    tools.mkdir()
    _executable(tools / "mktemp", "#!/bin/sh\necho 'mktemp: ENOSPC: no space left on device' >&2\nexit 73\n")
    bootstrap = _executable(tmp_path / "bootstrap-python", "#!/bin/sh\necho 'bootstrap must not run' >&2\nexit 90\n")

    result = subprocess.run(
        ["bash", str(ROOT / "scripts/run_dependency_compat.sh"), "min"],
        cwd=ROOT,
        env={**_compat_env(tmp_path, bootstrap), "PATH": f"{tools}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    assert result.returncode == 73, result.stdout + result.stderr
    assert "ENOSPC" in result.stderr
    assert "bootstrap must not run" not in result.stderr
    assert "All checks passed" not in result.stdout
    assert "--version" not in result.stdout


def test_pre_push_reports_ci_venv_preparation_failure_and_preserves_sentinels(tmp_path: Path) -> None:
    venv_root = tmp_path / "ci-venvs"
    existing = venv_root / "py3.13" / "bin"
    existing.mkdir(parents=True)
    sentinel = existing / "sentinel.txt"
    sentinel.write_text("pre-existing environment\n", encoding="utf-8")
    sibling = tmp_path / "sibling.txt"
    sibling.write_text("unrelated output\n", encoding="utf-8")
    events = tmp_path / "bootstrap-events"
    tools = tmp_path / "tools"
    tools.mkdir()
    _executable(
        tools / "python3.12",
        "#!" + sys.executable + "\n"
        "import pathlib, sys\n"
        f"events = pathlib.Path({str(events)!r})\n"
        "with events.open('a') as handle: handle.write(' '.join(sys.argv[1:]) + '\\n')\n"
        "assert sys.argv[1:3] == ['-m', 'venv']\n"
        "venv = pathlib.Path(sys.argv[3])\n"
        "(venv / 'bin').mkdir(parents=True)\n"
        "(venv / 'bin' / 'python').write_text('#!/bin/sh\\nexit 0\\n')\n"
        "(venv / 'bin' / 'python').chmod(0o755)\n"
        "(venv / 'sentinel.txt').write_text('partial newly created environment')\n"
        "raise SystemExit(41)\n",
    )
    report_dir = tmp_path / "prepush-report"
    env = {
        **os.environ,
        "PATH": f"{tools}:{os.environ['PATH']}",
        "REDPOSTURE_CI_VENV_ROOT": str(venv_root),
    }

    result = subprocess.run(
        [
            "bash",
            str(ROOT / "scripts/check_before_push.sh"),
            "--allow-missing",
            "--sequential-tests",
            "--out",
            str(report_dir),
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=8,
        check=False,
    )

    assert result.returncode == 41, result.stdout + result.stderr
    report = (report_dir / "report.md").read_text(encoding="utf-8")
    log = (report_dir / "ci-matrix.log").read_text(encoding="utf-8")
    assert "| ci-matrix | 41 |" in report
    assert "prepare python3.12" in log
    assert "== tests " not in log
    assert "local CI matrix complete" not in log
    assert not (venv_root / "py3.12").exists(), "partial CI environment created by this run survived failure"
    assert sentinel.read_text(encoding="utf-8") == "pre-existing environment\n"
    assert sibling.read_text(encoding="utf-8") == "unrelated output\n"


def test_pre_push_does_not_claim_success_when_every_report_write_hits_enospc(tmp_path: Path) -> None:
    if not Path("/dev/full").exists():
        pytest.skip("/dev/full is required for deterministic ENOSPC report-write injection")
    report_dir = tmp_path / "unwritable-report"
    report_dir.mkdir()
    # /dev/full deterministically rejects writes without consuming disk space.
    (report_dir / "report.md").symlink_to("/dev/full")
    tools = tmp_path / "tools"
    tools.mkdir()
    _executable(tools / "bash", "#!/bin/sh\nexit 0\n")

    result = subprocess.run(
        [
            "/bin/bash",
            str(ROOT / "scripts/check_before_push.sh"),
            "--allow-missing",
            "--sequential-tests",
            "--out",
            str(report_dir),
        ],
        cwd=ROOT,
        env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=8,
        check=False,
    )

    assert result.returncode != 0, result.stdout + result.stderr
    assert "No space left on device" in result.stderr or "ENOSPC" in result.stderr
    assert "All requested checks passed" not in result.stdout


def test_pre_push_does_not_claim_success_when_report_path_is_a_directory(tmp_path: Path) -> None:
    report_dir = tmp_path / "invalid-report"
    report_dir.mkdir()
    (report_dir / "report.md").mkdir()
    tools = tmp_path / "tools"
    tools.mkdir()
    _executable(tools / "bash", "#!/bin/sh\nexit 0\n")

    result = subprocess.run(
        [
            "/bin/bash",
            str(ROOT / "scripts/check_before_push.sh"),
            "--allow-missing",
            "--sequential-tests",
            "--out",
            str(report_dir),
        ],
        cwd=ROOT,
        env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=8,
        check=False,
    )

    assert result.returncode != 0, result.stdout + result.stderr
    assert "Is a directory" in result.stderr
    assert "All requested checks passed" not in result.stdout


def _late_report_failure_tools(tmp_path: Path, report_file: Path, *, diff_exit: int = 0) -> Path:
    tools = tmp_path / "tools"
    tools.mkdir()
    git_source = (
        "#!/bin/sh\n"
        'case "$1" in\n'
        "  rev-parse) echo test-head ;;\n"
        "  status) rm -f " + repr(str(report_file)) + "; mkdir " + repr(str(report_file)) + " ;;\n"
        "  diff) exit " + str(diff_exit) + " ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n"
    )
    _executable(tools / "git", git_source)
    _executable(tools / "bash", "#!/bin/sh\nexit 0\n")
    return tools


def test_pre_push_late_report_append_failure_returns_nonzero(tmp_path: Path) -> None:
    report_dir = tmp_path / "late-report"
    report_file = report_dir / "report.md"
    tools = _late_report_failure_tools(tmp_path, report_file)
    result = subprocess.run(
        [
            "/bin/bash",
            str(ROOT / "scripts/check_before_push.sh"),
            "--allow-missing",
            "--sequential-tests",
            "--out",
            str(report_dir),
        ],
        cwd=ROOT,
        env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=8,
        check=False,
    )

    assert result.returncode == 2, result.stdout + result.stderr
    assert "could not append diff-check result to report" in result.stderr
    assert report_file.is_dir()
    assert "[passed] diff-check" not in result.stdout


def test_pre_push_report_failure_preserves_failing_step_exit(tmp_path: Path) -> None:
    report_dir = tmp_path / "failed-step-report"
    report_file = report_dir / "report.md"
    tools = _late_report_failure_tools(tmp_path, report_file, diff_exit=37)
    result = subprocess.run(
        [
            "/bin/bash",
            str(ROOT / "scripts/check_before_push.sh"),
            "--allow-missing",
            "--sequential-tests",
            "--out",
            str(report_dir),
        ],
        cwd=ROOT,
        env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        timeout=8,
        check=False,
    )

    assert result.returncode == 37, result.stdout + result.stderr
    assert "could not append diff-check result to report" in result.stderr
    assert "[failed] diff-check (exit 37" in result.stderr
    assert report_file.is_dir()


def test_pre_push_reuse_venvs_preserves_preexisting_ci_environment(tmp_path: Path) -> None:
    venv_root = tmp_path / "ci-venvs"
    existing = venv_root / "py3.12" / "bin"
    existing.mkdir(parents=True)
    sentinel = existing / "python"
    sentinel.write_text("installed reusable interpreter\n", encoding="utf-8")
    invocation = tmp_path / "matrix-invocation"
    tools = tmp_path / "tools"
    tools.mkdir()
    _executable(
        tools / "bash",
        f"#!/bin/sh\nprintf '%s\\n' \"$@\" > {str(invocation)!r}\nexit 0\n",
    )
    report_dir = tmp_path / "reuse-report"

    result = subprocess.run(
        [
            "/bin/bash",
            str(ROOT / "scripts/check_before_push.sh"),
            "--reuse-venvs",
            "--allow-missing",
            "--sequential-tests",
            "--out",
            str(report_dir),
        ],
        cwd=ROOT,
        env={
            **os.environ,
            "PATH": f"{tools}:{os.environ['PATH']}",
            "REDPOSTURE_CI_VENV_ROOT": str(venv_root),
        },
        capture_output=True,
        text=True,
        timeout=8,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert "--skip-install" in invocation.read_text(encoding="utf-8").splitlines()
    assert sentinel.read_text(encoding="utf-8") == "installed reusable interpreter\n"
    assert "All requested checks passed" in (report_dir / "report.md").read_text(encoding="utf-8")


def test_dependency_compat_success_control_runs_test_and_version_phases_then_cleans_venv(tmp_path: Path) -> None:
    captured = tmp_path / "created-venv-path"
    events = tmp_path / "python-events"
    bootstrap = _executable(
        tmp_path / "bootstrap-python",
        "#!" + sys.executable + "\n"
        "import pathlib, sys\n"
        "venv = pathlib.Path(sys.argv[3])\n"
        "(venv / 'bin').mkdir(parents=True)\n"
        f"pathlib.Path({str(captured)!r}).write_text(str(venv))\n"
        "python = venv / 'bin' / 'python'\n"
        f"source = {_fake_python_source(events)!r}\n"
        "python.write_text('#!' + sys.executable + '\\n' + source, encoding='utf-8')\n"
        "python.chmod(0o755)\n"
        "redposture = venv / 'bin' / 'redposture'\n"
        "redposture.symlink_to(python)\n",
    )

    result = subprocess.run(
        ["bash", str(ROOT / "scripts/run_dependency_compat.sh"), "min"],
        cwd=ROOT,
        env=_compat_env(tmp_path, bootstrap),
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    observed = events.read_text(encoding="utf-8").splitlines()
    assert any("run_qa_with_timeout.py" in line for line in observed)
    assert observed[-1] == "--version"
    assert "redposture 1.0.0" in result.stdout
    assert not Path(captured.read_text(encoding="utf-8")).exists(), "successful owned compatibility venv survived"
