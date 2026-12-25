"""Opt-in local regressions for shell argument and artifact boundaries."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run shell boundary cases", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]


def _write_fake_python(path: Path, *, exit_code: int = 0, record_env: str | None = None) -> None:
    lines = ["#!/bin/sh"]
    if record_env:
        lines.extend(
            [
                f'printf \'%s\\n\' "$@" > "${record_env}"',
                f'printf \'REDPOSTURE_CLI_PARAM_FUZZ=%s\\n\' "${{REDPOSTURE_CLI_PARAM_FUZZ-unset}}" >> "${record_env}"',
            ]
        )
    lines.append(f"exit {exit_code}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    path.chmod(0o755)


def _copy_wrapper(tmp_path: Path, name: str) -> Path:
    project = tmp_path / "project"
    scripts = project / "scripts"
    scripts.mkdir(parents=True, exist_ok=True)
    wrapper = scripts / name
    shutil.copyfile(ROOT / "scripts" / name, wrapper)
    wrapper.chmod(0o755)
    return wrapper


@pytest.mark.parametrize("exit_code", [0, 23])
def test_cli_param_wrapper_preserves_arguments_environment_and_exit(tmp_path: Path, exit_code: int) -> None:
    wrapper = _copy_wrapper(tmp_path, "run_cli_param_fuzz.sh")
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    record = tmp_path / "received.txt"
    _write_fake_python(fake_bin / "python3", exit_code=exit_code, record_env="ARG_RECORD")

    result = subprocess.run(
        ["/bin/bash", str(wrapper), "value with spaces", "", "--literal=two words"],
        env={**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}", "ARG_RECORD": str(record)},
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )

    assert result.returncode == exit_code
    assert record.read_text(encoding="utf-8").splitlines() == [
        "-m",
        "pytest",
        "tests/test_cli_param_fuzz.py",
        "-q",
        "value with spaces",
        "",
        "--literal=two words",
        "REDPOSTURE_CLI_PARAM_FUZZ=1",
    ]


@pytest.mark.parametrize("wrapper_name", ["run_http_detection_qa.sh", "run_output_quality_audit.sh"])
@pytest.mark.parametrize("exit_code", [0, 29])
def test_python_wrapper_preserves_spaced_artifact_path_and_status(
    tmp_path: Path, wrapper_name: str, exit_code: int
) -> None:
    wrapper = _copy_wrapper(tmp_path, wrapper_name)
    fake = tmp_path / "python interpreter with spaces"
    record = tmp_path / "received.txt"
    _write_fake_python(fake, exit_code=exit_code, record_env="ARG_RECORD")
    artifact = str(tmp_path / "artifact directory with spaces")

    result = subprocess.run(
        ["/bin/bash", str(wrapper), artifact],
        env={**os.environ, "PYTHON_BIN": str(fake), "ARG_RECORD": str(record)},
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )

    assert result.returncode == exit_code
    args = record.read_text(encoding="utf-8").splitlines()
    if wrapper_name == "run_http_detection_qa.sh":
        expected = [
            str((tmp_path / "project/scripts/run_http_detection_qa.py").resolve()),
            artifact,
            "REDPOSTURE_CLI_PARAM_FUZZ=unset",
        ]
    else:
        expected = [
            str((tmp_path / "project/scripts/run_output_quality_audit.py").resolve()),
            artifact,
            "REDPOSTURE_CLI_PARAM_FUZZ=unset",
        ]
    assert args == expected


def _make_lock_fixture(tmp_path: Path, *, fail_freeze: bool) -> tuple[Path, Path, Path]:
    project = tmp_path / "lock project"
    scripts = project / "scripts"
    requirements = project / "requirements"
    scripts.mkdir(parents=True)
    requirements.mkdir()
    wrapper = scripts / "update_ci_locks.sh"
    shutil.copyfile(ROOT / "scripts/update_ci_locks.sh", wrapper)
    existing = requirements / "ci-py312.txt"
    existing.write_text("previous complete lock\n", encoding="utf-8")
    fake_bin = tmp_path / "python-bin"
    fake_bin.mkdir()
    for command in ("dirname", "mkdir", "mktemp", "mv", "rm", "sort"):
        utility = shutil.which(command)
        assert utility is not None
        (fake_bin / command).symlink_to(utility)
    bootstrap = fake_bin / "python3.12"
    bootstrap.write_text(
        f"#!{sys.executable}\n"
        "import os, pathlib, shutil, sys\n"
        "if sys.argv[1:3] == ['-m', 'venv']:\n"
        "    venv = pathlib.Path(sys.argv[3])\n"
        "    (venv / 'bin').mkdir(parents=True)\n"
        "    shutil.copyfile(__file__, venv / 'bin/python')\n"
        "    (venv / 'bin/python').chmod(0o755)\n"
        "elif sys.argv[1:3] == ['-m', 'pip'] and sys.argv[3:4] == ['freeze']:\n"
        "    print('zeta==2.0\\nAlpha==1.0')\n"
        f"    raise SystemExit({19 if fail_freeze else 0})\n"
        "else:\n"
        "    raise SystemExit(0)\n",
        encoding="utf-8",
    )
    bootstrap.chmod(0o755)
    return wrapper, existing, fake_bin


def test_update_ci_locks_freeze_failure_preserves_previous_lock(tmp_path: Path) -> None:
    wrapper, lock, fake_bin = _make_lock_fixture(tmp_path, fail_freeze=True)
    for minor in ("13", "14"):
        (fake_bin / f"python3.{minor}").symlink_to(fake_bin / "python3.12")
    previous = lock.read_bytes()
    result = subprocess.run(
        ["/bin/bash", str(wrapper)],
        env={**os.environ, "PATH": str(fake_bin), "TMPDIR": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )

    assert result.returncode == 19
    assert lock.read_bytes() == previous
    assert not list(lock.parent.glob(".ci-py312.*"))


def test_update_ci_locks_reports_missing_required_interpreter_without_touching_locks(tmp_path: Path) -> None:
    wrapper, lock, fake_bin = _make_lock_fixture(tmp_path, fail_freeze=False)
    # The fake 3.12 interpreter exists, but the next required profile is absent.
    result = subprocess.run(
        ["/bin/bash", str(wrapper)],
        env={**os.environ, "PATH": str(fake_bin), "TMPDIR": str(tmp_path)},
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )

    assert result.returncode == 2
    assert "missing required interpreter: python3.13" in result.stderr
    assert lock.read_text(encoding="utf-8") == "previous complete lock\n"


@pytest.mark.parametrize(
    ("matrix_output", "expected_completeness"),
    [
        (
            "[!] skipped missing Python interpreters: python3.14\n",
            "CI matrix completeness: partial; missing Python interpreters were skipped by --allow-missing.",
        ),
        ("== local CI matrix complete ==\n", "All requested checks passed."),
    ],
    ids=["missing-interpreter-is-partial", "all-available-interpreters-passed"],
)
def test_pre_push_report_marks_only_actual_missing_interpreters_partial(
    tmp_path: Path, matrix_output: str, expected_completeness: str
) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    git = fake_bin / "git"
    git.write_text(
        '#!/bin/sh\ncase "$1" in rev-parse) echo abc123;; status) exit 0;; diff) exit 0;; esac\n',
        encoding="utf-8",
    )
    git.chmod(0o755)
    bash = fake_bin / "bash"
    bash.write_text(
        f"#!/bin/sh\ncat <<'QA_OUTPUT'\n{matrix_output}QA_OUTPUT\nexit 0\n",
        encoding="utf-8",
    )
    bash.chmod(0o755)
    report_dir = tmp_path / "report"

    result = subprocess.run(
        ["/bin/bash", str(ROOT / "scripts/check_before_push.sh"), "--allow-missing", "--out", str(report_dir)],
        cwd=ROOT,
        env={**os.environ, "PATH": f"{fake_bin}:{os.environ['PATH']}"},
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    report = (report_dir / "report.md").read_text(encoding="utf-8")
    assert expected_completeness in report
    assert ("CI matrix completeness: partial" in report) == ("skipped missing Python interpreters" in matrix_output)


def test_update_ci_locks_success_sorts_all_profiles_and_repeats_cleanly(tmp_path: Path) -> None:
    wrapper, lock, fake_bin = _make_lock_fixture(tmp_path, fail_freeze=False)
    for minor in ("13", "14"):
        (fake_bin / f"python3.{minor}").symlink_to(fake_bin / "python3.12")
    snapshots = []
    for _run in range(2):
        result = subprocess.run(
            ["/bin/bash", str(wrapper)],
            env={**os.environ, "PATH": str(fake_bin), "TMPDIR": str(tmp_path)},
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        profiles = {path.name: path.read_text(encoding="utf-8") for path in lock.parent.iterdir()}
        assert set(profiles) == {"ci-py312.txt", "ci-py313.txt", "ci-py314.txt", "release-py312.txt"}
        assert all(text.splitlines()[-2:] == ["Alpha==1.0", "zeta==2.0"] for text in profiles.values())
        assert not list(tmp_path.glob("redposture-locks.*"))
        snapshots.append(profiles)
    assert snapshots[0] == snapshots[1]
