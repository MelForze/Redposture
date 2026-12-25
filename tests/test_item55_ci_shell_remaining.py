"""Opt-in offline acceptance for local CI shell entrypoints."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run item 55 CI shell fixtures", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]


def _copy_scripts(project: Path, *names: str) -> None:
    scripts = project / "scripts"
    scripts.mkdir(parents=True, exist_ok=True)
    for name in names:
        shutil.copy2(ROOT / "scripts" / name, scripts / name)


def _symlink_tools(bindir: Path, names: tuple[str, ...]) -> None:
    bindir.mkdir(parents=True, exist_ok=True)
    for name in names:
        resolved = shutil.which(name)
        assert resolved is not None, f"fixture needs local utility {name}"
        (bindir / name).symlink_to(resolved)


_FAKE_GIT = r"""#!/usr/bin/env python3
import json
import os
import subprocess
import sys

args = sys.argv[1:]
with open(os.environ["ITEM55_GIT_CALLS"], "a", encoding="utf-8") as calls:
    calls.write(json.dumps(args) + "\n")
if args[:1] == ["rev-parse"]:
    print("fixture-head")
    raise SystemExit(0)
if args[:1] == ["status"]:
    raise SystemExit(0)
if args[:1] == ["diff"]:
    if len(args) > 1 and args[1] == "--check":
        raise SystemExit(int(os.environ.get("ITEM55_DIFF_CHECK_EXIT", "0")))
    if len(args) > 1 and args[1] == "--quiet":
        raise SystemExit(int(os.environ.get("ITEM55_DIFF_QUIET_EXIT", "0")))
    raise SystemExit(0)
if args[:1] == ["archive"]:
    if os.environ.get("ITEM55_ARCHIVE_FAIL") == "1":
        raise SystemExit(29)
    raise SystemExit(subprocess.call(["tar", "-cf", "-", "-C", os.environ["ITEM55_ARCHIVE_ROOT"], "scripts"]))
raise SystemExit(0)
"""


def _git_fixture(bindir: Path) -> None:
    fake_git = bindir / "git"
    fake_git.write_text(f"#!{sys.executable}\n" + _FAKE_GIT, encoding="utf-8")
    fake_git.chmod(0o755)


def test_pre_push_diff_check_failure_skips_ci_matrix(tmp_path: Path) -> None:
    project = tmp_path / "prepush project"
    _copy_scripts(project, "check_before_push.sh", "check_ci_matrix.sh", "run_ci_job.sh")
    bindir = tmp_path / "bin"
    _symlink_tools(bindir, ("bash", "date", "dirname", "mkdir", "tee", "tail", "grep"))
    _git_fixture(bindir)
    calls = tmp_path / "git-calls.jsonl"
    out = tmp_path / "report with spaces"

    result = subprocess.run(
        ["/bin/bash", str(project / "scripts/check_before_push.sh"), "--out", str(out)],
        cwd=project,
        env={
            **os.environ,
            "PATH": str(bindir),
            "ITEM55_GIT_CALLS": str(calls),
            "ITEM55_DIFF_CHECK_EXIT": "19",
        },
        capture_output=True,
        text=True,
        timeout=10,
    )

    git_calls = [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()]
    assert result.returncode == 19, result.stdout + result.stderr
    assert ["diff", "--check", "HEAD", "--"] in git_calls
    assert not any(args[:2] == ["diff", "--quiet"] for args in git_calls)
    assert not (out / "ci-matrix.log").exists()
    assert "| diff-check | 19 |" in (out / "report.md").read_text(encoding="utf-8")


_FAKE_VENV_PYTHON = r"""import sys
import os
from pathlib import Path

observed = os.environ.get("ITEM55_SNAPSHOT_OBSERVED")
if observed:
    marker = Path("snapshot-marker.txt").read_text(encoding="utf-8").strip()
    with open(observed, "a", encoding="utf-8") as output:
        output.write(marker + "\n")
if sys.argv[1:2] == ["-c"]:
    print("py312")
raise SystemExit(0)
"""


_FAKE_BOOTSTRAP = r"""import os
import pathlib
import sys

if sys.argv[1:3] == ["-m", "venv"]:
    venv = pathlib.Path(sys.argv[3])
    bindir = venv / "bin"
    bindir.mkdir(parents=True, exist_ok=True)
    python = bindir / "python"
    python.write_text("#!" + sys.executable + "\n" + os.environ["ITEM55_VENV_PYTHON_SOURCE"], encoding="utf-8")
    python.chmod(0o755)
    for name in ("ruff", "mypy", "redposture"):
        command = bindir / name
        command.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        command.chmod(0o755)
    raise SystemExit(0)
raise SystemExit(0)
"""


def _partial_matrix_tools(bindir: Path) -> None:
    bootstrap = bindir / "python3.12"
    bootstrap.write_text(f"#!{sys.executable}\n" + _FAKE_BOOTSTRAP, encoding="utf-8")
    bootstrap.chmod(0o755)


def test_pre_push_reports_partial_matrix_for_missing_interpreters_from_real_matrix_wrapper(tmp_path: Path) -> None:
    project = tmp_path / "prepush project"
    _copy_scripts(project, "check_before_push.sh", "check_ci_matrix.sh", "run_ci_job.sh")
    bindir = tmp_path / "bin"
    _symlink_tools(bindir, ("bash", "date", "dirname", "mkdir", "tee", "tail", "grep", "rm"))
    _git_fixture(bindir)
    _partial_matrix_tools(bindir)
    calls = tmp_path / "git-calls.jsonl"
    out = tmp_path / "partial report"

    result = subprocess.run(
        [
            "/bin/bash",
            str(project / "scripts/check_before_push.sh"),
            "--allow-missing",
            "--reuse-venvs",
            "--sequential-tests",
            "--out",
            str(out),
        ],
        cwd=project,
        env={
            **os.environ,
            "PATH": str(bindir),
            "ITEM55_GIT_CALLS": str(calls),
            "REDPOSTURE_CI_VENV_ROOT": str(tmp_path / "venvs with spaces"),
            "ITEM55_VENV_PYTHON_SOURCE": _FAKE_VENV_PYTHON,
        },
        capture_output=True,
        text=True,
        timeout=15,
    )

    report = (out / "report.md").read_text(encoding="utf-8")
    log = (out / "ci-matrix.log").read_text(encoding="utf-8")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "CI matrix completeness: partial" in report
    assert "skipped missing Python interpreters: python3.13 python3.14" in log
    assert "source: current working tree" in log
    assert not any(args[:1] == ["archive"] for args in map(json.loads, calls.read_text().splitlines()))


def test_historical_head_archive_preparation_failure_cleans_temporary_snapshot(tmp_path: Path) -> None:
    project = tmp_path / "historical project"
    _copy_scripts(project, "check_ci_matrix.sh", "run_ci_job.sh")
    bindir = tmp_path / "bin"
    _symlink_tools(bindir, ("bash", "dirname", "mkdir", "mktemp", "tar", "rm"))
    _git_fixture(bindir)
    calls = tmp_path / "git-calls.jsonl"

    result = subprocess.run(
        ["/bin/bash", str(project / "scripts/check_ci_matrix.sh"), "--skip-install"],
        cwd=project,
        env={
            **os.environ,
            "PATH": str(bindir),
            "ITEM55_GIT_CALLS": str(calls),
            "ITEM55_ARCHIVE_ROOT": str(project),
            "TMPDIR": str(tmp_path),
            "REDPOSTURE_CI_VENV_ROOT": str(tmp_path / "external venvs"),
        },
        capture_output=True,
        text=True,
        timeout=10,
    )

    assert result.returncode == 2, result.stdout + result.stderr
    assert "source: clean tracked HEAD archive" in result.stdout
    assert "missing required Python interpreters: python3.12 python3.13 python3.14" in result.stderr
    assert "rerun with --allow-missing for a partial local check" in result.stderr
    assert not list(tmp_path.glob("redposture-ci-head.*"))
    assert ["archive", "HEAD"] in [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()]


def test_ci_matrix_observes_distinct_worktree_and_historical_head_snapshots(tmp_path: Path) -> None:
    project = tmp_path / "snapshot project"
    _copy_scripts(project, "check_ci_matrix.sh", "run_ci_job.sh")
    (project / "snapshot-marker.txt").write_text("HEAD\n", encoding="utf-8")
    subprocess.run(["git", "init", str(project)], check=True, capture_output=True, text=True, timeout=10)
    subprocess.run(["git", "-C", str(project), "add", "scripts", "snapshot-marker.txt"], check=True, timeout=10)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=CI fixture",
            "-c",
            "user.email=ci-fixture@example.invalid",
            "-C",
            str(project),
            "commit",
            "-m",
            "fixture HEAD",
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    (project / "snapshot-marker.txt").write_text("WORKTREE\n", encoding="utf-8")

    bindir = tmp_path / "bin"
    _symlink_tools(bindir, ("bash", "dirname", "git", "mkdir", "mktemp", "tar", "rm"))
    _partial_matrix_tools(bindir)
    observed = tmp_path / "observed-markers.txt"
    env = {
        **os.environ,
        "PATH": str(bindir),
        "REDPOSTURE_CI_VENV_ROOT": str(tmp_path / "venvs with spaces"),
        "TMPDIR": str(tmp_path),
        "ITEM55_VENV_PYTHON_SOURCE": _FAKE_VENV_PYTHON,
        "ITEM55_SNAPSHOT_OBSERVED": str(observed),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }

    worktree = subprocess.run(
        ["/bin/bash", str(project / "scripts/check_ci_matrix.sh"), "--worktree", "--skip-install", "--allow-missing"],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    historical = subprocess.run(
        [
            "/bin/bash",
            str(project / "scripts/check_ci_matrix.sh"),
            "--skip-install",
            "--allow-missing",
            "--allow-dirty",
        ],
        cwd=project,
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )

    markers = observed.read_text(encoding="utf-8").splitlines()
    assert worktree.returncode == 0, worktree.stdout + worktree.stderr
    assert "source: current working tree" in worktree.stdout
    assert historical.returncode == 0, historical.stdout + historical.stderr
    assert "source: clean tracked HEAD archive" in historical.stdout
    assert "WORKTREE" in markers
    assert "HEAD" in markers
    assert not list(tmp_path.glob("redposture-ci-head.*"))


_FAKE_DOCKER = r"""#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
with open(os.environ["ITEM55_DOCKER_CALLS"], "a", encoding="utf-8") as output:
    output.write(json.dumps(args) + "\n")
if args[:1] == ["compose"] and "config" in args:
    print(json.dumps({"name": "project with spaces", "services": {}}))
elif args[:3] == ["volume", "ls", "-q"] and "--filter" not in args:
    print("borrowed-volume")
raise SystemExit(0)
"""


def test_volume_guard_preserves_compose_and_ordinary_docker_argv_and_borrowed_volume(tmp_path: Path) -> None:
    project = tmp_path / "guard project"
    _copy_scripts(project, "qa_volume_guard.sh", "qa_owned_volumes.py")
    bindir = tmp_path / "bin"
    _symlink_tools(bindir, ("bash",))
    docker = bindir / "docker"
    docker.write_text(f"#!{sys.executable}\n" + _FAKE_DOCKER, encoding="utf-8")
    docker.chmod(0o755)
    calls = tmp_path / "docker-calls.jsonl"
    ledger_dir = tmp_path / "ledger with spaces"
    harness = tmp_path / "exercise guard.sh"
    harness.write_text(
        "set -euo pipefail\n"
        f"ROOT_DIR={str(project)!r}\n"
        f"PYTHON_BIN={sys.executable!r}\n"
        f"QA_VOLUME_LEDGER_DIR={str(ledger_dir)!r}\n"
        'source "$ROOT_DIR/scripts/qa_volume_guard.sh"\n'
        "docker compose --project-name 'project with spaces' --file 'compose file.yml' up --env-file '' 'value with spaces'\n"
        "docker compose --project-name 'project with spaces' --file 'compose file.yml' down --volumes --remove-orphans '' 'value with spaces'\n"
        "docker pull '' 'ordinary arg with spaces'\n",
        encoding="utf-8",
    )

    result = subprocess.run(
        ["/bin/bash", str(harness)],
        cwd=project,
        env={**os.environ, "PATH": str(bindir), "ITEM55_DOCKER_CALLS": str(calls)},
        capture_output=True,
        text=True,
        timeout=10,
    )

    docker_calls = [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()]
    guarded_up = [
        "compose",
        "--project-name",
        "project with spaces",
        "--file",
        "compose file.yml",
        "up",
        "--env-file",
        "",
        "value with spaces",
    ]
    guarded_down = [
        "compose",
        "--project-name",
        "project with spaces",
        "--file",
        "compose file.yml",
        "down",
        "--remove-orphans",
        "",
        "value with spaces",
    ]
    assert result.returncode == 0, result.stdout + result.stderr
    assert guarded_up in docker_calls
    assert guarded_down in docker_calls
    assert ["pull", "", "ordinary arg with spaces"] in docker_calls
    assert not any(args[:2] == ["volume", "rm"] for args in docker_calls)
    ledgers = list(ledger_dir.glob("*.json"))
    assert len(ledgers) == 1
    ledger = json.loads(ledgers[0].read_text(encoding="utf-8"))
    assert ledger["selector"] == {"label": "com.docker.compose.project", "owner": "project with spaces"}
    assert ledger["baseline"] == ["borrowed-volume"]
    assert ledger["volumes"] == {}


_MERGE_DISPATCHER = r"""import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.getcwd())
args = sys.argv[1:]
with open(os.environ["ITEM55_PYTHON_CALLS"], "a", encoding="utf-8") as output:
    output.write(json.dumps(args) + "\n")
if args[:3] == ["-u", "-m", "scripts.ci_test_shards"] and len(args) > 3 and args[3] == "merge":
    import scripts.ci_test_shards as shards
    shards.collect_plan = lambda _count, _identity: {"shards": [{}, {}], "nodeids": []}
    raise SystemExit(shards.main(args[3:]))
if args[:1] == ["-c"]:
    print("py312")
raise SystemExit(0)
"""


@pytest.mark.parametrize("evidence", ["missing", "incomplete"], ids=["missing-shards", "incomplete-shard-files"])
def test_run_ci_job_test_merge_rejects_missing_or_incomplete_evidence_before_coverage_gates(
    tmp_path: Path, evidence: str
) -> None:
    project = tmp_path / "merge project"
    _copy_scripts(project, "run_ci_job.sh", "ci_test_shards.py")
    inputs = tmp_path / "shard inputs"
    inputs.mkdir()
    if evidence == "incomplete":
        (inputs / "shard-0").mkdir()
        (inputs / "shard-1").mkdir()
    output = tmp_path / "merged output"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _symlink_tools(bindir, ("dirname",))
    fake_python = bindir / "python"
    fake_python.write_text(f"#!{sys.executable}\n" + _MERGE_DISPATCHER, encoding="utf-8")
    fake_python.chmod(0o755)
    calls = tmp_path / "python-calls.jsonl"

    result = subprocess.run(
        ["/bin/bash", str(project / "scripts/run_ci_job.sh"), "test-merge", str(inputs)],
        cwd=project,
        env={
            **os.environ,
            "PATH": str(bindir),
            "ITEM55_PYTHON_CALLS": str(calls),
            "REDPOSTURE_COVERAGE_DIR": str(output),
        },
        capture_output=True,
        text=True,
        timeout=10,
    )

    invocations = [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines()]
    assert result.returncode == 2, result.stdout + result.stderr
    assert "verify complete selection" in result.stdout
    assert not any("coverage" in arg for invocation in invocations for arg in invocation)
    assert len(invocations) == 2  # interpreter tag plus the real merge helper dispatch
    assert not (output / "coverage.json").exists()
