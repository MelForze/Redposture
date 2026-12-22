from __future__ import annotations

import re
from pathlib import Path

import tomlkit
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

from redposture_core.module_registry import AUDIT_MODULE_NAMES, EXPORTERS_ACTION_SPECS_BY_NAME

ROOT = Path(__file__).resolve().parents[1]
LOCK_FILES = (
    "requirements/ci-py312.txt",
    "requirements/ci-py313.txt",
    "requirements/ci-py314.txt",
    "requirements/release-py312.txt",
)
PINNED_REQUIREMENT = re.compile(r"^[A-Za-z0-9_.-]+==[^\s]+$")


def test_ci_lock_files_contain_only_exact_versions() -> None:
    project = tomlkit.parse((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    runtime_dependencies = {canonicalize_name(Requirement(str(value)).name) for value in project["dependencies"]}

    for relative_path in LOCK_FILES:
        path = ROOT / relative_path
        lines = [
            line.strip()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        assert lines, relative_path
        assert all(PINNED_REQUIREMENT.fullmatch(line) for line in lines), relative_path
        assert "pip==26.2.1" in lines
        locked_names = {canonicalize_name(line.partition("==")[0]) for line in lines}
        assert runtime_dependencies <= locked_names, relative_path

    for relative_path in LOCK_FILES[:3]:
        lines = (ROOT / relative_path).read_text(encoding="utf-8").splitlines()
        assert "pytest-socket==0.8.1" in lines
        assert any(line.startswith("editables==") for line in lines)
        assert any(line.startswith("hatchling==") for line in lines)
        assert any(line.startswith("tox==") for line in lines)


def test_local_tox_and_github_ci_delegate_to_shared_runner() -> None:
    local_ci = (ROOT / "scripts/check_ci_matrix.sh").read_text(encoding="utf-8")
    tox = (ROOT / "tox.ini").read_text(encoding="utf-8")
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")

    assert "scripts/run_ci_job.sh lint" in local_ci
    assert "scripts/run_ci_job.sh test" in local_ci
    assert "bash scripts/run_ci_job.sh lint" in tox
    assert "bash scripts/run_ci_job.sh test" in tox
    assert "bash scripts/run_ci_job.sh lint" in workflow
    assert "bash scripts/run_ci_job.sh test-shard" in workflow
    assert "bash scripts/run_ci_job.sh test-merge" in workflow
    assert "run_mutation_smoke.py" not in workflow
    assert "run_mutation_smoke.py" in (ROOT / "scripts/run_output_quality_audit.py").read_text(encoding="utf-8")


def test_ci_pytest_reports_and_exits_on_a_stalled_test() -> None:
    runner = (ROOT / "scripts/run_ci_job.sh").read_text(encoding="utf-8")
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "python -u -m pytest -vv" in runner
    assert "-o faulthandler_timeout=180" in runner
    assert "-o faulthandler_exit_on_timeout=true" in runner
    assert "timeout-minutes: 60" in workflow
    sharding = (ROOT / "scripts/ci_test_shards.py").read_text(encoding="utf-8")
    assert '"faulthandler_timeout=180"' in sharding
    assert '"faulthandler_exit_on_timeout=true"' in sharding


def test_github_ci_keeps_two_independent_shards_and_required_merged_statuses() -> None:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    shards, merged = workflow.split("\n  tests:\n", 1)
    shards = shards.split("\n  test-shards:\n", 1)[1]
    entries = re.findall(r'python-version: "(3\.\d+)"\s+lock-file: (\S+)\s+shard: ([01])', shards)
    assert set(entries) == {
        (f"3.{minor}", f"requirements/ci-py3{minor}.txt", str(index)) for minor in (12, 13, 14) for index in (0, 1)
    }
    assert len(entries) == 6
    assert "fail-fast: false" in shards
    assert 'run: bash scripts/run_ci_job.sh test-shard "${{ matrix.shard }}"' in shards
    assert "name: Tests (py${{ matrix.python-version }})" in merged
    assert re.findall(r'python-version: "(3\.\d+)"\s+lock-file: (\S+)', merged) == [
        (f"3.{minor}", f"requirements/ci-py3{minor}.txt") for minor in (12, 13, 14)
    ]
    assert "needs: test-shards\n    if: ${{ always() }}" in merged
    assert "SHARD_RESULT: ${{ needs.test-shards.result }}" in merged
    assert "Re-run all jobs" in merged
    assert 'if [[ "$SHARD_RESULT" != success ]]; then' in merged
    assert "exit 1" in merged
    assert "continue-on-error" not in workflow
    assert "if-no-files-found: error" in shards
    artifact_prefix = "coverage-${{ github.sha }}-${{ github.run_id }}-${{ github.run_attempt }}-py${{ matrix.python-version }}-shard-"
    assert artifact_prefix + "${{ matrix.shard }}" in shards
    assert artifact_prefix + "0" in merged
    assert artifact_prefix + "1" in merged
    assert "pattern:" not in merged


def test_partial_coverage_requires_unchanged_complete_suite_gates() -> None:
    runner = (ROOT / "scripts/run_ci_job.sh").read_text(encoding="utf-8")
    local_full = runner.split("\n  test)\n", 1)[1].split("\n  test-shard)\n", 1)[0]
    merged = runner.split("\n  test-merge)\n", 1)[1]
    sharding = (ROOT / "scripts/ci_test_shards.py").read_text(encoding="utf-8")
    project = tomlkit.parse((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert project["tool"]["coverage"]["run"]["branch"] is True
    assert project["tool"]["coverage"]["report"]["fail_under"] == 85
    assert "--cov-fail-under=0" not in local_full
    assert "--cov=redposture_core" in local_full
    assert '"--cov-fail-under=0"' in sharding
    assert "scripts.ci_test_shards merge" in merged
    assert merged.index("scripts.ci_test_shards merge") < merged.index("coverage report --fail-under=85")
    for path in (local_full, merged):
        assert 'scripts/check_coverage_per_file.py "$coverage_json" --min 70' in path
        assert 'scripts/check_quality_coverage.py "$coverage_json"' in path
        assert "redposture --version" in path
    focused = (ROOT / "scripts/check_quality_coverage.py").read_text(encoding="utf-8")
    assert "MINIMUM = 85" in focused


def test_supported_python_versions_match_metadata_and_ci() -> None:
    project = tomlkit.parse((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    tox = (ROOT / "tox.ini").read_text(encoding="utf-8")
    local_ci = (ROOT / "scripts/check_ci_matrix.sh").read_text(encoding="utf-8")

    assert project["requires-python"] == ">=3.12"
    for minor in (12, 13, 14):
        assert f"Programming Language :: Python :: 3.{minor}" in project["classifiers"]
        assert f'python-version: "3.{minor}"' in workflow
        assert f"py3{minor}" in tox
        assert f"python3.{minor}" in local_ci
    for minor in (10, 11):
        assert f'python-version: "3.{minor}"' not in workflow
        assert f"py3{minor}" not in tox


def test_github_actions_and_runner_are_pinned() -> None:
    checkout = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1"
    setup_python = "actions/setup-python@5fda3b95a4ea91299a34e894583c3862153e4b97 # v7.0.0"

    for relative_path in (".github/workflows/ci.yml", ".github/workflows/release-smoke.yml"):
        workflow = (ROOT / relative_path).read_text(encoding="utf-8")
        assert checkout in workflow
        assert setup_python in workflow
        assert "runs-on: ubuntu-24.04" in workflow
        assert "contents: read" in workflow
        assert "cache-dependency-path:" in workflow

    release_workflow = (ROOT / ".github/workflows/release-smoke.yml").read_text(encoding="utf-8")
    assert "python -m build --no-isolation" in release_workflow
    assert "python scripts/verify_release_artifact.py dist/*.whl" in release_workflow
    assert "PIP_CONSTRAINT:" in release_workflow
    assert 'test "$(redposture --version)" = "redposture ${expected_version}"' in release_workflow
    ci_workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f # v6.0.0" in ci_workflow
    assert "actions/download-artifact@37930b1c2abaa49bbe596cd826c3c89aef350131 # v7.0.0" in ci_workflow
    uses = re.findall(r"uses: (\S+)", ci_workflow)
    assert uses
    assert all(re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40}", action) for action in uses)


def test_release_smoke_checks_every_installed_cli_surface() -> None:
    workflow = (ROOT / ".github/workflows/release-smoke.yml").read_text(encoding="utf-8")
    command_loop = next(line.strip() for line in workflow.splitlines() if line.strip().startswith("for command in "))
    listed = set(command_loop.partition("for command in ")[2].partition("; do")[0].split())

    assert listed == set(AUDIT_MODULE_NAMES)
    for action in EXPORTERS_ACTION_SPECS_BY_NAME:
        assert f"redposture exporters {action} -h" in workflow


def test_pytest_network_isolation_is_global() -> None:
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    assert '"pytest-socket==0.8.1"' in pyproject
    assert "--disable-socket" in pyproject
    assert "--allow-hosts=127.0.0.1,::1,localhost" in pyproject
    assert "--allow-unix-socket" in pyproject
