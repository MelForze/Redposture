"""Exercise the hosted shard commands with real pytest and branch data."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

coverage = pytest.importorskip("coverage", reason="the CI runner requires coverage.py", exc_type=ModuleNotFoundError)
pytest.importorskip("pytest_cov", reason="the CI runner requires pytest-cov", exc_type=ModuleNotFoundError)

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def _python(root: Path, env: dict[str, str], *args: str, expected: int = 0) -> str:
    completed = subprocess.run(
        [sys.executable, "-m", *args], cwd=root, env=env, capture_output=True, text=True, timeout=30
    )
    output = completed.stdout + completed.stderr
    assert completed.returncode == expected, output
    return output


@pytest.fixture(scope="module")
def completed_shards(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path, dict[str, str]]:
    git = shutil.which("git")
    if git is None:
        pytest.skip("the CI runner requires Git")
    sandbox = tmp_path_factory.mktemp("ci-shard-roundtrip").resolve()
    root = sandbox / "example checkout"
    scripts = root / "scripts"
    scripts.mkdir(parents=True)
    for name in ("ci_test_shards.py", "ci_test_shard_weights.json"):
        shutil.copyfile(SCRIPTS / name, scripts / name)
    (root / ".gitignore").write_text("__pycache__/\n.pytest_cache/\n", encoding="utf-8")
    (root / "pyproject.toml").write_text(
        """[tool.pytest.ini_options]
testpaths = ["tests"]
addopts = "-m 'not audit' --strict-markers"
markers = ["audit: opt-in case"]

[tool.coverage.run]
source = ["redposture_core"]
branch = true
""",
        encoding="utf-8",
    )
    (root / "conftest.py").write_text(
        """import os

def pytest_configure(config):
    registration = os.environ.get("QA_ROUNDTRIP_MARKERS")
    markers = ["empty: empty report", "populated: populated report"]
    if registration == "reverse":
        markers.reverse()
    elif registration == "changed":
        markers[0] = "empty: different definition"
    for marker in markers:
        config.addinivalue_line("markers", marker)
""",
        encoding="utf-8",
    )
    package = root / "redposture_core"
    package.mkdir()
    (package / "__init__.py").touch()
    (package / "report.py").write_text(
        """def describe(total):
    if total:
        return f"{total} items"
    return "empty"
""",
        encoding="utf-8",
    )
    suite = root / "tests"
    suite.mkdir()
    (suite / "test_empty.py").write_text(
        """import pytest

from redposture_core.report import describe

@pytest.mark.empty
def test_empty():
    assert describe(0) == "empty"

@pytest.mark.skip(reason="unavailable feature")
def test_skipped():
    pytest.fail("an existing skip must be preserved")

@pytest.mark.audit
def test_opt_in():
    pytest.fail("the default selector must exclude this test")
""",
        encoding="utf-8",
    )
    (suite / "test_populated.py").write_text(
        """import os
import pytest

from redposture_core.report import describe

@pytest.mark.populated
def test_populated():
    outcome = os.environ.get("QA_ROUNDTRIP_OUTCOME")
    if outcome == "failed":
        pytest.fail("controlled failure")
    if outcome == "interrupted":
        raise KeyboardInterrupt
    assert describe(3) == "3 items"
""",
        encoding="utf-8",
    )
    env = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith(("COVERAGE_", "COV_CORE_", "GIT_", "GITHUB_", "PYTEST_", "QA_ROUNDTRIP_"))
        and name not in {"PYTHONPATH", "PYTHONOPTIMIZE"}
    }
    env.update(
        GITHUB_RUN_ID="51",
        GITHUB_RUN_ATTEMPT="2",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
        PYTHONHASHSEED="0",
    )
    for args in (
        ("init", "--quiet", "--template="),
        ("add", "--", "."),
        (
            "-c",
            "user.name=CI fixture",
            "-c",
            "user.email=ci-fixture@example.invalid",
            "commit",
            "--no-gpg-sign",
            "--quiet",
            "-m",
            "Test fixture",
        ),
    ):
        subprocess.run([git, *args], cwd=root, env=env, check=True, capture_output=True, timeout=15)
    inputs = sandbox / "downloaded"
    for index in (0, 1):
        order = "reverse" if index == 1 else "normal"
        _python(
            root,
            dict(env, QA_ROUNDTRIP_MARKERS=order),
            "scripts.ci_test_shards",
            "run",
            "--index",
            str(index),
            "--output",
            str(inputs / f"shard-{index}"),
        )
    return root, inputs, env


def _branch_arcs(filename: Path) -> dict[str, set[tuple[int, int]]]:
    assert filename.is_file()
    data = coverage.CoverageData(basename=str(filename))
    data.read()
    assert data.has_arcs()
    return {path: set(data.arcs(path) or ()) for path in data.measured_files()}


def test_shard_roundtrip_matches_unsharded_branch_coverage(completed_shards, tmp_path: Path) -> None:
    root, inputs, env = completed_shards
    before = {path: path.read_bytes() for path in inputs.glob("*/*")}
    output = tmp_path / "merged"
    _python(root, env, "scripts.ci_test_shards", "merge", "--inputs", str(inputs), "--output", str(output))

    plan = json.loads((output / "verified-plan.json").read_text())
    assert sorted(plan["nodeids"]) == [
        "tests/test_empty.py::test_empty",
        "tests/test_empty.py::test_skipped",
        "tests/test_populated.py::test_populated",
    ]
    evidence = [json.loads((inputs / f"shard-{index}" / "execution.json").read_text()) for index in (0, 1)]
    assert Counter(node for record in evidence for node in record["finished"]) == Counter(plan["nodeids"])
    assert next(
        record["reports"]["tests/test_empty.py::test_skipped"]
        for record in evidence
        if "tests/test_empty.py::test_skipped" in record["reports"]
    ) == [["setup", "skipped"], ["teardown", "passed"]]
    assert before == {path: path.read_bytes() for path in inputs.glob("*/*")}

    monolithic = tmp_path / "unsharded"
    _python(root, dict(env, COVERAGE_FILE=str(monolithic)), "coverage", "run", "-m", "pytest", "-q")
    expected = _branch_arcs(monolithic)
    assert _branch_arcs(output / "coverage-data") == expected
    # Each worker alone lacks one branch of the same function.
    for index in (0, 1):
        partial = _branch_arcs(inputs / f"shard-{index}" / "coverage-data")
        filename = str(root / "redposture_core" / "report.py")
        assert partial[filename] < expected[filename]


@pytest.mark.parametrize("changed", ["run-attempt", "marker-definition"])
def test_merge_refuses_real_artifacts_from_another_attempt_or_selection(completed_shards, tmp_path, changed):
    root, inputs, env = completed_shards
    env = dict(env, GITHUB_RUN_ATTEMPT="3") if changed == "run-attempt" else dict(env, QA_ROUNDTRIP_MARKERS="changed")
    output = tmp_path / "rejected"
    message = _python(
        root, env, "scripts.ci_test_shards", "merge", "--inputs", str(inputs), "--output", str(output), expected=2
    )
    assert "differs from the merge job" in message
    assert not list(output.iterdir())


@pytest.mark.parametrize(("outcome", "exit_code"), [("failed", 1), ("interrupted", 2)])
def test_unsuccessful_shard_leaves_diagnostics_without_completion(completed_shards, tmp_path, outcome, exit_code):
    root, inputs, env = completed_shards
    plan = json.loads((inputs / "shard-0" / "plan.json").read_text())
    index = next(shard["index"] for shard in plan["shards"] if "tests/test_populated.py" in shard["files"])
    damaged_inputs = tmp_path / "downloaded"
    shutil.copytree(inputs / f"shard-{1 - index}", damaged_inputs / f"shard-{1 - index}")
    incomplete = damaged_inputs / f"shard-{index}"
    _python(
        root,
        dict(env, QA_ROUNDTRIP_OUTCOME=outcome),
        "scripts.ci_test_shards",
        "run",
        "--index",
        str(index),
        "--output",
        str(incomplete),
        expected=exit_code,
    )
    assert json.loads((incomplete / "execution.json").read_text())["pytest_exit_code"] == exit_code
    assert not (incomplete / "complete.json").exists()
    output = tmp_path / "rejected"
    message = _python(
        root,
        env,
        "scripts.ci_test_shards",
        "merge",
        "--inputs",
        str(damaged_inputs),
        "--output",
        str(output),
        expected=2,
    )
    assert f"shard {index}: missing or unexpected artifact files" in message
    assert not list(output.iterdir())
