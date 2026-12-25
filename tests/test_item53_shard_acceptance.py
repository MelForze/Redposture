"""Opt-in offline acceptance checks for full-suite CI shard evidence."""

from __future__ import annotations

import copy
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run shard acceptance checks", allow_module_level=True)

from scripts import ci_test_shards as shards  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def _weights() -> dict[str, object]:
    return {
        "file_seconds": {"tests/test_alpha.py": 4.0, "tests/test_beta.py": 3.0},
        "unknown_file_seconds": 1.0,
        "minimum_file_seconds": 0.1,
        "minimum_case_seconds": 0.01,
    }


def _plan() -> dict[str, Any]:
    nodes = [
        "tests/test_alpha.py::test_first",
        "tests/test_alpha.py::test_second",
        "tests/test_beta.py::test_third",
        "tests/test_gamma.py::test_fourth",
    ]
    return shards.build_plan(
        nodes,
        2,
        {
            "commit": "fixture-commit",
            "github_run_id": "fixture-run",
            "github_run_attempt": "1",
            "python": "3.12.16",
            "source": {"redposture_core/example.py": "fixture-source-hash"},
        },
        {"collection_reports": [], "ini": {"markers": ["audit: opt-in", "fast: default"]}},
        _weights(),
    )


def _result(plan: dict[str, Any], index: int) -> dict[str, Any]:
    nodeids: list[str] = plan["shards"][index]["nodeids"]
    return {
        "schema": shards.SCHEMA,
        "shard_index": index,
        "plan_sha256": shards.digest(plan),
        "pytest_exit_code": 0,
        "collected": list(nodeids),
        "started": list(nodeids),
        "finished": list(nodeids),
        "reports": {node: [["setup", "passed"], ["call", "passed"], ["teardown", "passed"]] for node in nodeids},
        "collection_reports": [],
    }


def _write_artifacts(root: Path, plan: dict[str, Any], *, shard_count: int = 2) -> None:
    for index in range(shard_count):
        directory = root / f"shard-{index}"
        directory.mkdir(parents=True)
        shards.write_json(directory / "plan.json", plan)
        shards.write_json(directory / "execution.json", _result(plan, index))
        (directory / "coverage-data").write_bytes(f"fixture coverage {index}".encode())
        shards.write_json(
            directory / "complete.json",
            {
                "schema": shards.SCHEMA,
                "files": {
                    name: shards.file_digest(directory / name)
                    for name in ("plan.json", "execution.json", "coverage-data")
                },
            },
        )


def _reseal(directory: Path) -> None:
    shards.write_json(
        directory / "complete.json",
        {
            "schema": shards.SCHEMA,
            "files": {
                name: shards.file_digest(directory / name) for name in ("plan.json", "execution.json", "coverage-data")
            },
        },
    )


def test_item53_plan_covers_input_exactly_once_and_keeps_each_file_whole() -> None:
    plan: dict[str, Any] = _plan()
    nodeids = plan["nodeids"]
    shards_list = plan["shards"]
    assigned = [node for shard in shards_list for node in shard["nodeids"]]

    assert Counter(assigned) == Counter(nodeids)
    assert len(assigned) == len(set(assigned))
    for filename in {shards.node_file(node) for node in nodeids}:
        owners = [shard for shard in shards_list if filename in shard["files"]]
        assert len(owners) == 1
        assert [node for node in owners[0]["nodeids"] if shards.node_file(node) == filename] == [
            node for node in nodeids if shards.node_file(node) == filename
        ]


def test_item53_complete_artifacts_verify_both_shards_without_rewriting_inputs(tmp_path: Path) -> None:
    plan: dict[str, Any] = _plan()
    inputs = tmp_path / "inputs"
    _write_artifacts(inputs, plan)
    before = {path: path.read_bytes() for path in inputs.glob("*/*")}

    verified = shards.verify_artifacts(plan, inputs)

    assert verified == [inputs / "shard-0/coverage-data", inputs / "shard-1/coverage-data"]
    assert Counter(
        node for index in range(2) for node in shards.read_json(inputs / f"shard-{index}/execution.json")["finished"]
    ) == Counter(plan["nodeids"])
    assert before == {path: path.read_bytes() for path in inputs.glob("*/*")}


@pytest.mark.parametrize("field", ["github_run_attempt", "source"], ids=["attempt-drift", "source-drift"])
def test_item53_rejects_resealed_attempt_or_source_drift(tmp_path: Path, field: str) -> None:
    plan: dict[str, Any] = _plan()
    inputs = tmp_path / "inputs"
    _write_artifacts(inputs, plan)
    changed = copy.deepcopy(plan)
    changed["identity"][field] = "different-local-evidence"
    directory = inputs / "shard-0"
    shards.write_json(directory / "plan.json", changed)
    shards.write_json(directory / "execution.json", _result(changed, 0))
    _reseal(directory)

    with pytest.raises(shards.ShardError, match="differs from the merge job"):
        shards.verify_artifacts(plan, inputs)


@pytest.mark.parametrize("exit_code", [1, 2], ids=["failed", "cancelled"])
def test_item53_rejects_failed_or_cancelled_execution_even_with_resealed_files(tmp_path: Path, exit_code: int) -> None:
    plan: dict[str, Any] = _plan()
    inputs = tmp_path / "inputs"
    _write_artifacts(inputs, plan)
    directory = inputs / "shard-0"
    result = shards.read_json(directory / "execution.json")
    result["pytest_exit_code"] = exit_code
    shards.write_json(directory / "execution.json", result)
    _reseal(directory)

    with pytest.raises(shards.ShardError, match="did not finish successfully"):
        shards.verify_artifacts(plan, inputs)


def test_item53_rejects_missing_shard_directory(tmp_path: Path) -> None:
    plan: dict[str, Any] = _plan()
    inputs = tmp_path / "inputs"
    _write_artifacts(inputs, plan, shard_count=1)

    with pytest.raises(shards.ShardError, match="directories"):
        shards.verify_artifacts(plan, inputs)


def test_item53_workflow_keeps_all_version_shards_and_merged_quality_gates() -> None:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    runner = (ROOT / "scripts/run_ci_job.sh").read_text(encoding="utf-8")
    quality = (ROOT / "scripts/check_quality_coverage.py").read_text(encoding="utf-8")
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    entries = re.findall(r'python-version: "(3\.\d+)"\s+lock-file: \S+\s+shard: ([01])', workflow)
    assert set(entries) == {(f"3.{minor}", str(index)) for minor in (12, 13, 14) for index in (0, 1)}
    merge = runner.split("\n  test-merge)\n", 1)[1]
    assert merge.index("scripts.ci_test_shards merge") < merge.index("coverage report --fail-under=85")
    assert 'scripts/check_coverage_per_file.py "$coverage_json" --min 70' in merge
    assert 'scripts/check_quality_coverage.py "$coverage_json"' in merge
    assert "MINIMUM = 85" in quality
    assert re.search(r"fail_under\s*=\s*85", project)
