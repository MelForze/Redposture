"""Opt-in offline regressions for package and CI evidence validation."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import os
import tomllib
import zipfile
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline CI artifact cases", allow_module_level=True)

from scripts import ci_test_shards  # noqa: E402
from scripts.verify_release_artifact import verify_wheel  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def _wheel_with_member(path: Path, extra_name: str, *, empty_size_for: str | None = None) -> tuple[Path, str]:
    version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    dist_info = f"redposture-{version}.dist-info"
    members = {
        "redposture_core/cli.py": b"# inert fixture\n",
        "redposture_core/module_registry.py": b"# inert fixture\n",
        "redposture_core/cve.py": b"# inert fixture\n",
        "redposture_core/data/cve_catalog.json": b'{"catalog_version":"fixture","entries":[{"id":"fixture"}]}',
        f"{dist_info}/METADATA": f"Metadata-Version: 2.4\nName: redposture\nVersion: {version}\n".encode(),
        f"{dist_info}/WHEEL": b"Wheel-Version: 1.0\nGenerator: local-fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        f"{dist_info}/entry_points.txt": b"[console_scripts]\nredposture = redposture_core.cli:main\n",
        extra_name: b"inert extra member\n",
    }
    record_path = f"{dist_info}/RECORD"
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    for name, data in members.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")
        size = "" if name == empty_size_for else str(len(data))
        writer.writerow((name, f"sha256={digest}", size))
    writer.writerow((record_path, "", ""))
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
        archive.writestr(record_path, output.getvalue().encode("utf-8"))
    return path, str(version)


def test_release_verifier_rejects_parent_traversal_member(tmp_path: Path) -> None:
    safe_path, safe_version = _wheel_with_member(tmp_path / "safe-member.whl", "safe_extra.py")
    verify_wheel(safe_path, expected_version=safe_version)

    path, version = _wheel_with_member(tmp_path / "unsafe-member.whl", "../escape.py")

    with pytest.raises(ValueError, match="path"):
        verify_wheel(path, expected_version=version)


@pytest.mark.parametrize("member", ["/absolute.py", "C:/absolute.py", "nested/../escape.py", "nested\\escape.py"])
def test_release_verifier_rejects_nonrelative_member_paths(tmp_path: Path, member: str) -> None:
    path, version = _wheel_with_member(tmp_path / "unsafe-member.whl", member)

    with pytest.raises(ValueError, match="path"):
        verify_wheel(path, expected_version=version)


def test_release_verifier_requires_size_for_recorded_nonself_member(tmp_path: Path) -> None:
    safe_path, safe_version = _wheel_with_member(tmp_path / "normal-size.whl", "safe_extra.py")
    verify_wheel(safe_path, expected_version=safe_version)

    path, version = _wheel_with_member(tmp_path / "missing-size.whl", "safe_extra.py", empty_size_for="safe_extra.py")
    with pytest.raises(ValueError, match="no size"):
        verify_wheel(path, expected_version=version)


@pytest.mark.parametrize("field", ["schema", "shard_index"], ids=["boolean-schema", "boolean-index"])
def test_shard_execution_rejects_boolean_schema_and_index(field: str) -> None:
    plan = {
        "schema": ci_test_shards.SCHEMA,
        "nodeids": ["tests/test_a.py::test_a", "tests/test_b.py::test_b"],
        "shards": [
            {"index": 0, "nodeids": ["tests/test_a.py::test_a"]},
            {"index": 1, "nodeids": ["tests/test_b.py::test_b"]},
        ],
        "selection": {"collection_reports": []},
    }
    node = plan["shards"][1]["nodeids"][0]
    result = {
        "schema": ci_test_shards.SCHEMA,
        "shard_index": 1,
        "plan_sha256": ci_test_shards.digest(plan),
        "pytest_exit_code": 0,
        "collected": [node],
        "started": [node],
        "finished": [node],
        "reports": {node: [["setup", "passed"], ["call", "passed"], ["teardown", "passed"]]},
        "collection_reports": [],
    }
    ci_test_shards.validate_execution(plan, result, 1)
    result[field] = True

    with pytest.raises(ci_test_shards.ShardError):
        ci_test_shards.validate_execution(plan, result, 1)


@pytest.mark.parametrize("artifact", ["completion", "plan"], ids=["boolean-completion-schema", "boolean-plan-schema"])
def test_shard_artifact_rejects_boolean_schema(tmp_path: Path, artifact: str) -> None:
    plan = {
        "schema": ci_test_shards.SCHEMA,
        "nodeids": ["tests/test_a.py::test_a", "tests/test_b.py::test_b"],
        "shards": [
            {"index": 0, "nodeids": ["tests/test_a.py::test_a"]},
            {"index": 1, "nodeids": ["tests/test_b.py::test_b"]},
        ],
        "selection": {"collection_reports": []},
    }
    inputs = tmp_path / "inputs"
    for index, shard in enumerate(plan["shards"]):
        directory = inputs / f"shard-{index}"
        directory.mkdir(parents=True)
        node = shard["nodeids"][0]
        ci_test_shards.write_json(directory / "plan.json", plan)
        ci_test_shards.write_json(
            directory / "execution.json",
            {
                "schema": ci_test_shards.SCHEMA,
                "shard_index": index,
                "plan_sha256": ci_test_shards.digest(plan),
                "pytest_exit_code": 0,
                "collected": [node],
                "started": [node],
                "finished": [node],
                "reports": {node: [["setup", "passed"], ["call", "passed"], ["teardown", "passed"]]},
                "collection_reports": [],
            },
        )
        (directory / "coverage-data").write_bytes(b"neutral fixture")
        ci_test_shards.write_json(
            directory / "complete.json",
            {
                "schema": ci_test_shards.SCHEMA,
                "files": {
                    name: ci_test_shards.file_digest(directory / name)
                    for name in ("plan.json", "execution.json", "coverage-data")
                },
            },
        )

    ci_test_shards.verify_artifacts(plan, inputs)
    directory = inputs / "shard-1"
    complete_path = directory / "complete.json"
    complete = ci_test_shards.read_json(complete_path)
    if artifact == "completion":
        complete["schema"] = True
    else:
        plan_path = directory / "plan.json"
        observed_plan = ci_test_shards.read_json(plan_path)
        observed_plan["schema"] = True
        ci_test_shards.write_json(plan_path, observed_plan)
        complete["files"]["plan.json"] = ci_test_shards.file_digest(plan_path)
    ci_test_shards.write_json(complete_path, complete)

    with pytest.raises(ci_test_shards.ShardError, match="incomplete or modified|source, Python"):
        ci_test_shards.verify_artifacts(plan, inputs)
