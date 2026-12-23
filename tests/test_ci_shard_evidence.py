from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from scripts import ci_test_shards as shards

coverage_module = pytest.importorskip(
    "coverage",
    reason="CI sharding tooling tests require the dev coverage.py dependency",
    exc_type=ModuleNotFoundError,
)
pytest.importorskip(
    "pytest_cov",
    reason="CI sharding tooling tests require dev pytest-cov for the synthetic pytest runner",
    exc_type=ModuleNotFoundError,
)
CoverageData = coverage_module.CoverageData


def _weights() -> dict[str, Any]:
    return {
        "file_seconds": {"tests/test_heavy.py": 30.0, "tests/test_medium.py": 20.0},
        "unknown_file_seconds": 5.0,
        "minimum_file_seconds": 0.1,
        "minimum_case_seconds": 0.002,
    }


def _plan() -> dict[str, Any]:
    return shards.build_plan(
        [
            "tests/test_heavy.py::test_a[first]",
            "tests/test_heavy.py::test_a[second]",
            "tests/test_medium.py::test_b",
            "tests/test_new.py::test_new",
            "tests/test_unknown.py::test_other",
        ],
        2,
        {"source": {"redposture_core/__init__.py": "verified-source"}},
        {
            "collection_reports": [["tests/test_optional.py", "skipped"]],
            "ini": {
                "markers": ["plugin_a: first", "plugin_b: second"],
                "filterwarnings": ["error", "ignore:expected"],
                "testpaths": ["tests", "other_tests"],
            },
        },
        _weights(),
    )


def _result(plan: dict[str, Any], index: int) -> dict[str, Any]:
    selected = plan["shards"][index]["nodeids"]
    return {
        "schema": shards.SCHEMA,
        "shard_index": index,
        "plan_sha256": shards.digest(plan),
        "pytest_exit_code": 0,
        "collected": list(selected),
        "started": list(selected),
        "finished": list(selected),
        "reports": {node: [["setup", "passed"], ["call", "passed"], ["teardown", "passed"]] for node in selected},
        "collection_reports": plan["selection"]["collection_reports"],
    }


def _seal(directory: Path) -> None:
    shards.write_json(
        directory / "complete.json",
        {
            "schema": shards.SCHEMA,
            "files": {
                name: shards.file_digest(directory / name) for name in ("plan.json", "execution.json", "coverage-data")
            },
        },
    )


def _artifacts(tmp_path: Path) -> tuple[dict[str, Any], Path]:
    plan = _plan()
    inputs = tmp_path / "inputs"
    for index in range(2):
        directory = inputs / f"shard-{index}"
        directory.mkdir(parents=True)
        shards.write_json(directory / "plan.json", plan)
        shards.write_json(directory / "execution.json", _result(plan, index))
        data = CoverageData(basename=str(directory / "coverage-data"))
        data.add_arcs({str(shards.ROOT / "redposture_core/__init__.py"): [(-1, index + 1), (index + 1, -1)]})
        data.write()
        _seal(directory)
    return plan, inputs


def test_file_partition_keeps_every_new_case_and_balances_by_observed_cost() -> None:
    plan = _plan()
    assigned = [node for shard in plan["shards"] for node in shard["nodeids"]]
    assert Counter(assigned) == Counter(plan["nodeids"])
    assert len(assigned) == len(set(assigned))
    assert [entry["estimated_seconds"] for entry in plan["shards"]] == [30.0, 30.0]
    for filename in {shards.node_file(node) for node in plan["nodeids"]}:
        owners = [entry for entry in plan["shards"] if filename in entry["files"]]
        assert len(owners) == 1
        assert [node for node in owners[0]["nodeids"] if shards.node_file(node) == filename] == [
            node for node in plan["nodeids"] if shards.node_file(node) == filename
        ]
    assert plan == _plan()


def test_many_new_files_use_conservative_weights_and_are_never_filtered() -> None:
    nodes = [f"tests/test_new_{index}.py::test_new[{case}]" for index in range(11) for case in range(3)]
    plan = shards.build_plan(nodes, 2, {}, {}, _weights())
    assert sum(len(entry["nodeids"]) for entry in plan["shards"]) == len(nodes)
    assert sorted(entry["estimated_seconds"] for entry in plan["shards"]) == [25.0, 30.0]
    assert max(len(entry["files"]) for entry in plan["shards"]) == 6


def test_selection_marker_registration_order_is_canonical_without_mutating_pytest() -> None:
    markers = ["plugin_b: second", "plugin_a: first", "plugin_b: second"]
    ini = {"markers": markers, "filterwarnings": ["error", "ignore:expected"], "testpaths": ["z", "a"]}
    original = copy.deepcopy(ini)
    config = SimpleNamespace(
        args=["tests"],
        inicfg=ini,
        option=SimpleNamespace(keyword="selected", markexpr="not audit"),
        getini=lambda name: markers if name == "markers" else ini[name],
    )

    selected = shards.selection_config(config)

    assert selected["ini"]["markers"] == ["plugin_a: first", "plugin_b: second", "plugin_b: second"]
    assert selected["ini"]["filterwarnings"] == original["filterwarnings"]
    assert selected["ini"]["testpaths"] == original["testpaths"]
    assert selected["args"] == ["tests"]
    assert selected["keyword"] == "selected" and selected["markexpr"] == "not audit"
    assert ini == original


@pytest.mark.parametrize("count", [0, 1, True, 6])
def test_invalid_or_empty_file_partitions_fail(count: int) -> None:
    with pytest.raises(shards.ShardError):
        shards.build_plan(_plan()["nodeids"], count, {}, {}, _weights())


@pytest.mark.parametrize(
    "node", ["../test_escape.py::test_a", "/tmp/test.py::test_a", "tests/test_a.py", "tests/a.txt::test_a"]
)
def test_invalid_nodeid_paths_fail(node: str) -> None:
    with pytest.raises(shards.ShardError):
        shards.build_plan([node, "tests/test_safe.py::test_b"], 2, {}, {}, _weights())


def test_duplicate_ordinary_selection_fails_before_partition() -> None:
    nodes = _plan()["nodeids"]
    with pytest.raises(shards.ShardError, match="duplicate"):
        shards.build_plan([*nodes, nodes[0]], 2, {}, {}, _weights())


@pytest.mark.parametrize("field", ["collected", "started", "finished"])
@pytest.mark.parametrize("change", ["missing", "duplicate", "unexpected"])
def test_incomplete_or_duplicate_execution_fails(field: str, change: str) -> None:
    plan = _plan()
    result = _result(plan, 0)
    if change == "missing":
        result[field].pop()
    elif change == "duplicate":
        result[field].append(result[field][0])
    else:
        result[field].append("tests/test_unselected.py::test_extra")
    with pytest.raises(shards.ShardError):
        shards.validate_execution(plan, result, 0)


@pytest.mark.parametrize(
    "phases",
    [
        [["setup", "passed"], ["call", "passed"]],
        [["setup", "passed"], ["call", "passed"], ["call", "passed"], ["teardown", "passed"]],
        [["setup", "passed"], ["call", "failed"], ["teardown", "passed"]],
        [["setup", "passed"], ["teardown", "passed"]],
        [["setup", "skipped"], ["call", "passed"], ["teardown", "passed"]],
        [["setup", "passed"], ["call", "passed"], ["teardown", "failed"]],
    ],
)
def test_missing_failed_or_repeated_test_phases_fail(phases: list[list[str]]) -> None:
    plan = _plan()
    result = _result(plan, 0)
    result["reports"][result["collected"][0]] = phases
    with pytest.raises(shards.ShardError, match="phases"):
        shards.validate_execution(plan, result, 0)


@pytest.mark.parametrize(
    "phases",
    [
        [["setup", "skipped"], ["teardown", "passed"]],
        [["setup", "passed"], ["call", "skipped"], ["teardown", "passed"]],
    ],
)
def test_existing_setup_and_call_skips_remain_accepted(phases: list[list[str]]) -> None:
    plan = _plan()
    result = _result(plan, 0)
    result["reports"][result["collected"][0]] = phases
    shards.validate_execution(plan, result, 0)


@pytest.mark.parametrize("code", [1, 2, 3, 4, 5, 137, False, None])
def test_failure_cancellation_and_no_tests_exit_codes_fail(code: int | None) -> None:
    plan = _plan()
    result = _result(plan, 0)
    result["pytest_exit_code"] = code
    with pytest.raises(shards.ShardError, match="successfully"):
        shards.validate_execution(plan, result, 0)


def test_missing_reports_and_different_collection_outcomes_fail() -> None:
    plan = _plan()
    for field in ("reports", "collection_reports"):
        result = _result(plan, 0)
        result[field] = {}
        with pytest.raises(shards.ShardError):
            shards.validate_execution(plan, result, 0)


def test_missing_duplicate_and_extra_artifact_directories_fail(tmp_path: Path) -> None:
    plan, inputs = _artifacts(tmp_path)
    missing = inputs / "shard-1"
    missing.rename(inputs / "shard-copy")
    with pytest.raises(shards.ShardError, match="directories"):
        shards.verify_artifacts(plan, inputs)
    (inputs / "shard-copy").rename(missing)
    (inputs / "unexpected").mkdir()
    with pytest.raises(shards.ShardError, match="directories"):
        shards.verify_artifacts(plan, inputs)


@pytest.mark.parametrize("name", ["plan.json", "execution.json", "coverage-data", "complete.json"])
def test_missing_or_changed_artifact_file_fails(tmp_path: Path, name: str) -> None:
    plan, inputs = _artifacts(tmp_path)
    path = inputs / "shard-0" / name
    content = path.read_bytes()
    path.unlink()
    with pytest.raises(shards.ShardError):
        shards.verify_artifacts(plan, inputs)
    if name == "complete.json":
        value = json.loads(content)
        value["schema"] = 999
        shards.write_json(path, value)
    else:
        path.write_bytes(content + b" ")
    with pytest.raises(shards.ShardError):
        shards.verify_artifacts(plan, inputs)


@pytest.mark.parametrize(
    "field", ["commit", "python", "source", "coverage_arguments", "github_run_id", "github_run_attempt", "packages"]
)
def test_resealed_but_incompatible_artifact_is_rejected(tmp_path: Path, field: str) -> None:
    plan, inputs = _artifacts(tmp_path)
    directory = inputs / "shard-0"
    changed = copy.deepcopy(plan)
    changed["identity"][field] = "different"
    shards.write_json(directory / "plan.json", changed)
    shards.write_json(directory / "execution.json", _result(changed, 0))
    _seal(directory)
    with pytest.raises(shards.ShardError, match="differs from the merge job"):
        shards.verify_artifacts(plan, inputs)


def test_resealed_changed_selection_and_wrong_shard_identity_fail(tmp_path: Path) -> None:
    plan, inputs = _artifacts(tmp_path)
    directory = inputs / "shard-0"
    result = _result(plan, 1)
    shards.write_json(directory / "execution.json", result)
    _seal(directory)
    with pytest.raises(shards.ShardError, match="identity"):
        shards.verify_artifacts(plan, inputs)
    changed = copy.deepcopy(plan)
    changed["nodeids"].pop()
    shards.write_json(directory / "plan.json", changed)
    shards.write_json(directory / "execution.json", _result(changed, 0))
    _seal(directory)
    with pytest.raises(shards.ShardError, match="differs from the merge job"):
        shards.verify_artifacts(plan, inputs)


@pytest.mark.parametrize("change", ["definition", "missing", "extra", "duplicate", "warning_order", "path_order"])
def test_resealed_semantic_configuration_changes_are_rejected(tmp_path: Path, change: str) -> None:
    plan, inputs = _artifacts(tmp_path)
    directory = inputs / "shard-0"
    changed = copy.deepcopy(plan)
    ini = changed["selection"]["ini"]
    if change == "definition":
        ini["markers"][0] = "plugin_a: changed definition"
    elif change == "missing":
        ini["markers"].pop()
    elif change == "extra":
        ini["markers"].append("plugin_c: unexpected")
    elif change == "duplicate":
        ini["markers"].append(ini["markers"][0])
    elif change == "warning_order":
        ini["filterwarnings"].reverse()
    else:
        ini["testpaths"].reverse()
    shards.write_json(directory / "plan.json", changed)
    shards.write_json(directory / "execution.json", _result(changed, 0))
    _seal(directory)
    with pytest.raises(shards.ShardError, match="differs from the merge job"):
        shards.verify_artifacts(plan, inputs)


def test_branch_combine_keeps_both_shards_arcs_and_original_evidence(tmp_path: Path) -> None:
    plan, inputs = _artifacts(tmp_path)
    paths = shards.verify_artifacts(plan, inputs)
    output = shards.prepare_output(tmp_path / "merged")
    shards.combine_coverage(plan, paths, output)
    data = shards.read_branch_data(output / "coverage-data", plan["identity"]["source"])
    assert data == {str(shards.ROOT / "redposture_core/__init__.py"): {(-1, 1), (1, -1), (-1, 2), (2, -1)}}
    assert shards.verify_artifacts(plan, inputs) == paths


@pytest.mark.parametrize("mode", ["lines", "outside", "unknown-source"])
def test_incompatible_coverage_data_is_rejected(tmp_path: Path, mode: str) -> None:
    path = tmp_path / "coverage-data"
    filename = str(shards.ROOT / "redposture_core/__init__.py")
    if mode == "outside":
        filename = str(tmp_path / "unrelated.py")
    elif mode == "unknown-source":
        filename = str(shards.ROOT / "redposture_core/missing.py")
    data = CoverageData(basename=str(path))
    if mode == "lines":
        data.add_lines({filename: {1}})
    else:
        data.add_arcs({filename: [(-1, 1), (1, -1)]})
    data.write()
    with pytest.raises(shards.ShardError):
        shards.read_branch_data(path, _plan()["identity"]["source"])


def test_stale_output_and_duplicate_json_keys_are_rejected(tmp_path: Path) -> None:
    shards.prepare_output(tmp_path / "output")
    (tmp_path / "output/evidence").write_text("old", encoding="utf-8")
    with pytest.raises(shards.ShardError, match="empty"):
        shards.prepare_output(tmp_path / "output")
    bad_json = tmp_path / "bad.json"
    bad_json.write_text('{"files": {}, "files": {}}', encoding="utf-8")
    with pytest.raises(shards.ShardError, match="duplicate"):
        shards.read_json(bad_json)


@pytest.mark.parametrize("config_format", ["ini", "toml"])
def test_real_pytest_selector_preserves_default_markers_skips_and_complete_execution(
    tmp_path: Path, config_format: str
) -> None:
    suite = tmp_path / "tests"
    suite.mkdir()
    if config_format == "ini":
        (tmp_path / "pytest.ini").write_text(
            "[pytest]\naddopts = -m 'not audit'\nmarkers = audit: opt-in\n", encoding="utf-8"
        )
    else:
        (tmp_path / "pyproject.toml").write_text(
            '[tool.pytest.ini_options]\naddopts = "-m \'not audit\'"\nmarkers = ["audit: opt-in"]\n',
            encoding="utf-8",
        )
    (suite / "test_a.py").write_text(
        "import pytest\n"
        "@pytest.mark.parametrize('value', [1, 2])\n"
        "@pytest.mark.ci_first\n"
        "def test_params(value): assert value > 0\n"
        "@pytest.mark.skip(reason='existing skip')\n"
        "def test_skip(): assert False\n"
        "@pytest.mark.audit\n"
        "def test_opt_in(): assert False\n",
        encoding="utf-8",
    )
    (suite / "test_b.py").write_text(
        "import pytest\ndef test_b(): assert True\n"
        "@pytest.mark.xfail(reason='existing xfail')\n"
        "def test_xfail(): assert False\n",
        encoding="utf-8",
    )
    (suite / "test_optional.py").write_text(
        "import pytest\npytest.skip('optional dependency unavailable', allow_module_level=True)\n", encoding="utf-8"
    )
    program = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import pytest
from scripts import ci_test_shards as shards
mode = sys.argv[2]
marker_order = ['ci_first: first plugin marker', 'ci_second: second plugin marker']
if mode == '0':
    marker_order.reverse()
class MarkerRegistrar:
    def pytest_configure(self, config):
        for marker in marker_order:
            config.addinivalue_line('markers', marker)
plugin = shards.ShardPlugin(2, {}, index=None if mode == 'collect' else int(mode))
args = ['--no-cov', '-q', '--strict-markers']
if mode == 'collect':
    args.append('--collect-only')
code = int(pytest.main(args, plugins=[plugin, MarkerRegistrar()]))
assert code == 0, code
plan = plugin.plan
assert plan is not None
plan['selection']['collection_reports'] = plugin.collection_reports
if mode != 'collect':
    result = {'schema': shards.SCHEMA, 'shard_index': int(mode), 'plan_sha256': shards.digest(plan),
              'pytest_exit_code': code, 'collected': plugin.collected, 'started': plugin.started,
              'finished': plugin.finished, 'reports': dict(plugin.reports),
              'collection_reports': plugin.collection_reports}
    shards.validate_execution(plan, result, int(mode))
Path('evidence-' + mode + '.json').write_text(json.dumps(
    {'plan': plan, 'executed': plugin.finished, 'marker_order': marker_order}))
"""
    environment = {name: value for name, value in os.environ.items() if not name.startswith("PYTEST_")}
    for mode in ("collect", "0", "1"):
        completed = subprocess.run(
            [sys.executable, "-c", program, str(shards.ROOT), mode],
            cwd=tmp_path,
            env=environment,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert completed.returncode == 0, completed.stdout + completed.stderr
    evidence = {mode: json.loads((tmp_path / f"evidence-{mode}.json").read_text()) for mode in ("collect", "0", "1")}
    baseline = evidence["collect"]["plan"]
    assert evidence["0"]["marker_order"] == list(reversed(evidence["collect"]["marker_order"]))
    assert len(baseline["nodeids"]) == 5
    assert not any("opt_in" in node for node in baseline["nodeids"])
    assert baseline["selection"]["collection_reports"] == [["tests/test_optional.py", "skipped"]]
    for mode in ("0", "1"):
        assert evidence[mode]["plan"] == baseline
    assert Counter(evidence["0"]["executed"] + evidence["1"]["executed"]) == Counter(baseline["nodeids"])
