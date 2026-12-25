#!/usr/bin/env python3
"""Partition the ordinary CI selection by file and verify its merged evidence.

Every shard collects the full default selection before retaining its files. The
merge command collects that selection again, accepts exactly one complete result
per shard, and combines only compatible branch data. Coverage thresholds remain
in run_ci_job.sh, after this verification and combination succeeds.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import math
import os
import platform
import subprocess
import sys
from collections import Counter, defaultdict
from collections.abc import Generator, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
WEIGHTS = ROOT / "scripts/ci_test_shard_weights.json"
SCHEMA = 1
WATCHDOG = ["-o", "faulthandler_timeout=180", "-o", "faulthandler_exit_on_timeout=true"]
PARTIAL_COVERAGE = ["--cov=redposture_core", "--cov-config=pyproject.toml", "--cov-report=", "--cov-fail-under=0"]


class ShardError(ValueError):
    """The selected suite or its execution/coverage evidence is incomplete."""


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def file_digest(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def write_json(path: Path, value: Any) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    temporary.replace(path)


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ShardError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_pairs)
    if not isinstance(value, dict):
        raise ShardError(f"{path}: expected a JSON object")
    return value


def git_output(*args: str, root: Path = ROOT) -> bytes:
    return subprocess.check_output(["git", "-C", str(root), *args])


def source_snapshot(root: Path = ROOT) -> dict[str, str]:
    """Include tracked content plus new, non-ignored files (including fixtures).

    Outputs must live outside the checkout or under an ignored directory such as
    .ci-venvs. Tool caches and generated coverage then cannot change the snapshot.
    """
    names = git_output("ls-files", "-z", "--cached", "--others", "--exclude-standard", root=root).split(b"\0")
    result: dict[str, str] = {}
    for raw_name in sorted(set(names) - {b""}):
        name = os.fsdecode(raw_name)
        path = root / name
        if path.is_symlink():
            target = path.resolve()
            if not target.is_file() or not target.is_relative_to(root.resolve()):
                raise ShardError(f"source symlink must resolve to a file within the checkout: {name}")
            result[name] = digest({"symlink": os.readlink(path), "content": file_digest(target)})
        elif path.is_file():
            result[name] = file_digest(path)
        else:
            raise ShardError(f"source snapshot contains a missing or non-file path: {name}")
    if not result:
        raise ShardError("source snapshot is empty")
    return result


def execution_identity() -> dict[str, Any]:
    if sys.flags.optimize:
        raise ShardError("CI requires enabled Python assertions")
    for name in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTEST_DISABLE_PLUGIN_AUTOLOAD"):
        if os.environ.get(name):
            raise ShardError(f"{name} must be unset for the ordinary CI selection")
    commit = git_output("rev-parse", "HEAD").decode().strip()
    if os.environ.get("GITHUB_SHA", commit) != commit:
        raise ShardError("GITHUB_SHA does not match the checked-out commit")
    packages = {
        distribution.metadata["Name"].lower().replace("_", "-"): distribution.version
        for distribution in importlib.metadata.distributions()
    }
    return {
        "commit": commit,
        "github_run_id": os.environ.get("GITHUB_RUN_ID", "local"),
        "github_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "local"),
        "python": platform.python_version(),
        "implementation": platform.python_implementation(),
        "platform": sys.platform,
        "machine": platform.machine(),
        "python_hash_seed": os.environ.get("PYTHONHASHSEED", "random"),
        "workspace": str(ROOT),
        "packages": packages,
        "hypothesis_profile": os.environ.get("REDPOSTURE_HYPOTHESIS_PROFILE", "redposture-ci"),
        "source": source_snapshot(),
        "coverage_arguments": PARTIAL_COVERAGE,
        "watchdog_arguments": WATCHDOG,
    }


def node_file(nodeid: str) -> str:
    filename, separator, _ = nodeid.partition("::")
    path = PurePosixPath(filename)
    if not separator or path.is_absolute() or ".." in path.parts or path.suffix != ".py":
        raise ShardError(f"not a repository-relative Python test nodeid: {nodeid!r}")
    return path.as_posix()


def unique_nodeids(value: Any, label: str, *, allow_empty: bool = False) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(node, str) and node for node in value):
        raise ShardError(f"{label}: expected a list of nodeids")
    if not allow_empty and not value:
        raise ShardError(f"{label}: no test nodeids")
    duplicates = [node for node, count in Counter(value).items() if count != 1]
    if duplicates:
        raise ShardError(f"{label}: duplicate nodeids: {duplicates[:3]}")
    for node in value:
        node_file(node)
    return value


def load_weights() -> dict[str, Any]:
    weights = read_json(WEIGHTS)
    if weights.get("schema") != SCHEMA:
        raise ShardError("unsupported shard timing weights schema")
    for name in ("unknown_file_seconds", "minimum_file_seconds", "minimum_case_seconds"):
        value = weights.get(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
            raise ShardError(f"invalid timing weight: {name}")
    if not isinstance(weights.get("file_seconds"), dict):
        raise ShardError("timing weights require file_seconds")
    for name, value in weights["file_seconds"].items():
        node_file(name + "::weight")
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
            raise ShardError(f"invalid timing weight: {name}")
    return weights


def build_plan(
    nodeids: list[str], count: int, identity: dict[str, Any], selection: dict[str, Any], weights: dict[str, Any]
) -> dict[str, Any]:
    """Longest-file-first assignment, with deterministic ties and no node cuts."""
    unique_nodeids(nodeids, "ordinary selection")
    if isinstance(count, bool) or not isinstance(count, int) or count < 2:
        raise ShardError("shard count must be at least two")
    per_file = Counter(node_file(node) for node in nodeids)
    if len(per_file) < count:
        raise ShardError("there must be at least one test file per shard")
    file_seconds = {
        name: max(
            weights["file_seconds"].get(name, weights["unknown_file_seconds"]),
            weights["minimum_file_seconds"],
            cases * weights["minimum_case_seconds"],
        )
        for name, cases in per_file.items()
    }
    assigned: list[list[str]] = [[] for _ in range(count)]
    totals = [0.0] * count
    for name in sorted(per_file, key=lambda item: (-file_seconds[item], item)):
        index = min(range(count), key=lambda item: (totals[item], item))
        assigned[index].append(name)
        totals[index] += file_seconds[name]
    file_shards = {name: index for index, names in enumerate(assigned) for name in names}
    shards = [
        {
            "index": index,
            "files": sorted(assigned[index]),
            "nodeids": [node for node in nodeids if file_shards[node_file(node)] == index],
            "estimated_seconds": round(totals[index], 6),
        }
        for index in range(count)
    ]
    return {
        "schema": SCHEMA,
        "identity": identity,
        "selection": selection,
        "weights_sha256": digest(weights),
        "nodeids": nodeids,
        "shards": shards,
    }


def selection_config(config: pytest.Config) -> dict[str, Any]:
    ini = dict(config.inicfg)
    # Plugins append marker declarations in entry-point registration order.
    # Only this registry is order-independent; keep definitions, duplicates
    # and every ordered option (such as warning filters/testpaths) intact.
    ini["markers"] = sorted(config.getini("markers"))
    return {
        "args": config.args,
        "ini": ini,
        "keyword": config.option.keyword,
        "markexpr": config.option.markexpr,
    }


class ShardPlugin:
    def __init__(self, count: int, identity: dict[str, Any], *, index: int | None = None) -> None:
        self.count = count
        self.identity = identity
        self.index = index
        self.plan: dict[str, Any] | None = None
        self.collected: list[str] = []
        self.started: list[str] = []
        self.finished: list[str] = []
        self.reports: dict[str, list[list[str]]] = defaultdict(list)
        self.collection_reports: list[list[str]] = []

    @pytest.hookimpl(wrapper=True, tryfirst=True)
    def pytest_collection_modifyitems(
        self, session: pytest.Session, config: pytest.Config, items: list[pytest.Item]
    ) -> Generator[None, None, None]:
        # Wrap every other selector so the baseline already includes the normal
        # marker/keyword deselection. Never replace the project's default addopts.
        yield
        self.plan = build_plan(
            [item.nodeid for item in items], self.count, self.identity, selection_config(config), load_weights()
        )
        if self.index is not None:
            wanted = set(self.plan["shards"][self.index]["nodeids"])
            deselected = [item for item in items if item.nodeid not in wanted]
            items[:] = [item for item in items if item.nodeid in wanted]
            config.hook.pytest_deselected(items=deselected)

    def pytest_collection_finish(self, session: pytest.Session) -> None:
        self.collected = [item.nodeid for item in session.items]
        if self.plan is None:
            raise ShardError("pytest did not produce an ordinary selection")
        wanted = self.plan["nodeids"] if self.index is None else self.plan["shards"][self.index]["nodeids"]
        if self.collected != wanted:
            raise ShardError("the final collected nodeids differ from the planned selection")

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        if report.outcome != "passed":
            self.collection_reports.append([report.nodeid, report.outcome])

    def pytest_runtest_logstart(self, nodeid: str, location: tuple[str, int | None, str]) -> None:
        self.started.append(nodeid)

    def pytest_runtest_logfinish(self, nodeid: str, location: tuple[str, int | None, str]) -> None:
        self.finished.append(nodeid)

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        self.reports[report.nodeid].append([report.when, report.outcome])


def validate_execution(plan: dict[str, Any], result: dict[str, Any], index: int) -> None:
    if type(result.get("pytest_exit_code")) is not int or result["pytest_exit_code"] != 0:
        raise ShardError(f"shard {index}: pytest did not finish successfully")
    if (
        type(result.get("schema")) is not int
        or result["schema"] != SCHEMA
        or type(result.get("shard_index")) is not int
        or result["shard_index"] != index
        or result.get("plan_sha256") != digest(plan)
    ):
        raise ShardError(f"shard {index}: incompatible result/plan identity")
    expected = plan["shards"][index]["nodeids"]
    for field in ("collected", "started", "finished"):
        observed = unique_nodeids(result.get(field), f"shard {index} {field}")
        if observed != expected:
            raise ShardError(f"shard {index}: {field} nodeids differ from the expected selection")
    reports = result.get("reports")
    if not isinstance(reports, dict) or set(reports) != set(expected):
        raise ShardError(f"shard {index}: missing or unexpected test reports")
    for node in expected:
        phases = reports[node]
        # A normal skip/xfail may happen in setup or call. Preserve those existing
        # outcomes, but require one complete, successful protocol for every item.
        valid = (
            [["setup", "passed"], ["call", "passed"], ["teardown", "passed"]],
            [["setup", "passed"], ["call", "skipped"], ["teardown", "passed"]],
            [["setup", "skipped"], ["teardown", "passed"]],
        )
        if phases not in valid:
            raise ShardError(f"shard {index}: incomplete, duplicate or failed phases for {node}")
    if result.get("collection_reports") != plan["selection"]["collection_reports"]:
        raise ShardError(f"shard {index}: collection outcomes differ")


def prepare_output(path: Path) -> Path:
    path = path.resolve()
    path.mkdir(parents=True, exist_ok=True)
    if any(path.iterdir()):
        raise ShardError(f"output directory must be empty (stale evidence is not reused): {path}")
    return path


def collect_plan(count: int, identity: dict[str, Any]) -> dict[str, Any]:
    plugin = ShardPlugin(count, identity)
    code = pytest.main(["--collect-only", "-q", "--no-cov", *WATCHDOG], plugins=[plugin])
    if code != 0 or plugin.plan is None:
        raise ShardError(f"ordinary pytest collection failed: exit {code}")
    plugin.plan["selection"]["collection_reports"] = plugin.collection_reports
    if source_snapshot() != identity["source"]:
        raise ShardError("source/config changed during collection")
    return plugin.plan


def run_shard(index: int, count: int, output: Path) -> int:
    if not 0 <= index < count:
        raise ShardError("shard index is outside the shard count")
    output = prepare_output(output)
    identity = execution_identity()
    os.environ["COVERAGE_FILE"] = str(output / "coverage-data")
    os.environ["COVERAGE_RCFILE"] = str(ROOT / "pyproject.toml")
    plugin = ShardPlugin(count, identity, index=index)
    code = int(pytest.main(["-vv", *WATCHDOG, *PARTIAL_COVERAGE], plugins=[plugin]))
    if plugin.plan is None:
        raise ShardError(f"shard {index} produced no selection: pytest exit {code}")
    plan = plugin.plan
    plan["selection"]["collection_reports"] = plugin.collection_reports
    result = {
        "schema": SCHEMA,
        "shard_index": index,
        "plan_sha256": digest(plan),
        "pytest_exit_code": code,
        "collected": plugin.collected,
        "started": plugin.started,
        "finished": plugin.finished,
        "reports": dict(plugin.reports),
        "collection_reports": plugin.collection_reports,
    }
    # Keep useful failure evidence, but only a successful, fully validated run can
    # create complete.json. A timeout/cancellation cannot leave a success marker.
    write_json(output / "plan.json", plan)
    write_json(output / "execution.json", result)
    if code != 0:
        return code
    validate_execution(plan, result, index)
    if source_snapshot() != identity["source"]:
        raise ShardError("source/config changed during test execution")
    read_branch_data(output / "coverage-data", identity["source"])
    write_json(
        output / "complete.json",
        {
            "schema": SCHEMA,
            "files": {name: file_digest(output / name) for name in ("plan.json", "execution.json", "coverage-data")},
        },
    )
    print(f"shard {index + 1}/{count}: completed {len(plugin.finished)} selected tests; partial coverage awaits merge")
    return 0


def read_branch_data(path: Path, source: dict[str, str]) -> dict[str, set[tuple[int, int]]]:
    from coverage import CoverageData

    if not path.is_file() or path.is_symlink():
        raise ShardError(f"missing regular coverage data file: {path}")
    data = CoverageData(basename=str(path))
    data.read()
    if not data.has_arcs() or not data.measured_files():
        raise ShardError(f"missing branch coverage data: {path}")
    result: dict[str, set[tuple[int, int]]] = {}
    for filename in data.measured_files():
        measured = Path(filename)
        if not measured.is_absolute():
            measured = ROOT / measured
        try:
            relative = measured.relative_to(ROOT).as_posix()
        except ValueError as exc:
            raise ShardError(f"coverage source is outside the current workspace: {filename}") from exc
        if not relative.startswith("redposture_core/") or relative not in source:
            raise ShardError(f"coverage source is outside the verified production snapshot: {filename}")
        result[filename] = set(data.arcs(filename) or [])
    return result


def verify_artifacts(plan: dict[str, Any], inputs: Path) -> list[Path]:
    """Exact directories/files, digest-bound evidence and full selection union."""
    expected_dirs = {f"shard-{index}" for index in range(len(plan["shards"]))}
    if {path.name for path in inputs.iterdir()} != expected_dirs:
        raise ShardError("missing or unexpected shard artifact directories")
    all_nodes: list[str] = []
    coverage_paths: list[Path] = []
    for index in range(len(plan["shards"])):
        directory = inputs / f"shard-{index}"
        expected_files = {"plan.json", "execution.json", "coverage-data", "complete.json"}
        if not directory.is_dir() or directory.is_symlink() or {p.name for p in directory.iterdir()} != expected_files:
            raise ShardError(f"shard {index}: missing or unexpected artifact files")
        if any(not (directory / name).is_file() or (directory / name).is_symlink() for name in expected_files):
            raise ShardError(f"shard {index}: artifact entries must be regular files")
        complete = read_json(directory / "complete.json")
        actual = {name: file_digest(directory / name) for name in sorted(expected_files - {"complete.json"})}
        if type(complete.get("schema")) is not int or complete != {"schema": SCHEMA, "files": actual}:
            raise ShardError(f"shard {index}: incomplete or modified artifact")
        observed_plan = read_json(directory / "plan.json")
        if canonical_json(observed_plan) != canonical_json(plan):
            raise ShardError(
                f"shard {index}: source, Python, commit, configuration or selection differs from the merge job"
            )
        result = read_json(directory / "execution.json")
        validate_execution(plan, result, index)
        all_nodes.extend(result["finished"])
        coverage_paths.append(directory / "coverage-data")
    unique_nodeids(all_nodes, "merged executed selection")
    if Counter(all_nodes) != Counter(plan["nodeids"]):
        raise ShardError("merged execution does not cover the full ordinary selection exactly once")
    return coverage_paths


def combine_coverage(plan: dict[str, Any], paths: list[Path], output: Path) -> None:
    from coverage import Coverage

    expected: dict[str, set[tuple[int, int]]] = defaultdict(set)
    for path in paths:
        for filename, arcs in read_branch_data(path, plan["identity"]["source"]).items():
            expected[filename].update(arcs)
    combined_path = output / "coverage-data"
    coverage = Coverage(data_file=str(combined_path), config_file=str(ROOT / "pyproject.toml"))
    coverage.combine(data_paths=[str(path) for path in paths], strict=True, keep=True)
    coverage.save()
    if read_branch_data(combined_path, plan["identity"]["source"]) != dict(expected):
        raise ShardError("combined coverage is not the exact union of every shard's branch data")


def merge_shards(count: int, inputs: Path, output: Path) -> int:
    output = prepare_output(output)
    plan = collect_plan(count, execution_identity())
    paths = verify_artifacts(plan, inputs)
    combine_coverage(plan, paths, output)
    write_json(output / "verified-plan.json", plan)
    print(f"verified {count} shards: all {len(plan['nodeids'])} ordinary selected tests completed exactly once")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "run", "merge"):
        command = subparsers.add_parser(name)
        command.add_argument("--count", type=int, default=2)
        command.add_argument("--output", type=Path, required=True)
        if name == "run":
            command.add_argument("--index", type=int, required=True)
        if name == "merge":
            command.add_argument("--inputs", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        os.chdir(ROOT)
        if args.command == "run":
            return run_shard(args.index, args.count, args.output)
        if args.command == "merge":
            return merge_shards(args.count, args.inputs, args.output)
        output = prepare_output(args.output)
        write_json(output / "plan.json", collect_plan(args.count, execution_identity()))
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"CI shard evidence error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
