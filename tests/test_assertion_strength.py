"""Advanced-only six-mutation assertion audit in disposable source projections."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 for scoped assertion mutations", allow_module_level=True)

from scripts.qa_process_group import child_exited_unreaped, stop_process_group  # noqa: E402

_ROOT = Path(__file__).resolve().parents[1]
_PLAN_PATH = _ROOT / "tests/fixtures/response_resilience/mutation_plan.json"
# These exact six benign substitutions are the complete mutation vocabulary.
_WHITELIST = {
    "http-json-bytes-to-text": (
        "redposture_core/clients/http_api.py",
        "HttpResponse.json",
        "return json.loads(self.body)",
        "return json.loads(self.text)",
    ),
    "postgres-tail-guard-disabled": (
        "redposture_core/modules/postgres/actions.py",
        "_pg_parse_data_row",
        "if idx != len(payload):",
        "if False:",
    ),
    "spool-count-increment-two": (
        "redposture_core/discovery_spool.py",
        "SpoolingRecords.append",
        "self._count += 1",
        "self._count += 2",
    ),
    "gzip-footer-check-disabled": (
        "redposture_core/clients/http_api.py",
        "decode_http_content",
        "if not decoder.eof:",
        "if False:",
    ),
    "memory-reader-position-plus-one": (
        "redposture_core/clients/async_clickhouse_detect.py",
        "_MemoryReader._take",
        "self.position = end",
        "self.position = end + 1",
    ),
    "zookeeper-null-to-empty": (
        "redposture_core/clients/zookeeper.py",
        "_decode_zk_buffer",
        "if size == -1:\n        return None, offset",
        'if size == -1:\n        return b"", offset',
    ),
}
_TEST_FILES = (
    "tests/test_response_diversity_http.py",
    "tests/test_metamorphic_http_bytes.py",
    "tests/test_metamorphic_native_bytes.py",
    "tests/test_response_diversity_native.py",
    "tests/test_combined_faults_storage.py",
)
_PLAN = json.loads(_PLAN_PATH.read_text())
assert len(_PLAN) == len(_WHITELIST) == 6 and {case["id"] for case in _PLAN} == set(_WHITELIST)
for _case in _PLAN:
    assert tuple(_case[key] for key in ("source", "qualname", "anchor", "replacement")) == _WHITELIST[_case["id"]]
    assert all(selection.split("::")[0] in _TEST_FILES for selection in _case["selection"])
    assert _case["expected_tests"] > 0

_CHILD = r"""
import hashlib
import importlib
import json
import sys
from pathlib import Path

projection, module_name, relative_source, expected_hash, proof_path, junit_path, selectors_json = sys.argv[1:]
projection = Path(projection).resolve()
sys.path.insert(0, str(projection))
selectors = json.loads(selectors_json)
proof = {"collected": [], "exceptions": [], "reports": [], "import_valid": False}

def selected(nodeid, selector):
    return nodeid == selector or ("[" not in selector and nodeid.startswith(selector + "["))

def provenance():
    module = importlib.import_module(module_name)
    path = Path(module.__file__).resolve()
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    bad = {}
    for name, imported in tuple(sys.modules.items()):
        if name == "redposture_core" or name.startswith("redposture_core."):
            location = getattr(imported, "__file__", None)
            if location and not Path(location).resolve().is_relative_to(projection):
                bad[name] = location
    valid = path == projection / relative_source and digest == expected_hash and not bad
    return {"module_file": str(path), "sha256": digest, "expected_sha256": expected_hash,
            "outside_projection": bad, "valid": valid}

try:
    import pytest
    proof["before"] = provenance()
    if not proof["before"]["valid"]:
        raise RuntimeError("mutation child imported source outside its projection or wrong hash")

    class Evidence:
        def pytest_collection_finish(self, session):
            proof["collected"] = [item.nodeid for item in session.items]

        @pytest.hookimpl(tryfirst=True)
        def pytest_runtest_makereport(self, item, call):
            if call.excinfo is not None:
                error = call.excinfo.value
                kind = type(error)
                text = str(error)
                is_raises = (kind is pytest.fail.Exception and text.startswith("DID NOT RAISE"))
                proof["exceptions"].append({
                    "nodeid": item.nodeid, "when": call.when,
                    "exception": kind.__module__ + "." + kind.__qualname__,
                    "message": text, "assertion": isinstance(error, AssertionError),
                    "pytest_raises_failed": is_raises,
                })

        def pytest_runtest_logreport(self, report):
            proof["reports"].append({"nodeid": report.nodeid, "when": report.when, "outcome": report.outcome})

    args = ["-o", "addopts=", "-p", "no:cacheprovider", "-p", "pytest_socket", "--disable-socket",
            "--allow-hosts=127.0.0.1,::1,localhost", "--allow-unix-socket", "-q",
            "--basetemp=" + str(projection / "pytest-owned"), "--junitxml=" + junit_path, *selectors]
    code = int(pytest.main(args, plugins=[Evidence()]))
    proof["after"] = provenance()
    proof["import_valid"] = proof["before"]["valid"] and proof["after"]["valid"]
    proof["selection_valid"] = (
        bool(proof["collected"])
        and all(any(selected(nodeid, selector) for selector in selectors) for nodeid in proof["collected"])
        and all(any(selected(nodeid, selector) for nodeid in proof["collected"]) for selector in selectors)
    )
    proof["pytest_exit"] = code
except BaseException as error:
    code = 3
    proof["bootstrap_error"] = type(error).__name__ + ": " + str(error)
finally:
    Path(proof_path).write_text(json.dumps(proof, indent=2, sort_keys=True) + "\n")
raise SystemExit(code)
"""


def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _scoped_mutation(source: str, case: dict[str, Any]) -> str:
    matches: list[ast.AST] = []

    def visit(body: list[ast.stmt], prefix: str = "") -> None:
        for node in body:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                qualified = prefix + node.name
                if qualified == case["qualname"]:
                    matches.append(node)
                visit(node.body, qualified + ".")

    visit(ast.parse(source).body)
    assert len(matches) == 1, f"INVALID: {case['qualname']} has {len(matches)} AST scopes"
    node = matches[0]
    lines = source.splitlines(keepends=True)
    start, end = node.lineno - 1, node.end_lineno
    scoped = "".join(lines[start:end])
    assert scoped.count(case["anchor"]) == 1, (
        f"INVALID: {case['qualname']} anchor count {scoped.count(case['anchor'])}; expected exactly one"
    )
    changed = scoped.replace(case["anchor"], case["replacement"], 1)
    mutated = "".join(lines[:start]) + changed + "".join(lines[end:])
    ast.parse(mutated)  # invalid syntax is an invalid campaign, never a kill
    assert mutated != source
    return mutated


def _projection(destination: Path) -> dict[str, Any]:
    files = [path for path in (_ROOT / "redposture_core").rglob("*.py") if "__pycache__" not in path.parts]
    extras = [
        "pyproject.toml",
        "tests/conftest.py",
        *_TEST_FILES,
        "tests/fixtures/response_resilience/native/decoder_controls.json",
    ]
    files.extend(_ROOT / relative for relative in extras)
    count = 0
    size = 0
    for source in files:
        assert source.is_file() and not source.is_symlink(), f"INVALID projection source: {source}"
        target = destination / source.relative_to(_ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        count += 1
        size += source.stat().st_size
    # The repository currently has namespace tests; make projection resolution
    # independent of any unrelated installed top-level `tests` package.
    source_init = _ROOT / "tests/__init__.py"
    target_init = destination / "tests/__init__.py"
    if source_init.exists():
        shutil.copyfile(source_init, target_init)
    else:
        target_init.write_text('"""Disposable selected test package."""\n')
    assert not list(destination.rglob("__pycache__"))
    assert not (destination / ".git").exists()
    assert all(
        path.parts[0] in {"redposture_core", "tests", "pyproject.toml"}
        for path in (item.relative_to(destination) for item in destination.iterdir())
    )
    return {"files": count + 1, "bytes": size + target_init.stat().st_size}


def _run(projection: Path, evidence: Path, stage: str, case: dict[str, Any], digest: str) -> dict[str, Any]:
    junit = evidence / f"{stage}.xml"
    proof = evidence / f"{stage}-imports.json"
    log = evidence / f"{stage}.log"
    module = case["source"].removesuffix(".py").replace("/", ".")
    command = [
        sys.executable,
        "-B",
        "-c",
        _CHILD,
        str(projection),
        module,
        case["source"],
        digest,
        str(proof),
        str(junit),
        json.dumps(case["selection"]),
    ]
    environment = {
        key: os.environ[key] for key in ("PATH", "LANG", "LC_ALL", "SYSTEMROOT", "WINDIR") if key in os.environ
    }
    temporary = projection / "owned-temp"
    temporary.mkdir(exist_ok=True)
    environment.update(
        {
            "PYTHONPATH": str(projection),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            "REDPOSTURE_INPUT_FUZZ": "1",
            "REDPOSTURE_HYPOTHESIS_PROFILE": "redposture-ci",
            "TMPDIR": str(temporary),
            "TEMP": str(temporary),
            "TMP": str(temporary),
        }
    )
    timed_out = False
    started = time.monotonic()
    with log.open("wb") as output:
        child = subprocess.Popen(
            command,
            cwd=projection,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            deadline = started + 15
            while not child_exited_unreaped(child, min(0.05, max(0.0, deadline - time.monotonic()))):
                if time.monotonic() >= deadline:
                    timed_out = True
                    break
        finally:
            # Pin the unreaped session leader and close its whole owned group,
            # even if a future regression starts a descendant then exits.
            stop_process_group(child, signal.SIGTERM, grace=0.25)
    result: dict[str, Any] = {
        "command": command,
        "returncode": child.returncode,
        "timed_out": timed_out,
        "seconds": time.monotonic() - started,
        "log": str(log),
        "junit": str(junit),
        "proof": str(proof),
        "owned_child_reaped": child.returncode is not None,
    }
    if proof.exists():
        result["import_evidence"] = json.loads(proof.read_text())
    if junit.exists():
        try:
            document = ET.parse(junit)
            cases = list(document.iter("testcase"))
            result["junit_counts"] = {
                "tests": len(cases),
                "failures": sum(len(item.findall("failure")) for item in cases),
                "errors": sum(len(item.findall("error")) for item in cases),
                "skipped": sum(len(item.findall("skipped")) for item in cases),
            }
        except ET.ParseError as error:
            result["junit_error"] = str(error)
    return result


def _selected(nodeid: str, selectors: list[str]) -> bool:
    return any(
        nodeid == selector or ("[" not in selector and nodeid.startswith(selector + "[")) for selector in selectors
    )


def _classify(result: dict[str, Any], case: dict[str, Any], *, mutant: bool) -> str:
    proof = result.get("import_evidence", {})
    counts = result.get("junit_counts", {})
    expected = case["expected_tests"]
    if (
        result["timed_out"]
        or not result["owned_child_reaped"]
        or not proof.get("import_valid")
        or not proof.get("selection_valid")
        or "bootstrap_error" in proof
        or len(proof.get("collected", [])) != expected
        or counts.get("tests") != expected
        or counts.get("errors") != 0
        or counts.get("skipped") != 0
    ):
        return "INVALID"
    reports = proof.get("reports", [])
    if any(item["outcome"] == "failed" and item["when"] != "call" for item in reports):
        return "INVALID"
    calls = [item for item in reports if item["when"] == "call"]
    if (
        len(calls) != expected
        or {item["nodeid"] for item in calls} != set(proof["collected"])
        or any(item["outcome"] not in {"passed", "failed"} for item in calls)
    ):
        return "INVALID"
    failures = [item for item in reports if item["outcome"] == "failed"]
    if not mutant:
        return "BASELINE_PASS" if result["returncode"] == 0 and not failures and counts["failures"] == 0 else "INVALID"
    if result["returncode"] == 0 and not failures and counts["failures"] == 0:
        return "SURVIVED"
    if result["returncode"] != 1 or not failures or counts["failures"] != len(failures):
        return "INVALID"
    exceptions = proof.get("exceptions", [])
    for failed in failures:
        matching = [item for item in exceptions if item["nodeid"] == failed["nodeid"] and item["when"] == "call"]
        if (
            len(matching) != 1
            or not _selected(failed["nodeid"], case["failure_selection"])
            or not (matching[0]["assertion"] or matching[0]["pytest_raises_failed"])
        ):
            return "INVALID"
    return "KILLED"


@pytest.mark.parametrize("case", _PLAN, ids=lambda case: case["id"])
def test_selected_assertions_kill_only_scoped_benign_mutations(case: dict[str, Any], tmp_path: Path) -> None:
    evidence = tmp_path / case["id"]
    evidence.mkdir()
    metadata: dict[str, Any] = {"case": case, "status": "INVALID", "projection_removed": False}
    actual_source = _ROOT / case["source"]
    actual_before = _hash(actual_source)
    projection: Path | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="redposture-assertion-strength-") as temporary:
            projection = Path(temporary)
            metadata["projection"] = str(projection)
            metadata["projection_manifest"] = _projection(projection)
            target = projection / case["source"]
            before_source = target.read_text()
            before_hash = _hash(target)
            metadata["source_before_sha256"] = before_hash
            assert before_hash == actual_before
            baseline = _run(projection, evidence, "baseline", case, before_hash)
            baseline["classification"] = _classify(baseline, case, mutant=False)
            metadata["baseline"] = baseline
            assert baseline["classification"] == "BASELINE_PASS", f"INVALID baseline: {evidence}"
            target.write_text(_scoped_mutation(before_source, case))
            after_hash = _hash(target)
            metadata["source_after_sha256"] = after_hash
            assert before_hash != after_hash
            mutant = _run(projection, evidence, "mutant", case, after_hash)
            mutant["classification"] = _classify(mutant, case, mutant=True)
            if mutant.get("import_evidence", {}).get("collected") != baseline["import_evidence"]["collected"]:
                mutant["classification"] = "INVALID"
            metadata["mutant"] = mutant
            metadata["status"] = mutant["classification"]
            assert mutant["classification"] == "KILLED", f"{mutant['classification']} mutation: {evidence}"
            assert not list(projection.rglob("__pycache__"))
    finally:
        metadata["projection_removed"] = projection is not None and not projection.exists()
        metadata["actual_source_before_sha256"] = actual_before
        metadata["actual_source_after_sha256"] = _hash(actual_source)
        (evidence / "metadata.json").write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n")
    assert metadata["projection_removed"]
    assert metadata["actual_source_after_sha256"] == actual_before
