"""Prepared finite ordinary Mongo remainder corpus; no production stand."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from tests.test_mongodb_data_frontier_full_run import ROOT, wait_for

CHILD = Path(__file__).parent / "fixtures" / "mongodb_ordinary_frontier_remainder_child.py"
QUERY = {"marker": {"$in": ["only-a", "only-b"]}}
PROJECTION = {"_id": 1, "marker": 1}
RESPONSE = {
    "ok": 1,
    "objects": 0,
    "response_marker": "owned-command-response",
    "stats": {"empty": 0, "items": []},
}
SCENARIOS = [
    (scenario, mode)
    for scenario, modes in (
        ("anonymous", ("sigint", "nested", "normal")),
        ("rejected_anon", ("normal",)),
        ("unverified_anon", ("sigint", "normal")),
        ("query", ("sigint", "nested", "normal")),
        ("nosql", ("sigint", "normal")),
    )
    for mode in modes
]


def _json_contract(raw, scenario, mode):
    rows = [json.loads(line) for line in raw.decode().splitlines() if line.strip()]
    roots = [row for row in rows if row.get("host") == "127.0.0.1" and row.get("surface") != "ui"]
    assert len(roots) == 1, rows
    root = roots[0]
    issues = []

    def require(condition, message):
        if not condition:
            issues.append(message)

    require(root.get("is_mongodb") is True, "completed Mongo hello must remain positive")
    require(
        not [row for row in rows if row.get("surface") == "ui" or row.get("is_ui") is True],
        "no UI identity without a completed UI proof",
    )
    public = scenario in {"anonymous", "rejected_anon", "unverified_anon"}
    require(
        root.get("auth_required") is (False if public else True),
        "anonymous auth gate must keep its own completed policy",
    )
    attempts = root.get("credential_attempts") or []
    if scenario == "anonymous":
        require(root.get("provided_credentials_ok") is None, "anonymous access is not a valid supplied pair")
        require(
            not [a for a in attempts if a.get("username") is not None or a.get("ok") is True],
            "no invented anonymous credential attempt",
        )
        require(root.get("status") == "open_no_auth", "confirmed public access must retain open_no_auth status")
    elif scenario in {"rejected_anon", "unverified_anon"}:
        expected = False if scenario == "rejected_anon" else None
        user = "wrong" if scenario == "rejected_anon" else "ghost"
        require(
            root.get("provided_credentials_ok") is expected, "public read must not validate/reject an unproven pair"
        )
        require(
            len(attempts) == 1 and attempts[0].get("username") == user and attempts[0].get("ok") is expected,
            "exact no-selected attempt keeps its own verdict",
        )
        require(not any(a.get("ok") is True for a in attempts), "no accepted pair without identity proof")
        require(
            all(
                (a.get("credential_capabilities") or {}).get("database_count") is None
                and (a.get("credential_capabilities") or {}).get("collection_count") is None
                for a in attempts
            ),
            "anonymous data counts must not fill candidate-owned counts",
        )
        expected_status = "invalid_credentials_anonymous" if scenario == "rejected_anon" else "open_no_auth"
        require(root.get("status") == expected_status, "no-selected public context must keep its completed status")
    else:
        require(root.get("provided_credentials_ok") is True, "selected reader proof must remain accepted")
        require(root.get("effective_username") == "reader", "selected actor must stay reader")
        require(len(attempts) == 1 and attempts[0].get("ok") is True, "selected identity history must survive")
    capabilities = root.get("capabilities") or {}
    if scenario == "nosql":
        require(root.get("nosql_command_result") == RESPONSE, "full already-completed raw NoSQL response must survive")
        require(
            root.get("nosql_command") == {"dbStats": 1} and root.get("nosql_command_database") == "app",
            "completed NoSQL result retains original operation context",
        )
        require(capabilities.get("can_run_command") is True, "completed command proof must remain positive")
        require(
            capabilities.get("can_count_documents") is True and capabilities.get("can_list_collections") is True,
            "existing selected-database list/count RPCs must retain their own actual proof",
        )
        require(
            capabilities.get("can_read_documents") is None and capabilities.get("can_list_indexes") is None,
            "dbStats/metadata counts must not manufacture find/index access",
        )
    elif scenario == "rejected_anon":
        require(
            not root.get("collections") and not root.get("indexes") and not root.get("documents"),
            "existing rejected-pair deep gate must not create unperformed data rows",
        )
        require(
            capabilities.get("can_read_documents") is None and capabilities.get("can_list_indexes") is None,
            "unperformed read/index operations remain unknown, not denied or allowed",
        )
        require(
            capabilities.get("can_count_documents") is True and capabilities.get("can_list_collections") is True,
            "actual anonymous metadata list/count proof remains independent of rejected identity",
        )
        stages = {row.get("stage_name"): row for row in root.get("stages") or []}
        require(
            all(
                stages.get(name, {}).get("result") == "skip"
                and stages.get(name, {}).get("error") == "deep checks disabled"
                for name in ("access_capabilities", "data")
            ),
            "rejected-pair lane is a policy-skip control, not a cancellation/data-preservation claim",
        )
        require(
            not any(
                row.get("operation") in {"find_documents", "list_indexes"}
                for row in root.get("operation_results") or []
            ),
            "no invented read/index operation evidence",
        )
    else:
        collections = {r.get("collection"): r for r in root.get("collections") or []}
        require(set(collections) == {"a_completed", "b_pending"}, "both completed collection count rows must survive")
        require(
            all(collections.get(name, {}).get("documents") == 1 for name in ("a_completed", "b_pending")),
            "exact completed count values must survive",
        )
        indexes = {(r.get("collection"), (r.get("index") or {}).get("name")) for r in root.get("indexes") or []}
        require(indexes == {("a_completed", "idx_a"), ("b_pending", "idx_b")}, "both completed index rows must survive")
        field = "query_documents" if scenario == "query" else "documents"
        documents = [r.get("document") for r in root.get(field) or []]
        expected_docs = [{"_id": "row-a", "marker": "only-a"}]
        if mode == "normal":
            expected_docs.append({"_id": "row-b", "marker": "only-b"})
        require(documents == expected_docs, "exact completed document/query prefix must survive without pending B data")
        require(
            all(capabilities.get(k) is True for k in ("can_count_documents", "can_list_indexes", "can_read_documents")),
            "completed count/index/read flags are independent positive facts",
        )
        operations = root.get("operation_results") or []
        require(
            all(
                any(
                    r.get("operation") == op and r.get("collection") == "a_completed" and r.get("ok") is True
                    for r in operations
                )
                for op in ("count_documents", "list_indexes", "find_documents")
            ),
            "first collection's completed operation rows must survive",
        )
        if mode != "normal":
            require(
                not any(
                    r.get("operation") == "find_documents"
                    and r.get("collection") == "b_pending"
                    and r.get("ok") is True
                    for r in operations
                ),
                "pending second find must not become completed",
            )
        if scenario == "query":
            require(
                root.get("query_filter") == QUERY and root.get("projection") == PROJECTION,
                "query result must retain exact original filter/projection",
            )
            require(not root.get("documents"), "query rows must not be relabelled dump rows")
    if mode != "normal":
        require(root.get("cancelled") is True and root.get("partial") is True, "interruption stays cancelled/partial")
    if mode == "nested":
        require(
            "PREFIX-REASON-END" in str(root.get("error") or root.get("deep_error") or root.get("query_error")),
            "full nested cancellation reason must survive",
        )
    assert not issues, "\n".join(issues) + "\npublic=" + json.dumps(root, ensure_ascii=False)


def _text_contract(raw, scenario, mode):
    text = raw.decode()
    assert "mongo-express" not in text.lower(), "pending/unobserved UI must not become a product"
    if scenario in {"anonymous", "rejected_anon", "unverified_anon"}:
        assert "(auth required:False)" in text
        assert "[+] wrong:wrong" not in text and "[+] ghost:maybe" not in text
        if scenario == "unverified_anon":
            assert "[-] ghost:maybe" not in text
    else:
        assert text.count("[+] reader:correct") == 1 and "[-] reader:correct" not in text
    if scenario == "rejected_anon":
        assert "invalid credentials wrong:wrong; anonymous access still available" in text
        assert "row-a" not in text and "row-b" not in text and "idx_a" not in text and "idx_b" not in text
        assert "Dump Documents" not in text and "[*] Query" not in text
    elif scenario == "nosql":
        assert "Mongo Command database=app" in text and "owned-command-response" in text
        assert '"objects":0' in text and '"items":[]' in text
    else:
        assert text.count("row-a") == 1 and "only-a" in text and "idx_a" in text and "idx_b" in text
        assert ("row-b" in text) is (mode == "normal")
        if scenario == "query":
            assert "[*] Query" in text and "[*] Dump Documents" not in text


@pytest.mark.parametrize(("scenario", "mode"), SCENARIOS)
@pytest.mark.parametrize("output_format", ["txt", "json"])
def test_actual_ordinary_remainder_keeps_completed_scope_without_inventing_identity(
    tmp_path, scenario, mode, output_format
):
    child = subprocess.Popen(
        [sys.executable, str(CHILD), str(tmp_path), scenario, mode, output_format],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    saved = tmp_path / ("saved." + output_format)
    early = None
    try:
        if mode == "sigint":
            wait_for(child, tmp_path / "ready.json")
            before = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
            if scenario == "nosql":
                assert [
                    row["response"]
                    for row in before
                    if row["event"] == "completed" and row.get("operation") == "dbStats"
                ] == [RESPONSE]
                assert any(row["event"] == "blocked_cleanup" for row in before)
            else:
                assert {
                    row["operation"]
                    for row in before
                    if row["event"] == "completed" and row.get("collection") == "a_completed"
                } == {"count_documents", "list_indexes", "find_documents"}
            child.send_signal(signal.SIGINT)
            wait_for(child, tmp_path / "coordinator_done.json")
            assert not (tmp_path / "worker_done.json").exists()
            early = saved.read_bytes()
        else:
            child.communicate(timeout=8)
        raw = early if early is not None else saved.read_bytes()
        assert raw and b"\x1b" not in raw and b"object at" not in raw
        if output_format == "json":
            _json_contract(raw, scenario, mode)
        else:
            _text_contract(raw, scenario, mode)
    finally:
        (tmp_path / "release").touch()
        try:
            stdout, stderr = child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            stdout, stderr = child.communicate(timeout=2)
            pytest.fail(f"owned child failed to stop\n{stdout}\n{stderr}")
        evidence = os.environ.get("MONGODB_ORDINARY_REMAINDER_EVIDENCE_DIR")
        if evidence:
            destination = Path(evidence) / f"{scenario}-{mode}-{output_format}"
            shutil.copytree(tmp_path, destination, dirs_exist_ok=True)
            (destination / "stdout.txt").write_text(stdout)
            (destination / "stderr.txt").write_text(stderr)
    if mode == "nested":
        assert child.returncode in {0, 1}
    else:
        assert child.returncode == (130 if mode == "sigint" else 0)
    final = json.loads((tmp_path / "final.json").read_text())
    assert final["closes"] and all(n == 1 for n in final["closes"])
    assert final["active_ledgers"] == final["completed_ledgers"] == final["data_attachments"] == [0]
    assert final["command_completed"] is (scenario == "nosql")
    assert "\x1b" not in stdout + stderr
    full_trace = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
    if scenario == "rejected_anon":
        assert not (tmp_path / "ready.json").exists() and not (tmp_path / "coordinator_done.json").exists()
        assert (
            len(
                [
                    row
                    for row in full_trace
                    if row["event"] == "rejected" and row.get("code") == 18 and row.get("user") == "wrong"
                ]
            )
            == 1
        )
        assert not [
            row
            for row in full_trace
            if row["event"] == "rpc" and row.get("operation") in {"find_documents", "list_indexes", "dbStats"}
        ]
    if scenario == "nosql":
        assert [
            (row.get("collection"))
            for row in full_trace
            if row["event"] == "rpc" and row.get("operation") == "count_documents" and row.get("user") == "reader"
        ] == ["a_completed", "b_pending"]
        assert not [
            row
            for row in full_trace
            if row["event"] == "rpc" and row.get("operation") in {"find_documents", "list_indexes"}
        ]
    if mode == "sigint":
        assert saved.read_bytes() == early, "late worker return cannot modify saved public output"
        trace = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
        stopped = next(i for i, row in enumerate(trace) if row["event"] == "coordinator_done")
        assert not [row for row in trace[stopped + 1 :] if row["event"] in {"open", "rpc"}]
