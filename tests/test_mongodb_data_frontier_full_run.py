"""Prepared actual coordinator regression: retain completed collection proof."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = next(path for path in Path(__file__).resolve().parents if (path / "redposture.py").is_file())
CHILD = Path(__file__).parent / "fixtures" / "mongodb_data_frontier_child.py"


def wait_for(child, path):
    deadline = time.monotonic() + 8
    while not path.exists() and time.monotonic() < deadline:
        if child.poll() is not None:
            stdout, stderr = child.communicate()
            pytest.fail(f"owned child exited early: {child.returncode}\n{stdout}\n{stderr}")
        time.sleep(0.005)
    assert path.exists(), path


@pytest.mark.parametrize("mode", ["sigint", "nested", "transport", "normal"])
@pytest.mark.parametrize("output_format", ["txt", "json"])
def test_completed_collection_proof_survives_later_interruption_in_actual_run(tmp_path, mode, output_format):
    child = subprocess.Popen(
        [sys.executable, str(CHILD), str(tmp_path), mode, output_format],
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
            rows = [json.loads(line) for line in raw.decode().splitlines() if line.strip()]
            root = next(row for row in rows if row.get("host") == "127.0.0.1")
            assert root["is_mongodb"] is True and root["provided_credentials_ok"] is True
            assert root["credential_attempts"][0]["ok"] is True
            collections = {row["collection"]: row for row in root.get("collections", [])}
            assert collections["a_completed"]["documents"] == 1
            assert collections["b_pending"]["documents"] == 1
            indexes = {(row["collection"], row["index"]["name"]) for row in root.get("indexes", [])}
            assert indexes == {("a_completed", "idx_a"), ("b_pending", "idx_b")}
            documents = [row["document"] for row in root.get("documents", [])]
            expected = [{"_id": "row-a", "marker": "only-a"}]
            if mode == "normal":
                expected.append({"_id": "row-b", "marker": "only-b"})
            assert documents == expected
            for field in ("can_count_documents", "can_list_indexes", "can_read_documents"):
                assert root["capabilities"][field] is True
            operations = root.get("operation_results", [])
            for operation in ("count_documents", "list_indexes", "find_documents"):
                assert any(
                    row["operation"] == operation and row.get("collection") == "a_completed" and row["ok"] is True
                    for row in operations
                )
            if mode != "normal":
                assert root["partial"] is True
                assert not any(
                    row["operation"] == "find_documents" and row.get("collection") == "b_pending" and row["ok"] is True
                    for row in operations
                )
            if mode in {"sigint", "nested"}:
                assert root["cancelled"] is True
            if mode in {"transport", "nested"}:
                assert "PREFIX-REASON-END" in str(
                    root.get("query_error") or root.get("error") or root.get("deep_error")
                )
        else:
            text = raw.decode()
            assert "[+] reader:correct" in text and "[-] reader:correct" not in text
            assert "row-a" in text and "only-a" in text and "idx_a" in text and "idx_b" in text
            assert "a_completed" in text and "b_pending" in text
            assert ("row-b" in text) is (mode == "normal")
    finally:
        (tmp_path / "release").touch()
        try:
            stdout, stderr = child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            stdout, stderr = child.communicate(timeout=2)
            pytest.fail(f"owned child did not terminate\n{stdout}\n{stderr}")
        evidence = os.environ.get("MONGODB_DATA_FRONTIER_EVIDENCE_DIR")
        if evidence:
            destination = Path(evidence) / f"{mode}-{output_format}"
            shutil.copytree(tmp_path, destination, dirs_exist_ok=True)
            (destination / "stdout.txt").write_text(stdout)
            (destination / "stderr.txt").write_text(stderr)
    if mode == "sigint":
        assert child.returncode == 130
    elif mode == "normal":
        assert child.returncode == 0
    else:
        # This gate binds completed proof, not the existing partial-exit policy.
        assert child.returncode in {0, 1}
    assert "\x1b" not in stdout + stderr
    final = json.loads((tmp_path / "final.json").read_text())
    assert final["closes"] and all(count == 1 for count in final["closes"])
    assert final["active_ledgers"] == final["completed_ledgers"] == [0]
    if mode == "sigint":
        assert saved.read_bytes() == early, "late SDK return must not append or replace saved output"
        trace = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
        stopped = next(i for i, row in enumerate(trace) if row["event"] == "coordinator_done")
        assert not [row for row in trace[stopped + 1 :] if row["event"] in {"open", "rpc"}]
