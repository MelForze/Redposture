"""Actual coordinator: completed backend survives independent recursive UI job."""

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

CHILD = Path(__file__).parent / "fixtures" / "mongodb_data_frontier_ui_child.py"


@pytest.mark.parametrize("mode", ["ui-pending", "ui-normal"])
@pytest.mark.parametrize("output_format", ["txt", "json"])
def test_completed_backend_and_recursive_ui_have_independent_public_ownership(tmp_path, mode, output_format):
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
        if mode == "ui-pending":
            wait_for(child, tmp_path / "ready.json")
            trace = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
            assert {
                row["collection"]
                for row in trace
                if row["event"] == "completed" and row.get("operation") == "find_documents"
            } == {"a_completed", "b_pending"}
            child.send_signal(signal.SIGINT)
            wait_for(child, tmp_path / "coordinator_done.json")
            assert not (tmp_path / "worker_done.json").exists()
            early = saved.read_bytes()
        else:
            child.communicate(timeout=8)
        raw = early if early is not None else saved.read_bytes()
        assert b"\x1b" not in raw and b"object at" not in raw
        if output_format == "json":
            rows = [json.loads(line) for line in raw.decode().splitlines() if line.strip()]
            backend = [row for row in rows if row.get("is_mongodb") is True and row.get("surface") != "ui"]
            panels = [row for row in rows if row.get("surface") == "ui"]
            assert len(backend) == 1
            root = backend[0]
            assert root["provided_credentials_ok"] is True and root["effective_username"] == "reader"
            assert [row["document"]["_id"] for row in root["documents"]] == ["row-a", "row-b"]
            assert len(root["collections"]) == len(root["indexes"]) == 2
            assert root["capabilities"]["can_read_documents"] is True
            assert root["capabilities"]["can_count_documents"] is True
            assert root["capabilities"]["can_list_indexes"] is True
            if mode == "ui-pending":
                # Cancellation happened before the UI reply. A target hint is
                # no product/identity proof and must not invent a known panel.
                assert panels == []
                for other in rows:
                    if other is root or other.get("type") == "summary":
                        continue
                    assert other.get("provided_credentials_ok") is not True
                    assert not other.get("documents") and not other.get("collections") and not other.get("indexes")
                    assert not any(row.get("ok") is True for row in other.get("credential_attempts", []))
                assert root["cancelled"] is True and root["partial"] is True
            else:
                assert len(panels) == 1
                ui = panels[0]
                assert ui["ui_product"] == "mongo_express" and ui["auth_required"] is True
                assert ui.get("provided_credentials_ok") is not True
                assert not ui.get("documents") and not ui.get("collections") and not ui.get("indexes")
                assert not any(row.get("ok") is True for row in ui.get("credential_attempts", []))
        else:
            text = raw.decode()
            assert text.count("row-a") == text.count("row-b") == 1
            assert text.count("[+] reader:correct") == 1 and "[-] reader:correct" not in text
            assert ("mongo-express" in text) is (mode == "ui-normal")
    finally:
        (tmp_path / "release").touch()
        try:
            stdout, stderr = child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            stdout, stderr = child.communicate(timeout=2)
            pytest.fail(f"owned child did not stop\n{stdout}\n{stderr}")
        evidence = os.environ.get("MONGODB_DATA_FRONTIER_UI_EVIDENCE_DIR")
        if evidence:
            destination = Path(evidence) / f"{mode}-{output_format}"
            shutil.copytree(tmp_path, destination, dirs_exist_ok=True)
            (destination / "stdout.txt").write_text(stdout)
            (destination / "stderr.txt").write_text(stderr)
    assert child.returncode == (130 if mode == "ui-pending" else 0)
    assert "\x1b" not in stdout + stderr
    final = json.loads((tmp_path / "final.json").read_text())
    assert final["closes"] and all(value == 1 for value in final["closes"])
    assert final["active_ledgers"] == final["completed_ledgers"] == final["data_attachments"] == [0]
    trace = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
    entries = [row for row in trace if row["event"] == "ui_enter"]
    assert len(entries) == 1 and entries[0]["parent_checkpoint"] is True
    assert entries[0]["child_owns_checkpoint"] is False and entries[0]["parent_actor"] == "reader"
    assert entries[0]["child_key"] < 0 and entries[0]["child_key"] != entries[0]["parent_key"]
    if mode == "ui-pending":
        assert saved.read_bytes() == early
        stopped = next(index for index, row in enumerate(trace) if row["event"] == "coordinator_done")
        assert not [row for row in trace[stopped + 1 :] if row["event"] in {"open", "rpc"}]
