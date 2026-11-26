"""Prepared actual run_plan/SIGINT saved-output gate; not a renderer-only test."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CHILD = ROOT / "tests/fixtures/clickhouse_configuration_cancel_child.py"
ORDINARY = "qa-ordinary-completed-password"
URI = "http://qa:owned-config-73@127.0.0.1:1/qa"
EXPECTED_HASHES = {hashlib.sha256(value.encode()).hexdigest() for value in (ORDINARY, URI)}


def wait_for(child, path):
    deadline = time.monotonic() + 10
    while not path.exists() and time.monotonic() < deadline:
        if child.poll() is not None:
            stdout, stderr = child.communicate()
            pytest.fail(f"owned child exited before {path.name}: {child.returncode}\n{stdout}\n{stderr}")
        time.sleep(0.005)
    assert path.exists(), path


def findings_from_text(text):
    values = {}
    for line in text.splitlines():
        if " Value=" not in line:
            continue
        raw_value, _end = json.JSONDecoder().raw_decode(line.split(" Value=", 1)[1])
        raw_place, _end = json.JSONDecoder().raw_decode(line.split(" Place=", 1)[1])
        values[raw_value] = raw_place
    return values


@pytest.mark.parametrize("mode", ["normal", "sigint"])
@pytest.mark.parametrize("output_format", ["txt", "json"])
def test_completed_content_and_config_survive_actual_coordinator_cancel_before_worker_return(
    tmp_path, mode, output_format
):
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
            assert json.loads((tmp_path / "ready.json").read_text())["pid"] == child.pid
            before = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
            committed = [row for row in before if row["event"] == "committed_finding"]
            assert EXPECTED_HASHES <= {row["sha256"] for row in committed}
            assert any(row["location"].get("source_kind") == "table_configuration" for row in committed)
            assert any(row["location"].get("column") == "payload" for row in committed)
            assert not (tmp_path / "worker_done.json").exists()
            child.send_signal(signal.SIGINT)  # Only the exact process this test created.
            wait_for(child, tmp_path / "coordinator_done.json")
            assert not (tmp_path / "worker_done.json").exists(), "worker stays blocked until explicit own release"
            early = saved.read_bytes()
        else:
            child.communicate(timeout=12)
        raw = early if early is not None else saved.read_bytes()
        assert raw and b"\x1b" not in raw and b"object at" not in raw
        if output_format == "json":
            records = [json.loads(line) for line in raw.decode().splitlines() if line.strip()]
            record = next(row for row in records if row.get("host") == "127.0.0.1")
            assert record["is_clickhouse"] is True and record["provided_credentials_ok"] is True
            assert record["effective_username"] == "reader"
            report = record["discover_report"]
            findings = report["findings"]
            assert EXPECTED_HASHES <= {hashlib.sha256(row["value"].encode()).hexdigest() for row in findings}
            ordinary = next(row for row in findings if row["value"] == ORDINARY)
            config = next(row for row in findings if row["value"] == URI)
            assert any(p.get("column") == "payload" for p in ordinary["locations"])
            assert any(
                p.get("source_kind") == "table_configuration" and p["configuration_field"] == "create_table_query"
                for p in config["locations"]
            )
            source = next(row for row in report["sources"] if row["id"] == "clickhouse.table_configuration")
            assert source["requested"] == 1 and source["read"] == int(mode == "normal")
            assert source["complete"] is (mode == "normal")
            if mode == "sigint":
                assert record["cancelled"] is True and record["partial"] is True
                assert report["status"] == "partial" and "cancelled" in report["partial_reasons"]
        else:
            lines = [line for line in raw.decode().splitlines() if " Value=" in line]
            assert len(lines) == 2, "one completed identity per TXT line, no replay duplicates"
            values = findings_from_text(raw.decode())
            assert values[ORDINARY] == "app.ordinary.payload$"
            assert values[URI] == "table_configuration:app.config_a/create_table_query$"
            assert "[+] reader:correct" in raw.decode() and "[-] reader:correct" not in raw.decode()
            if mode == "sigint":
                assert "(status:partial)" in raw.decode()
    finally:
        (tmp_path / "release").touch()
        try:
            stdout, stderr = child.communicate(timeout=6)
        except subprocess.TimeoutExpired:
            child.kill()  # Exact owned child only; never a process-group/global kill.
            stdout, stderr = child.communicate(timeout=2)
            pytest.fail(f"owned child did not finish after release\n{stdout}\n{stderr}")
        evidence = os.environ.get("CLICKHOUSE_CONFIGURATION_CANCEL_EVIDENCE_DIR")
        if evidence:
            destination = Path(evidence) / f"{mode}-{output_format}"
            shutil.copytree(tmp_path, destination, dirs_exist_ok=True)
            (destination / "stdout.txt").write_text(stdout)
            (destination / "stderr.txt").write_text(stderr)
    assert child.returncode == (130 if mode == "sigint" else 0), (stdout, stderr)
    final = json.loads((tmp_path / "final.json").read_text())
    assert final["worker_done"] is True
    assert final["closes"] == [1]
    assert final["active_ledgers"] == final["completed_ledgers"] == 0
    if mode == "sigint":
        assert saved.read_bytes() == early, (
            "late released worker must not append/replace the coordinator's saved output"
        )
        trace = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
        done = next(index for index, row in enumerate(trace) if row["event"] == "coordinator_done")
        assert not [row for row in trace[done + 1 :] if row["event"] == "rpc"]
