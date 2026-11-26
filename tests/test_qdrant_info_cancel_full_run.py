"""Actual command coordinator retains only completed same-actor findings."""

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

from tests.test_qdrant_full_info_reader import URI

ROOT = Path(__file__).resolve().parents[1]
CHILD = ROOT / "tests/fixtures/qdrant_info_cancel_child.py"


def wait_for(child, path):
    deadline = time.monotonic() + 10
    while not path.exists() and time.monotonic() < deadline:
        if child.poll() is not None:
            stdout, stderr = child.communicate()
            pytest.fail(f"owned Qdrant child exited before {path.name}: {child.returncode}\n{stdout}\n{stderr}")
        time.sleep(0.005)
    assert path.exists(), path


@pytest.mark.parametrize("mode", ["normal", "sigint"])
@pytest.mark.parametrize("output_format", ["txt", "json"])
@pytest.mark.parametrize("catalogue", [False, True])
def test_completed_info_survives_saved_output_before_worker_return(tmp_path, mode, output_format, catalogue):
    child = subprocess.Popen(
        [sys.executable, str(CHILD), str(tmp_path), mode, output_format, *(["catalogue"] if catalogue else [])],
        cwd=ROOT,
        # Large JSON/catalogue output must not fill an unread parent pipe while
        # the parent is waiting for the coordinator's completion witness.
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    saved = tmp_path / ("saved." + output_format)
    early = None
    try:
        if mode == "sigint":
            wait_for(child, tmp_path / "ready.json")
            assert json.loads((tmp_path / "ready.json").read_text())["pid"] == child.pid
            assert not (tmp_path / "worker_done.json").exists()
            child.send_signal(signal.SIGINT)
            wait_for(child, tmp_path / "coordinator_done.json")
            assert not (tmp_path / "worker_done.json").exists()
            early = saved.read_bytes()
        else:
            child.communicate(timeout=12)
        raw = early if early is not None else saved.read_bytes()
        assert raw and b"\x1b" not in raw and b"object at" not in raw
        assert b"_qdrant_completed_discovery_context" not in raw
        if output_format == "json":
            records = [json.loads(line) for line in raw.decode().splitlines() if line.strip()]
            record = next(row for row in records if row.get("host") == "127.0.0.1")
            assert record["is_qdrant"] is True and record["provided_credentials_ok"] is True
            if catalogue:
                assert record["collections_count"] == len(record["collections"]) == 20_000
                assert record["collections"][0] == "qa-selected"
                assert record["collections"][-1] == "qa-owned-19999-configuration"
            report = record["content_discovery"]
            assert [f["value"] for f in report["findings"]] == [URI]
            assert report["findings"][0]["object_path"] == "$.collection.qa-selected.info.config.metadata.dsn"
            source = next(row for row in report["sources"] if row["id"] == "qdrant.collection_info")
            assert source["requested"] == 1 and source["read"] == int(mode == "normal")
            assert source["complete"] is (mode == "normal")
            if mode == "sigint":
                assert record["cancelled"] is True and report["status"] == "partial"
        else:
            lines = raw.decode().splitlines()
            findings = [line for line in lines if " Value=" in line]
            assert len(findings) == 1 and URI in findings[0]
            assert "$.collection.qa-selected.info.config.metadata.dsn" in findings[0]
            if mode == "sigint":
                assert any("Discover Secrets (status:partial)" in line for line in lines)
            if catalogue:
                details = [line.split("\t", 3)[-1].strip() for line in lines]
                assert details.count("qa-selected") == 1
                assert details.count("qa-owned-19999-configuration") == 1
    finally:
        (tmp_path / "release").touch()
        try:
            stdout, stderr = child.communicate(timeout=6)
        except subprocess.TimeoutExpired:
            child.kill()
            stdout, stderr = child.communicate(timeout=2)
            pytest.fail(f"owned Qdrant child did not finish after release\n{stdout}\n{stderr}")
        evidence = os.environ.get("QDRANT_INFO_CANCEL_EVIDENCE_DIR")
        if evidence:
            destination = Path(evidence) / f"{mode}-{output_format}"
            shutil.copytree(tmp_path, destination, dirs_exist_ok=True)
            (destination / "stdout.txt").write_text(stdout)
            (destination / "stderr.txt").write_text(stderr)
    assert child.returncode == (130 if mode == "sigint" else 0), (stdout, stderr)
    final = json.loads((tmp_path / "final.json").read_text())
    assert final["worker_done"] is True and final["closes"] == [1]
    assert final["active_ledgers"] == final["completed_ledgers"] == 0
    if mode == "sigint":
        assert saved.read_bytes() == early
        trace = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
        done = next(i for i, row in enumerate(trace) if row["event"] == "coordinator_done")
        assert not [row for row in trace[done + 1 :] if row["event"] == "rpc"]
