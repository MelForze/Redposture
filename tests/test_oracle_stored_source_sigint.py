"""Actual host_stage checkpoint survives SIGINT before a metadata worker exits."""

from __future__ import annotations

import hashlib
import json
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "redposture.py").is_file())
CHILD = Path(__file__).parent / "fixtures" / "oracle_stored_source_sigint_child.py"
SECRET = "owned-oracle-stored'password\\42"


def wait(child, path):
    deadline = time.monotonic() + 8
    while not path.exists() and time.monotonic() < deadline:
        if child.poll() is not None:
            stdout, stderr = child.communicate()
            pytest.fail(f"owned child exited early {child.returncode}: {stdout} {stderr}")
        time.sleep(0.005)
    assert path.exists(), path


@pytest.mark.parametrize("fmt", ["txt", "json"])
@pytest.mark.parametrize("mode", ["sigint", "normal"])
def test_actual_host_stage_retains_complete_source_and_seals_cancelled_worker(tmp_path, fmt, mode):
    child = subprocess.Popen(
        [sys.executable, str(CHILD), str(tmp_path), mode, fmt],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    early = None
    saved = tmp_path / ("saved." + fmt)
    try:
        if mode == "sigint":
            wait(child, tmp_path / "ready.json")
            ready = json.loads((tmp_path / "ready.json").read_text())
            witness = json.loads((tmp_path / "finding_committed.json").read_text())
            assert ready["pid"] == witness["pid"] == child.pid
            assert ready["committed_sha256"] == witness["sha256"] == hashlib.sha256(SECRET.encode()).hexdigest()
            assert witness["registry_lookup_committed"] is True
            child.send_signal(signal.SIGINT)
            wait(child, tmp_path / "coordinator_done.json")
            assert not (tmp_path / "worker_done.json").exists()
            early = saved.read_bytes()
        else:
            child.communicate(timeout=8)
        wire = early if early is not None else saved.read_bytes()
        assert b"SYS.ALL_SOURCE" in wire and b"MAIN" in wire and b"\x1b" not in wire
        if fmt == "json":
            assert b"_oracle_completed_discovery_context" not in wire
            rows = [json.loads(line) for line in wire.decode().splitlines() if line.strip()]
            record = next(row for row in rows if row.get("host") == "qa.invalid")
            assert record["is_oracle"] is True and record["status"] == "valid_credentials"
            assert record["effective_username"] == record["provided_username"] == "system"
            assert record["connect_service"] == "FREEPDB1" and record["transport_mode"] == "tcp"
            report = record["content_discovery"]
            assert {row["value"] for row in report["findings"]} == {SECRET}
            source = next(row for row in report["sources"] if row["id"] == "oracle.stored_program_sources")
            assert source["read"] == 1 and source["complete"] is True
            pending = next(row for row in report["sources"] if row["id"] == "oracle.scheduler_job_definitions")
            assert pending["read"] == 0 and pending["complete"] is (mode == "normal")
            if mode == "sigint":
                assert record["cancelled"] is True and record["partial"] is True
        else:
            assert json.dumps(SECRET).encode() in wire
    finally:
        (tmp_path / "release").touch()
        try:
            stdout, stderr = child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            stdout, stderr = child.communicate(timeout=2)
            pytest.fail(f"owned child did not terminate: {stdout} {stderr}")
    assert child.returncode == (130 if mode == "sigint" else 0), (stdout, stderr)
    final = json.loads((tmp_path / "final.json").read_text())
    assert final["worker_done"] is True and final["client_closes"] == [1]
    assert final["active_ledgers"] == final["completed_ledgers"] == 0
    if mode == "sigint":
        assert saved.read_bytes() == early
        trace = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
        stop = next(i for i, row in enumerate(trace) if row["event"] == "coordinator_done")
        assert not any(row["event"] == "metadata_select" for row in trace[stop + 1 :])
        assert not any(
            row["event"] == "metadata_select" and row["view"] in {"SYS.ALL_SCHEDULER_JOB_ARGS", "SYS.USER_JOBS"}
            for row in trace
        )
