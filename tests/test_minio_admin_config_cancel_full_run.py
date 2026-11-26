"""Actual MinIO coordinator cancellation preserves completed config rows."""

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

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "redposture.py").is_file())
CHILD = Path(__file__).parent / "fixtures" / "minio_admin_config_sigint_child.py"
SECRET = "owned-minio-configuration!42"
EXPECTED_PLACE = "/proxy/minio/admin/v3/config#plaintext:L1"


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
def test_actual_sigint_keeps_completed_config_before_blocked_worker_returns(tmp_path, fmt, mode):
    child = subprocess.Popen(
        [sys.executable, str(CHILD), str(tmp_path), mode, fmt],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    saved = tmp_path / ("saved." + fmt)
    early = None
    try:
        if mode == "sigint":
            wait(child, tmp_path / "ready.json")
            ready = json.loads((tmp_path / "ready.json").read_text())
            witness = json.loads((tmp_path / "finding_committed.json").read_text())
            assert ready["pid"] == witness["pid"] == child.pid
            assert ready["committed_sha256"] == witness["sha256"] == hashlib.sha256(SECRET.encode()).hexdigest()
            assert witness["value_bytes"] == len(SECRET.encode())
            assert witness["registry_lookup_committed"] is True and witness["place"] == EXPECTED_PLACE
            assert len(witness["locations"]) == 1 and witness["locations"][0]["place"] == EXPECTED_PLACE
            before = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
            assert any(row["event"] == "completed_conf_row" and row["index"] == 0 for row in before)
            child.send_signal(signal.SIGINT)
            wait(child, tmp_path / "coordinator_done.json")
            assert not (tmp_path / "worker_done.json").exists()
            early = saved.read_bytes()
        else:
            child.communicate(timeout=8)
        raw = early if early is not None else saved.read_bytes()
        assert SECRET.encode() in raw and b"\x1b" not in raw
        witness = json.loads((tmp_path / "finding_committed.json").read_text())
        assert witness["pid"] == child.pid and witness["registry_lookup_committed"] is True
        assert witness["value_bytes"] == len(SECRET.encode())
        assert witness["sha256"] == hashlib.sha256(SECRET.encode()).hexdigest()
        assert witness["place"] == EXPECTED_PLACE
        assert len(witness["locations"]) == 1 and witness["locations"][0]["place"] == EXPECTED_PLACE
        if fmt == "json":
            assert b"_minio_completed_discovery_context" not in raw
            rows = [json.loads(line) for line in raw.decode().splitlines() if line.strip()]
            record = next(row for row in rows if row.get("host") == "qa.invalid")
            assert record["is_minio"] is True and record["auth_required"] is True
            assert record["provided_credentials_ok"] is True
            assert record["api_endpoint"] == "https://qa.invalid:9000/proxy"
            assert {row["value"] for row in record["secret_findings"]} == {SECRET}
            for finding in record["secret_findings"]:
                assert hashlib.sha256(finding["value"].encode()).hexdigest() == witness["sha256"]
                assert finding["place"] == EXPECTED_PLACE
                assert len(finding["locations"]) == 1 and finding["locations"][0]["place"] == EXPECTED_PLACE
            source = next(row for row in record["discover_sources"] if row["id"] == "minio.admin_configuration")
            assert source["read"] == (0 if mode == "sigint" else 1)
            assert source["complete"] is (mode == "normal")
            if mode == "sigint":
                assert record["cancelled"] is True and record["partial"] is True
        else:
            marker = b" Value=" + json.dumps(SECRET).encode() + b" Place=" + json.dumps(EXPECTED_PLACE).encode()
            assert marker in raw
            assert (
                b"Discover Secrets (status:partial)" if mode == "sigint" else b"Discover Secrets (status:complete)"
            ) in raw
    finally:
        (tmp_path / "release").touch()
        timed_out = False
        try:
            stdout, stderr = child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            stdout, stderr = child.communicate(timeout=2)
            timed_out = True
        evidence = Path(
            os.environ.get(
                "MINIO_ADMIN_SIGINT_EVIDENCE_DIR", str(tmp_path.parent / "minio-admin-config-sigint-evidence")
            )
        ) / (mode + "-" + fmt)
        shutil.copytree(tmp_path, evidence, dirs_exist_ok=True)
        (evidence / "stdout.txt").write_text(stdout)
        (evidence / "stderr.txt").write_text(stderr)
        if timed_out:
            pytest.fail(f"owned child did not terminate: {stdout} {stderr}")
    assert child.returncode == (130 if mode == "sigint" else 0)
    final = json.loads((tmp_path / "final.json").read_text())
    assert final["worker_done"] is True and (tmp_path / "worker_done.json").is_file()
    assert final["pool_closes"] == 1 and final["active_ledgers"] == final["completed_ledgers"] == 0
    auth_trace = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
    assert any(row["event"] == "signature_check" and row["valid"] is True for row in auth_trace)
    assert any(row["event"] == "signature_check" and row["valid"] is False for row in auth_trace)
    if mode == "sigint":
        assert saved.read_bytes() == early, "late worker return must not mutate saved output"
        trace = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
        stop = next(index for index, row in enumerate(trace) if row["event"] == "coordinator_done")
        assert not any(row["event"] == "rpc" for row in trace[stop + 1 :])
