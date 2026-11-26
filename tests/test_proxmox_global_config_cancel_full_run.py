"""Prepared actual command-runner cancellation RED, without a PVE checkpoint fix."""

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
CHILD = ROOT / "tests/fixtures/proxmox_global_config_cancel_child.py"
ORDINARY = "qa-pve-ordinary-completed-password"
GLOBAL = "qa-pve-global-closed-password"
HASHES = {hashlib.sha256(value.encode()).hexdigest() for value in (ORDINARY, GLOBAL)}


def wait_for(child, path):
    deadline = time.monotonic() + 10
    while not path.exists() and time.monotonic() < deadline:
        if child.poll() is not None:
            stdout, stderr = child.communicate()
            pytest.fail(f"owned PVE child exited before {path.name}: {child.returncode}\n{stdout}\n{stderr}")
        time.sleep(0.005)
    assert path.exists(), path


@pytest.mark.parametrize("mode", ["normal", "sigint"])
@pytest.mark.parametrize("output_format", ["txt", "json"])
def test_completed_node_and_global_rows_survive_saved_output_before_worker_return(tmp_path, mode, output_format):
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
            trace = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
            committed = [row for row in trace if row["event"] == "committed_finding"]
            assert HASHES <= {row["sha256"] for row in committed}
            assert any(row["endpoint"] == "/storage" and row["path"] == "$[0].password" for row in committed)
            assert not (tmp_path / "worker_done.json").exists()
            child.send_signal(signal.SIGINT)
            wait_for(child, tmp_path / "coordinator_done.json")
            assert not (tmp_path / "worker_done.json").exists()
            early = saved.read_bytes()
        else:
            child.communicate(timeout=12)
        raw = early if early is not None else saved.read_bytes()
        assert raw and b"\x1b" not in raw and b"object at" not in raw
        assert b"uncommitted-open-candidate" not in raw if mode == "sigint" else True
        if output_format == "json":
            records = [json.loads(line) for line in raw.decode().splitlines() if line.strip()]
            record = next(row for row in records if row.get("host") == "127.0.0.1")
            assert record["is_proxmox"] is True and record["status"] == "token_ok"
            assert record["auth_method"] == "pveapitoken" and record["auth_username"] == "reader@pve"
            assert record["cap_read"] is True and record["cap_modify"] is False
            assert b"_proxmox_completed_discovery_context" not in raw
            assert HASHES <= {hashlib.sha256(row["sample"].encode()).hexdigest() for row in record["findings"]}
            if mode == "sigint":
                assert record["partial"] is True and record["cancelled"] is True
                source = next(row for row in record["discover_sources"] if row["id"] == "proxmox.global_storage_config")
                assert source["requested"] == 1 and source["read"] == 0 and source["complete"] is False
        else:
            values = {}
            for line in raw.decode().splitlines():
                if " Value=" in line:
                    value, _end = json.JSONDecoder().raw_decode(line.split(" Value=", 1)[1])
                    place, _end = json.JSONDecoder().raw_decode(line.split(" Place=", 1)[1])
                    values[value] = place
            assert values[ORDINARY] == "/nodes/own/qemu/100/config$.password"
            assert values[GLOBAL] == "/storage$[0].password"
    finally:
        (tmp_path / "release").touch()
        try:
            stdout, stderr = child.communicate(timeout=6)
        except subprocess.TimeoutExpired:
            child.kill()
            stdout, stderr = child.communicate(timeout=2)
            pytest.fail(f"owned PVE child did not finish after release\n{stdout}\n{stderr}")
        evidence = os.environ.get("PROXMOX_GLOBAL_CONFIG_CANCEL_EVIDENCE_DIR")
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
        done = next(index for index, row in enumerate(trace) if row["event"] == "coordinator_done")
        assert not [row for row in trace[done + 1 :] if row["event"] in {"rpc", "guest_data"}]
