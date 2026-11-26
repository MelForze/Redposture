"""Real coordinator SIGINT retains the closed full value before worker return."""

from __future__ import annotations

import hashlib
import json
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CHILD = ROOT / "tests/fixtures/jenkins_agent_cancel_child.py"
SIZE = 1_200_000
VALUE = "postgres://qa:" + "q" * (SIZE - len("postgres://qa:@db.invalid/qa")) + "@db.invalid/qa"
TOKEN = "glpat-abcdefghijklmnopqrstuv"


def wait(child, path):
    deadline = time.monotonic() + 25
    while not path.exists() and time.monotonic() < deadline:
        if child.poll() is not None:
            _, error = child.communicate()
            pytest.fail(f"Jenkins child exited before {path.name}: {child.returncode}\n{error}")
        time.sleep(0.005)
    assert path.exists(), path


@pytest.mark.parametrize("mode", ["normal", "sigint"])
@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_closed_full_value_survives_command_cancellation(tmp_path, mode, fmt):
    child = subprocess.Popen(
        [sys.executable, str(CHILD), str(tmp_path), mode, fmt],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    saved = tmp_path / ("saved." + fmt)
    early = None
    try:
        if mode == "sigint":
            wait(child, tmp_path / "ready.json")
            assert json.loads((tmp_path / "ready.json").read_text())["pid"] == child.pid
            witness = json.loads((tmp_path / "finding_committed.json").read_text())
            assert witness["sha256"] == hashlib.sha256(VALUE.encode()).hexdigest()
            child.send_signal(signal.SIGINT)
            wait(child, tmp_path / "coordinator_done.json")
            assert not (tmp_path / "worker_done.json").exists()
            early = saved.read_bytes()
        else:
            child.communicate(timeout=25)
        raw = early if early is not None else saved.read_bytes()
        assert raw and b"\x1b" not in raw and b"object at" not in raw
        assert b"_jenkins_completed_discovery_context" not in raw
        if fmt == "json":
            record = json.loads(raw.decode().splitlines()[0])
            assert record["is_jenkins"] is True and record["provided_credentials_ok"] is True
            report = record["content_discovery"]
            values = [f["value"] for f in report["findings"]]
            assert len(values) == len(set(values)) == (3 if mode == "normal" else 2)
            assert VALUE in values and TOKEN in values
            assert ("pending-finished!42" in values) is (mode == "normal")
            agent = next(r for r in report["sources"] if r["id"] == "jenkins.agent_configs")
            assert agent["requested"] == 1 and agent["read"] == int(mode == "normal")
            assert agent["complete"] is (mode == "normal")
            assert report["status"] == ("complete" if mode == "normal" else "partial")
        else:
            findings = [line for line in raw.decode().splitlines() if " Value=" in line]
            assert len(findings) == (3 if mode == "normal" else 2)
            assert sum(VALUE in line for line in findings) == sum(TOKEN in line for line in findings) == 1
            assert any(
                "Discover Secrets (status:" + ("complete" if mode == "normal" else "partial") in line
                for line in raw.decode().splitlines()
            )
    finally:
        (tmp_path / "release").touch()
        try:
            _, error = child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            _, error = child.communicate(timeout=2)
            pytest.fail("owned Jenkins child did not finish: " + error)
    assert child.returncode == (130 if mode == "sigint" else 0), error
    final = json.loads((tmp_path / "final.json").read_text())
    assert final["worker_done"] is True and final["closes"] == [1]
    assert final["active_ledgers"] == final["completed_ledgers"] == 0
    if mode == "sigint":
        assert saved.read_bytes() == early
        trace = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
        done = next(i for i, row in enumerate(trace) if row["event"] == "coordinator_done")
        assert not [r for r in trace[done + 1 :] if r["event"] == "rpc"]
