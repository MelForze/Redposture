"""Real SIGINT/coordinator cancellation preserves completed Mongo credential proof."""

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
CHILD = ROOT / "tests/fixtures/mongodb_frontier_child.py"


def _wait(child, path):
    deadline = time.monotonic() + 6
    while not path.exists() and time.monotonic() < deadline:
        if child.poll() is not None:
            stdout, stderr = child.communicate()
            pytest.fail(f"child exited before {path.name}: {child.returncode}\n{stdout}\n{stderr}")
        time.sleep(0.005)
    assert path.exists(), path


@pytest.mark.parametrize("output_format", ["txt", "json"])
@pytest.mark.parametrize("scenario", ["data", "metadata", "identity", "normal"])
def test_full_run_completed_frontier_survives_sigint_before_worker_return(tmp_path, scenario, output_format):
    child = subprocess.Popen(
        [sys.executable, str(CHILD), str(tmp_path), scenario, output_format],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    saved = tmp_path / ("saved." + output_format)
    early = b""
    try:
        if scenario != "normal":
            _wait(child, tmp_path / "ready.json")
            child.send_signal(signal.SIGINT)
            _wait(child, tmp_path / "coordinator_done.json")
            assert not (tmp_path / "worker_done.json").exists(), "worker must remain blocked during saved-output check"
            early = saved.read_bytes()
            assert early, "completed credential history must be saved before the SDK worker returns"
            text = early.decode()
            assert "\x1b" not in text and "object at" not in text
            if output_format == "json":
                records = [json.loads(line) for line in text.splitlines() if line.strip()]
                record = next(r for r in records if r.get("host") == "127.0.0.1")
                assert record["is_mongodb"] is True and record["cancelled"] is True and record["partial"] is True
                pairs = {(r["username"], r["password"]): r for r in record["credential_attempts"]}
                assert pairs[("reader", "wrong")]["ok"] is False
                assert record["provided_credentials_ok"] is (None if scenario == "identity" else True)
                assert pairs[("reader", "correct")]["ok"] is (None if scenario == "identity" else True)
                if scenario != "identity":
                    assert record["effective_username"] == "reader"
                    caps = pairs[("reader", "correct")].get("credential_capabilities") or {}
                    assert caps.get("database_count") == (1 if scenario == "data" else None)
                    assert caps.get("collection_count") == (1 if scenario == "data" else None)
                if scenario == "data":
                    assert pairs[("other", "other")]["ok"] is True
                    assert pairs[("other", "other")]["credential_capabilities"]["collection_count"] == 3
            else:
                assert "[-] reader:wrong" in text
                assert "[-] reader:correct" not in text
                if scenario == "identity":
                    assert "[+] reader:correct" not in text and "inconclusive" in text
                else:
                    assert "[+] reader:correct" in text
    finally:
        (tmp_path / "release").touch()
        try:
            stdout, stderr = child.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            stdout, stderr = child.communicate(timeout=2)
            pytest.fail(f"owned child did not stop: {stdout}\n{stderr}")
        evidence = os.environ.get("MONGODB_FRONTIER_EVIDENCE_DIR")
        if evidence:
            destination = Path(evidence) / f"{scenario}-{output_format}"
            shutil.copytree(tmp_path, destination, dirs_exist_ok=True)
            (destination / "stdout.txt").write_text(stdout)
            (destination / "stderr.txt").write_text(stderr)
    assert child.returncode == (0 if scenario == "normal" else 130), (stdout, stderr)
    assert "\x1b" not in stdout + stderr
    final = json.loads((tmp_path / "final.json").read_text())
    assert final["closes"] and all(n == 1 for n in final["closes"])
    assert final["active_ledgers"] == final["completed_ledgers"] == [0]
    if scenario != "normal":
        assert saved.read_bytes() == early, hashlib.sha256(saved.read_bytes()).hexdigest()
        trace = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
        done = next(i for i, row in enumerate(trace) if row["event"] == "coordinator_done")
        assert not [r for r in trace[done + 1 :] if r["event"] in {"open", "rpc"}], trace[done + 1 :]
    elif output_format == "json":
        rows = [json.loads(line) for line in saved.read_text().splitlines()]
        assert len(rows) == 2 and {r["host"] for r in rows} == {"127.0.0.1", "127.0.0.2"}
        assert all([a["ok"] for a in r["credential_attempts"]] == [False, True, True] for r in rows)
    else:
        text = saved.read_text()
        assert text.count("[+] reader:correct") == text.count("[+] other:other") == 2
