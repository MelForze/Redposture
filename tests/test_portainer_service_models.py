"""Opt-in decimal 10/100 MB actual-runner value/catalogue and SIGINT models."""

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

from redposture_core.json_stream import JSONScalarStream

ROOT = next(path for path in Path(__file__).resolve().parents if (path / "redposture.py").is_file())
CHILD = Path(__file__).parent / "fixtures" / "portainer_service_specs_child.py"
pytestmark = pytest.mark.skipif(
    os.environ.get("PORTAINER_SERVICE_MODELS") != "1", reason="explicit sequential size-model gate"
)


def wait(child, path):
    deadline = time.monotonic() + 300
    while not path.exists() and time.monotonic() < deadline:
        if child.poll() is not None:
            pytest.fail(f"controlled child exited early {child.returncode}; see stdout/stderr artifacts")
        time.sleep(0.02)
    assert path.exists(), path


def saved_json(path):
    values, places, sources, flags = [], [], {}, {}
    active_hash = hashlib.sha256()
    active_size = 0

    def string(parts, text, final):
        nonlocal active_hash, active_size
        if "findings" in parts and parts[-1] == "value":
            active_hash.update(text.encode())
            active_size += len(text.encode())
            if final:
                values.append((active_hash.hexdigest(), active_size))
                active_hash, active_size = hashlib.sha256(), 0
        elif "sources" in parts and parts[-1] == "id" and final:
            sources[parts[-2]] = {"id": text}
        elif len(parts) >= 3 and parts[-3] == "findings" and parts[-1] == "object_path" and final:
            places.append(hashlib.sha256(text.encode()).hexdigest())

    def primitive(item):
        parts, value = item
        if "sources" in parts and parts[-1] in {"read", "complete", "requested"}:
            sources.setdefault(parts[-2], {})[parts[-1]] = value
        elif parts and parts[-1] in {"cancelled", "partial"}:
            flags[parts[-1]] = value

    parser = JSONScalarStream(string, on_primitive=primitive)
    with path.open("rb") as reader:
        while chunk := reader.read(65_536):
            assert b"\x1b" not in chunk
            parser.feed(chunk)
    parser.finish()
    return values, places, sources, flags


def saved_text(path):
    """Hash the fixture's complete ASCII Value/Place without loading its line."""
    values, places = [], []
    state, pending = "find", b""
    digest, size = hashlib.sha256(), 0
    with path.open("rb") as reader:
        while chunk := reader.read(65_536):
            assert b"\x1b" not in chunk
            pending += chunk
            while True:
                if state == "find":
                    marker = pending.find(b' Value="')
                    if marker < 0:
                        pending = pending[-8:]
                        break
                    pending = pending[marker + len(b' Value="') :]
                    state = "value"
                elif state == "value":
                    marker = pending.find(b'" Place=')
                    if marker < 0:
                        take = max(0, len(pending) - 8)
                        digest.update(pending[:take])
                        size += take
                        pending = pending[take:]
                        break
                    digest.update(pending[:marker])
                    size += marker
                    values.append((digest.hexdigest(), size))
                    digest, size = hashlib.sha256(), 0
                    pending = pending[marker + len(b'" Place=') :]
                    state = "place"
                else:
                    end = pending.find(b"\n")
                    if end < 0:
                        break
                    place = json.loads(pending[:end].decode())
                    places.append(hashlib.sha256(place.encode()).hexdigest())
                    pending = pending[end + 1 :]
                    state = "find"
    assert state == "find", "unfinished saved finding"
    return values, places


@pytest.mark.parametrize("size", [10, 100])
@pytest.mark.parametrize("shape", ["value", "catalogue"])
@pytest.mark.parametrize("fmt", ["txt", "json"])
@pytest.mark.parametrize("mode", ["normal", "sigint"])
def test_actual_runner_full_values_catalogue_and_cancelled_output(tmp_path, size, shape, fmt, mode):
    output = tmp_path / "stdout.txt"
    errors = tmp_path / "stderr.txt"
    child = None
    early_sha = None
    saved = tmp_path / ("saved." + fmt)
    with output.open("w") as stdout, errors.open("w") as stderr:
        child = subprocess.Popen(
            [sys.executable, str(CHILD), str(tmp_path), mode, fmt, shape, str(size)],
            cwd=ROOT,
            stdout=stdout,
            stderr=stderr,
        )
        try:
            wait(child, tmp_path / "ready.json")
            ready = json.loads((tmp_path / "ready.json").read_text())
            witness = json.loads((tmp_path / "finding_committed.json").read_text())
            assert ready["pid"] == witness["pid"] == child.pid
            assert ready["committed_sha256"] == witness["sha256"] and witness["registry_lookup_committed"]
            assert ready["requested_decimal_bytes"] == size * 1_000_000
            assert (ready["value_bytes"] if shape == "value" else ready["complete_response_bytes"]) == size * 1_000_000
            if mode == "sigint":
                child.send_signal(signal.SIGINT)
                wait(child, tmp_path / "coordinator_done.json")
                assert not (tmp_path / "worker_done.json").exists()
                with saved.open("rb") as reader:
                    early_sha = hashlib.file_digest(reader, "sha256").hexdigest()
            else:
                child.wait(timeout=300)
            if fmt == "json":
                values, places, sources, flags = saved_json(saved)
                assert values == [(witness["sha256"], witness["bytes"])]
                assert places == [witness["place_sha256"]]
                source = next(row for row in sources.values() if row["id"] == "portainer.swarm_service_specs")
                assert source["read"] == ready["rows"] and source["complete"] is (mode == "normal")
                if mode == "sigint":
                    assert flags["cancelled"] is True and flags["partial"] is True
            else:
                values, places = saved_text(saved)
                assert values == [(witness["sha256"], witness["bytes"])]
                assert places == [witness["place_sha256"]]
            with saved.open("rb") as reader:
                saved_digest = hashlib.file_digest(reader, "sha256").hexdigest()
            (tmp_path / "saved-receipt.json").write_text(
                json.dumps(
                    {
                        "value_sha256": values[0][0],
                        "value_bytes": values[0][1],
                        "place_sha256": places[0],
                        "saved_sha256": saved_digest,
                        "requested_decimal_bytes": size * 1_000_000,
                    },
                    indent=2,
                )
                + "\n"
            )
        finally:
            (tmp_path / "release").touch()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)
                pytest.fail("controlled Portainer model child did not stop")
    assert child.returncode == (130 if mode == "sigint" else 0), errors.read_text()
    final = json.loads((tmp_path / "final.json").read_text())
    assert final["worker_done"] and not final["active_ledgers"] and not final["completed_ledgers"]
    assert all(count == 1 for count in final["pool_closes"])
    assert final["first_registry_commit_seconds"] is not None and final["wall_seconds"] > 0
    assert final["max_rss_bytes"] >= final["baseline"]["rss_bytes"]
    assert final["after"]["fd_count"] <= final["baseline"]["fd_count"] + 2
    assert not final["new_temporary_paths"]
    assert final["source_sha256"] and final["requested_decimal_bytes"] == size * 1_000_000
    if fmt == "txt":
        assert final["first_output_ack_seconds"] is not None
    if early_sha:
        with saved.open("rb") as reader:
            assert hashlib.file_digest(reader, "sha256").hexdigest() == early_sha
        trace = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
        stopped = next(index for index, row in enumerate(trace) if row["event"] == "coordinator_done")
        assert not any(row["event"] == "rpc" for row in trace[stopped + 1 :])
    evidence = os.environ.get("PORTAINER_SERVICE_EVIDENCE_DIR")
    if evidence:
        destination = Path(evidence) / f"{mode}-{fmt}-{shape}-{size}"
        shutil.copytree(tmp_path, destination, dirs_exist_ok=True)
