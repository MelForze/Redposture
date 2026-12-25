"""Offline resource ledger fuzz cases; enabled by REDPOSTURE_INPUT_FUZZ=1."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline QA resource cases", allow_module_level=True)

from scripts import qa_owned_images, qa_port_conflicts  # noqa: E402
from scripts.qa_owned_volumes import VolumeLedger  # noqa: E402
from tests.test_qa_owned_volumes import Docker  # noqa: E402


def test_generic_ownership_label_cannot_prove_this_run(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def run(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append(command)
        if command[1:3] == ["image", "inspect"]:
            payload = [{"Id": "sha256:owned", "Config": {"Labels": {"org.redposture.qa-owned": "true"}}}]
            return subprocess.CompletedProcess(command, 0, json.dumps(payload), "")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(qa_owned_images.subprocess, "run", run)
    errors = qa_owned_images.remove_images(["qa:latest"])
    assert errors == []
    assert len(calls) == 1
    assert not any(command[:3] == ["docker", "image", "rm"] for command in calls)


@pytest.mark.parametrize("message", ["Cannot connect to the Docker daemon", "Proxy error: no such image service"])
def test_snapshot_daemon_error_is_not_treated_as_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, message: str
) -> None:
    snapshot = tmp_path / "images.json"
    monkeypatch.setattr(
        qa_owned_images.subprocess,
        "run",
        lambda command, **_kwargs: subprocess.CompletedProcess(command, 1, "", message),
    )
    monkeypatch.setattr(sys, "argv", ["qa_owned_images.py", "snapshot-refs", str(snapshot), "new:2"])

    with pytest.raises(RuntimeError, match="cannot inspect image"):
        qa_owned_images.main()
    assert not snapshot.exists()


@pytest.mark.parametrize(
    "inspect_ids", [["a" * 64], ["a" * 64, "a" * 64], ["a" * 64, "c" * 64]], ids=["omitted", "duplicate", "foreign"]
)
def test_incoherent_container_snapshot_never_confirms_free_ports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], inspect_ids: list[str]
) -> None:
    ports = tmp_path / "ports.txt"
    ports.write_text("5432\n", encoding="utf-8")
    snapshot = tmp_path / "snapshot.json"
    inspect_output = json.dumps([{"Id": value, "NetworkSettings": {"Ports": {}}} for value in inspect_ids])

    responses = iter(
        [
            subprocess.CompletedProcess(["docker", "ps", "-q"], 0, "a" * 12 + "\n" + "b" * 12, ""),
            subprocess.CompletedProcess(["docker", "inspect"], 0, inspect_output, ""),
        ]
    )
    monkeypatch.setattr(qa_port_conflicts.subprocess, "run", lambda *_args, **_kwargs: next(responses))

    assert qa_port_conflicts.main(["--ports-file", str(ports), "--snapshot", str(snapshot)]) == 2
    captured = capsys.readouterr()
    assert "inconsistent" in captured.err and "host ports checked" not in captured.out
    assert not snapshot.exists()


def test_volume_replaced_during_in_use_check_stays_untouched(tmp_path: Path) -> None:
    class ReplacedVolumeDocker(Docker):
        def __call__(self, *args: str) -> str:
            if args == ("ps", "-aq", "--filter", "volume=replaced"):
                self.volumes["replaced"]["CreatedAt"] = "replacement"
            return super().__call__(*args)

    docker = ReplacedVolumeDocker()
    ledger = VolumeLedger(tmp_path / "volumes.json", "com.docker.compose.project", "qa", docker)
    ledger.begin()
    docker.add("replaced")
    ledger.capture()
    docker.containers = []

    with pytest.raises(RuntimeError, match="identity changed"):
        ledger.cleanup()
    assert not docker.removed
    assert docker.volumes["replaced"]["CreatedAt"] == "replacement"


def test_volume_with_incomplete_identity_is_not_removed(tmp_path: Path) -> None:
    docker = Docker()
    ledger = VolumeLedger(tmp_path / "volumes.json", "com.docker.compose.project", "qa", docker)
    ledger.begin()
    docker.add("incomplete")
    del docker.volumes["incomplete"]["Mountpoint"]
    ledger.capture()
    docker.containers = []

    with pytest.raises(RuntimeError, match="identity unavailable"):
        ledger.cleanup()
    assert docker.removed == []


@pytest.mark.parametrize("failure", [RuntimeError, KeyboardInterrupt])
def test_volume_cleanup_journals_partial_success_and_retries_only_remaining_resources(
    tmp_path: Path, failure: type[BaseException]
) -> None:
    class FailingDocker(Docker):
        fail_second = True

        def __call__(self, *args: str) -> str:
            if self.fail_second and args == ("volume", "rm", "second"):
                raise failure("synthetic remove failure")
            return super().__call__(*args)

    docker = FailingDocker()
    ledger = VolumeLedger(tmp_path / "volumes.json", "com.docker.compose.project", "qa", docker)
    ledger.begin()
    docker.add("first")
    docker.add("second")
    ledger.capture()
    docker.containers = []

    with pytest.raises(failure, match="synthetic remove failure"):
        ledger.cleanup()
    state = json.loads(ledger.path.read_text())
    assert state["cleanup"]["first"]["status"] == "removed"
    assert state["cleanup"]["second"]["status"] == "error"
    assert "synthetic remove failure" in state["cleanup_errors"][0]
    assert docker.removed == ["first"]

    docker.fail_second = False
    reloaded = VolumeLedger(ledger.path, "com.docker.compose.project", "qa", docker)
    reloaded.cleanup()
    state = json.loads(ledger.path.read_text())
    assert state["cleanup"] == {"first": {"status": "removed"}, "second": {"status": "removed"}}
    assert not state["cleanup_errors"]
    assert docker.removed == ["first", "second"]
