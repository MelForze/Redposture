"""Mocked public audit boundaries: no Docker or remote execution."""

from __future__ import annotations

import io
import json
from typing import Any

import pytest

from redposture_core.clients.docker_engine import (
    DockerEngineClient,
    DockerEngineConnectionError,
    DockerEngineHTTPError,
    DockerHTTPResponse,
)
from redposture_core.console import Console
from redposture_core.modules.docker import actions

VERSION = {"Version": "27.5.1", "ApiVersion": "1.47", "Os": "linux"}


@pytest.mark.parametrize("payload", [b"null", b"[]", b'{"foreign":"not-engine-info"}', b"{"])
def test_bad_system_info_preserves_completed_public_inventory(monkeypatch, payload):
    calls: list[tuple[str, str]] = []

    def request(self, method, path, **kwargs):
        calls.append((method, path))
        bodies = {
            "/info": payload,
            "/networks": b'[{"Id":"own-network","Name":"qa-bridge"}]',
            "/system/df?verbose=1": b'{"LayersSize":0,"Images":[],"Containers":[],"Volumes":[]}',
        }
        return DockerHTTPResponse(200, "OK", {}, bodies[path])

    monkeypatch.setattr(DockerEngineClient, "request", request)
    client = DockerEngineClient("qa.invalid", 2375)
    monkeypatch.setattr(actions, "_probe_docker", lambda *_a, **_k: (client, VERSION, "plaintext", None, False))
    record = actions._audit_docker_host("qa.invalid", 2375, 1, 0, show_networks=True, show_system=True)
    public = json.loads(actions._format_record(record, "json"))
    assert public["is_docker"] is True and public["auth_required"] is False
    assert public["networks"] == [{"Id": "own-network", "Name": "qa-bridge"}]
    assert public["capabilities"]["can_list_networks"] is True
    assert public["capabilities"]["can_read_disk_usage"] is True
    assert public["capabilities"]["can_read_system_info"] is None
    assert public["partial"] is True and public["data_complete"] is False
    assert "invalid /info response" in public["system"]["info_error"]
    assert public["partial_errors"]["system_info"] == public["system"]["info_error"]
    assert calls == [("GET", "/networks"), ("GET", "/info"), ("GET", "/system/df?verbose=1")]


@pytest.mark.parametrize(
    ("case", "expected_capability", "expected_outcome", "expected_calls"),
    [
        ("target_missing", None, False, ["containers"]),
        ("list_denied", None, None, ["containers"]),
        ("list_unavailable", None, None, ["containers"]),
        ("exec_denied_401", False, False, ["containers", "exec"]),
        ("exec_denied_403", False, False, ["containers", "exec"]),
        ("exec_lost_ack", None, None, ["containers", "exec"]),
        ("exec_nonzero", True, False, ["containers", "exec"]),
    ],
)
def test_exec_capability_is_not_list_access_or_command_outcome(
    monkeypatch, case, expected_capability, expected_outcome, expected_calls
):
    calls: list[str] = []
    sentinel = "fixture response lost after exec start; full-candidate-tail"

    class Client:
        closes = 0

        def containers(self) -> list[dict[str, Any]]:
            calls.append("containers")
            if case == "list_denied":
                raise DockerEngineHTTPError(403, "container list access denied")
            if case == "list_unavailable":
                raise DockerEngineConnectionError("container list response unavailable")
            return [] if case == "target_missing" else [{"Id": "own-container", "Names": ["/qa"]}]

        def exec_command(self, container_id, command):
            assert container_id == "own-container" and command == "fixed-mocked-command"
            calls.append("exec")
            if case.startswith("exec_denied_"):
                raise DockerEngineHTTPError(int(case.rsplit("_", 1)[1]), "exec endpoint denied")
            if case == "exec_lost_ack":
                raise DockerEngineConnectionError(sentinel)
            return {"exec_id": "own-exec", "stdout": "completed", "stderr": "", "exit_code": 7, "running": False}

        def close(self):
            self.closes += 1

    client = Client()
    monkeypatch.setattr(actions, "_probe_docker", lambda *_a, **_k: (client, VERSION, "plaintext", None, False))
    record = actions._audit_docker_host(
        "qa.invalid", 2375, 1, 0, container_selector="qa", exec_cmd="fixed-mocked-command"
    )
    public = json.loads(actions._format_record(record, "json"))
    assert public["is_docker"] is True and public["auth_required"] is False
    assert public["capabilities"]["can_exec"] is expected_capability
    assert public["exec_result"]["ok"] is expected_outcome
    assert calls == expected_calls  # A lost ACK never causes a replay or additional discovery.
    assert client.closes == 1
    if case == "exec_lost_ack":
        assert public["exec_result"]["error"] == sentinel
        assert public["partial_errors"]["exec"] == sentinel
    if case == "exec_nonzero":
        assert public["exec_result"]["exit_code"] == 7
        assert public["exec_result"]["stdout"] == "completed"


def test_unknown_exec_output_uses_airflow_unknown_palette():
    from redposture_core.modules.airflow.render import _render_colored_airflow_line

    class Recorder:
        def __init__(self):
            self.calls = []

        def _paint(self, text, color, stream):
            self.calls.append((text, color))
            return text

        def plain(self, *args, **kwargs):
            pass

    docker, airflow = Recorder(), Recorder()
    record = {"host": "qa.invalid", "port": 2375, "exec_result": {"ok": None, "error": "lost ACK"}}
    heading, unknown = actions._format_exec_lines(record, "txt")
    assert actions._render_colored_docker_line(docker, heading)
    assert actions._render_colored_docker_line(docker, unknown)
    assert _render_colored_airflow_line(airflow, "AIRFLOW\tqa.invalid\t8080\t [*] (status:unavailable)")
    assert ("Exec Result", "white") in docker.calls
    assert ("exec result unknown", "orange") in docker.calls
    assert ("status:unavailable", "orange") in airflow.calls


def test_unknown_exec_plain_console_and_json_have_no_ansi(monkeypatch):
    record = {"host": "qa.invalid", "port": 2375, "exec_result": {"ok": None, "error": "lost ACK full tail"}}
    output = io.StringIO()
    monkeypatch.setattr("sys.stdout", output)
    lines = actions._format_exec_lines(record, "txt")
    for line in lines:
        assert actions._render_colored_docker_line(Console(no_color=True), line)
    saved_json = actions._format_exec_lines(record, "json")[0]
    assert "\x1b" not in output.getvalue() + "\n".join(lines) + saved_json
    assert json.loads(saved_json)["exec_result"] == record["exec_result"]
