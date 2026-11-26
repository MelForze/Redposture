"""Service specs through the actual Portainer command and HTTP transport."""

from __future__ import annotations

import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from redposture_core.cli import main
from redposture_core.discovery_rendering import discovery_color_spans

SECRET = "qa-native-shaped-service-only!42"


@contextmanager
def service_server(*, services_status=200, standalone=False, redirect=None):
    calls = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def send(self, status, value):
            body = value.encode() if isinstance(value, str) else json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path = urlsplit(self.path).path.removeprefix("/tenant")
            calls.append((self.command, self.path, dict(self.headers)))
            if not self.path.startswith("/tenant/"):
                return self.send(404, {})
            if path == "/api/system/status":
                return self.send(200, {"Version": "2.39.7", "InstanceID": "qa-service-spec-http"})
            if path == "/":
                return self.send(200, "<title>Portainer</title>")
            token = self.headers.get("X-API-Key")
            if path == "/api/users/me":
                return (
                    self.send(200, {"Id": 1 if token == "ptr_allowed" else 2, "Username": "qa", "Role": 1})
                    if token in {"ptr_allowed", "ptr_denied"}
                    else self.send(401, {})
                )
            if token not in {"ptr_allowed", "ptr_denied"}:
                return self.send(401, {})
            if path == "/api/endpoints":
                return self.send(
                    200, [{"Id": 2, "Name": "selected", "Type": 1}, {"Id": 3, "Name": "unselected", "Type": 1}]
                )
            if path == "/api/stacks":
                return self.send(200, [])
            if path.endswith("/docker/services"):
                if redirect:
                    self.send_response(302)
                    self.send_header("Location", redirect)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                status = 403 if token == "ptr_denied" else services_status
                return self.send(
                    status,
                    [
                        {
                            "ID": "qa-returned-service",
                            "Spec": {"TaskTemplate": {"ContainerSpec": {"Env": ["PASSWORD=" + SECRET]}}},
                        }
                    ],
                )
            if path.endswith("/docker/info"):
                return self.send(
                    200,
                    {
                        "ServerVersion": "27.5.1",
                        "Containers": 0,
                        "Images": 0,
                        "Swarm": {"LocalNodeState": "inactive" if standalone else "active"},
                    },
                )
            if path.endswith("/docker/system/df"):
                return self.send(200, {"LayersSize": 0, "Containers": [], "Images": [], "Volumes": []})
            if path.endswith("/docker/volumes"):
                return self.send(200, {"Volumes": []})
            if "/docker/" in path:
                return self.send(200, [])
            return self.send(404, {})

        def do_POST(self):
            calls.append((self.command, self.path, dict(self.headers)))
            raise AssertionError("The empty-container service fixture must never run an active operation")

        do_PUT = do_DELETE = do_PATCH = do_POST

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield f"http://localhost:{server.server_port}/tenant", calls
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_actual_command_saves_exact_service_value_and_location_without_ansi(tmp_path, fmt, capsys):
    saved = tmp_path / ("saved." + fmt)
    with service_server() as (base, calls):
        code = main(
            [
                "portainer",
                "-t",
                base,
                "--token",
                "ptr_allowed",
                "--endpoint",
                "selected",
                "--discover",
                "--no-color",
                "--workers",
                "1",
                "--timeout",
                "2",
                "-r",
                "0",
                "-f",
                fmt,
                "-o",
                str(saved),
            ]
        )
    assert code == 0
    output = saved.read_text()
    assert SECRET in output and "services[0].Spec.TaskTemplate.ContainerSpec.Env[0]" in output
    assert "\x1b" not in output
    assert all(method == "GET" for method, _path, _headers in calls)
    assert not any("/endpoints/3/docker/" in path for _method, path, _headers in calls)
    service_calls = [(path, headers) for _method, path, headers in calls if urlsplit(path).path.endswith("/services")]
    assert len(service_calls) == 1
    assert {key.lower(): value for key, value in service_calls[0][1].items()}["x-api-key"] == "ptr_allowed"
    if fmt == "json":
        records = [json.loads(line) for line in output.splitlines() if line.strip()]
        report = next(row["content_discovery"] for row in records if "content_discovery" in row)
        source = next(row for row in report["sources"] if row["id"] == "portainer.swarm_service_specs")
        assert source["read"] == 1 and source["complete"] is True
        assert report["findings"][0]["value"] == SECRET
    assert "\x1b" not in capsys.readouterr().out


def test_actual_two_actor_commands_do_not_reuse_accepted_service_body(tmp_path, capsys):
    with service_server() as (base, calls):
        outputs = []
        for token in ("ptr_allowed", "ptr_denied"):
            path = tmp_path / (token + ".json")
            assert (
                main(
                    [
                        "portainer",
                        "-t",
                        base,
                        "--token",
                        token,
                        "--endpoint",
                        "2",
                        "--discover",
                        "--no-color",
                        "--workers",
                        "1",
                        "-r",
                        "0",
                        "-f",
                        "json",
                        "-o",
                        str(path),
                    ]
                )
                == 0
            )
            outputs.append(path.read_text())
    assert SECRET in outputs[0] and SECRET not in outputs[1]
    rows = [json.loads(line) for line in outputs[1].splitlines() if line.strip()]
    report = next(row["content_discovery"] for row in rows if "content_discovery" in row)
    source = next(row for row in report["sources"] if row["id"] == "portainer.swarm_service_specs")
    assert source["denied"] == 1 and source["read"] == 0 and source["complete"] is False
    assert all(method == "GET" for method, _path, _headers in calls)
    capsys.readouterr()


@pytest.mark.parametrize(
    "payload,status_color,count_color",
    [
        ("Discover Secrets (status:complete) (findings:0)", "bright_green", "bright_green"),
        ("Discover Secrets (status:partial) (findings:2)", "orange", "true_red"),
    ],
)
def test_service_discovery_uses_existing_airflow_summary_palette(payload, status_color, count_color):
    spans = discovery_color_spans("[*]", payload)
    assert [(payload[start:end], color) for start, end, color in spans][:2] == [
        (payload[payload.index("(status:") : payload.index(")") + 1], status_color),
        (payload[payload.index("(findings:") :], count_color),
    ]
    assert all(start >= len("Discover Secrets") for start, _end, _color in spans)


def test_service_finding_value_and_place_use_existing_discovered_value_palette():
    payload = (
        f'Pass Value="{SECRET}" Place="$.portainer/environment/2/services[0].Spec.TaskTemplate.ContainerSpec.Env[0]"'
    )
    assert discovery_color_spans("[!]", payload) == [(0, len(payload), "orange")]
