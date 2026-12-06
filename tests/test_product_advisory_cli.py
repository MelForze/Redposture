"""Production AWX CLI with a local read-only TLS API fixture."""

from __future__ import annotations

import base64
import json
import ssl
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

from redposture_core.cli import main


@contextmanager
def awx_api(material: dict[str, Path]) -> Iterator[tuple[str, list[str]]]:
    calls: list[str] = []
    valid = "Basic " + base64.b64encode(b"reader:read-password").decode()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            calls.append(self.command)
            path = urlsplit(self.path).path.removeprefix("/prefix")
            status = 200
            body: dict[str, Any] = {}
            if path == "/api/":
                body = {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}
            elif path == "/api/v2/":
                body = dict.fromkeys(
                    ("ping", "config", "me", "inventory", "job_templates", "jobs", "organizations", "projects"),
                    "/api/v2/",
                )
            elif path == "/api/v2/ping/":
                body = {
                    "version": "24.6.1",
                    "ha": False,
                    "active_node": "qa-node",
                    "install_uuid": "00000000-0000-0000-0000-000000000001",
                    "instances": [],
                    "instance_groups": [],
                }
            elif self.headers.get("Authorization") != valid:
                status, body = 401, {"detail": "Authentication credentials were not provided."}
            elif path == "/api/v2/me/":
                body = {"count": 1, "next": None, "previous": None, "results": [{"id": 1, "username": "reader"}]}
            elif path in {
                "/api/v2/organizations/",
                "/api/v2/projects/",
                "/api/v2/inventories/",
                "/api/v2/job_templates/",
            }:
                body = {"count": 0, "next": None, "previous": None, "results": []}
            else:
                status = 404
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, _format: str, *args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(str(material["server_cert"]), str(material["server_key"]))
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://localhost:{server.server_port}/prefix", calls
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        assert not thread.is_alive()


@pytest.mark.parametrize("password,accepted", [("read-password", True), ("wrong-password", False)])
def test_awx_advisories_keep_real_cli_identity_colors_and_saved_data(
    mtls_material: dict[str, Path], tmp_path: Path, capsys: Any, monkeypatch: Any, password: str, accepted: bool
) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("FORCE_COLOR", "1")
    with awx_api(mtls_material) as (base, calls):
        args = [
            "awx",
            "-t",
            base,
            "--tls-ca",
            str(mtls_material["ca_cert"]),
            "-u",
            "reader",
            "-p",
            password,
            "--enum-cve",
        ]
        assert main(args) == 0
        color = capsys.readouterr().out
        assert "\x1b[1;94mAWX\x1b[0m" in color
        assert "\x1b[1;92mauth required:True\x1b[0m" in color
        if accepted:
            assert "\x1b[1;92m[+]\x1b[0m" in color
            assert "\x1b[1;38;5;196mreader:read-password\x1b[0m" in color
            assert "CVE-2026-71366 potentially affected" in color
            assert "CVE-2026-16544 potentially affected" in color
            assert " confirmed " not in color
        else:
            assert "\x1b[1;38;5;196m[-]\x1b[0m" in color
            assert "\x1b[1;97mreader:wrong-password\x1b[0m" in color
            assert "potentially affected" not in color
        assert main(args + ["--no-color"]) == 0
        assert "\x1b" not in capsys.readouterr().out
        for fmt in ("txt", "json"):
            destination = tmp_path / ("awx." + fmt)
            assert main(args + ["-f", fmt, "-o", str(destination)]) == 0
            saved = destination.read_text()
            assert "\x1b" not in saved
            if fmt == "json":
                row = json.loads(saved)["targets"][0]
                assert row["auth"]["status"] == ("accepted" if accepted else "rejected")
                assert len(row["cve_enumeration"]["findings"]) == (2 if accepted else 0)
                assert all(
                    not a["applicability"]["vulnerability_confirmed"] for a in row["cve_enumeration"]["assessments"]
                )
        assert calls and set(calls) == {"GET"}
