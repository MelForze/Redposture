"""Real loopback transport/CLI for the ResourceManager configuration source."""

from __future__ import annotations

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
from tests.test_yarn_rm_configuration import SECRET, SOURCE, prop


@contextmanager
def server(material: dict[str, Path] | None, *, redirect: bool = False) -> Iterator[tuple[str, list[tuple[str, str]]]]:
    calls: list[tuple[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args: Any) -> None:
            pass

        def do_GET(self) -> None:
            calls.append((self.command, self.path))
            path = urlsplit(self.path).path
            if path == "/proxy/ws/v1/cluster/info":
                self.send(
                    200,
                    {
                        "clusterInfo": {
                            "state": "STARTED",
                            "haState": "ACTIVE",
                            "resourceManagerVersion": "3.3.6",
                            "hadoopVersion": "3.3.6",
                        }
                    },
                )
            elif path == "/proxy/ws/v1/cluster/apps":
                self.send(200, {"apps": None})
            elif path == "/proxy/conf":
                assert self.headers.get("Accept") == "application/json"
                self.send(
                    302 if redirect else 200,
                    {"properties": [prop(key="password", value=SECRET, resource="http://localhost/must-not-follow")]},
                    redirect=redirect,
                )
            else:
                self.send(404, {"errors": ["unrequested route"]})

        def send(self, status: int, value: Any, *, redirect: bool = False) -> None:
            raw = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if redirect:
                self.send_header("Location", "/proxy/must-not-follow")
            self.end_headers()
            self.wfile.write(raw)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    if material is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(material["server_cert"]), str(material["server_key"]))
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"{'https' if material else 'http'}://localhost:{httpd.server_port}/proxy", calls
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3)
        assert not thread.is_alive()


@pytest.mark.parametrize("fmt", ["txt", "json"])
@pytest.mark.parametrize("tls", [False, True])
def test_actual_cli_keeps_mount_tls_value_place_and_plain_saved_output(
    tls: bool, fmt: str, mtls_material: dict[str, Path], tmp_path: Path, capsys: Any
) -> None:
    with server(mtls_material if tls else None) as (url, calls):
        saved = tmp_path / ("saved." + fmt)
        argv = ["yarn", "-t", url, "--discover", "--timeout", "1", "-r", "0", "--no-color", "-f", fmt, "-o", str(saved)]
        if tls:
            argv += ["--tls-ca", str(mtls_material["ca_cert"])]
        assert main(argv) == 0
        raw = saved.read_text()
        assert SECRET in raw and "\x1b" not in raw
        assert "\x1b" not in capsys.readouterr().out
        assert calls.count(("GET", "/proxy/conf")) == 1
        assert all(method == "GET" and path.startswith("/proxy/") for method, path in calls)
        assert not any("must-not-follow" in path for _method, path in calls)
        if fmt == "json":
            record = json.loads(raw)
            row = next(row for row in record["content_discovery"]["sources"] if row["id"] == SOURCE)
            assert row["read"] == 1 and row["complete"] is True
            assert record["is_yarn"] is True and record["auth_required"] is False
            (finding,) = record["content_discovery"]["findings"]
            assert finding["value"] == SECRET and finding["object_path"] == "$.rm_configuration.properties[0].value"
        else:
            assert "rm_configuration.properties[0].value" in raw


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_conf_redirect_is_not_followed_or_scanned_as_success(fmt: str, tmp_path: Path) -> None:
    with server(None, redirect=True) as (url, calls):
        saved = tmp_path / ("saved." + fmt)
        main(["yarn", "-t", url, "--discover", "--timeout", "1", "-r", "0", "--no-color", "-f", fmt, "-o", str(saved)])
        raw = saved.read_text()
        assert SECRET not in raw
        assert calls.count(("GET", "/proxy/conf")) == 1
        assert not any("must-not-follow" in path for _method, path in calls)
        if fmt == "json":
            record = json.loads(raw)
            row = next(row for row in record["content_discovery"]["sources"] if row["id"] == SOURCE)
            assert row["read"] == 0 and row["complete"] is False and row["denied"] == 0
            assert record["is_yarn"] is True and record["auth_required"] is False
