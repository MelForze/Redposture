"""Actual HTTPS CLI detection, including proxychains, for every HTTP adapter.

These are labelled protocol fixtures, not real product installations. No
detector, target parser, TLS policy or proxy transport is replaced.
"""

from __future__ import annotations

import json
import ssl
import threading
from collections.abc import Callable
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from tests.test_network_fingerprint_matrix import HTTP_PRODUCTS, _http_response
from tests.test_scan_accuracy import MODES, _api_reference, _run_cli, _scan_command
from tests.test_scan_http_proxy import _command

_ADDITIONAL = ("zabbix", "veeam", "ksc", "awx", "splunk", "graylog", "netbox", "fleetdm", "vmware", "wazuh")


@contextmanager
def _https_reference(
    module: str,
    material: dict[str, Path],
    *,
    security: str = "default",
    page_only: bytes | None = None,
    challenge: tuple[int, str] | None = None,
    transform: Callable[[str, str, bytes], bytes] | None = None,
):
    requests: list[tuple[str, str, str | None]] = []
    names: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def respond(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            requests.append((self.command, self.path, self.headers.get("Authorization")))
            if page_only is not None:
                content = page_only if self.path == "/" else b""
                code = 200 if self.path == "/" else 404
                reply = (
                    f"HTTP/1.1 {code} Fixture\r\nContent-Type: text/html\r\nContent-Length: {len(content)}\r\nConnection: close\r\n\r\n".encode()
                    + content
                )
            elif module in HTTP_PRODUCTS:
                reply = _http_response(module, self.path, origin=f"https://{self.headers.get('Host')}")
            else:
                headers = {k.lower().encode(): v.encode() for k, v in self.headers.items()}
                reply = _api_reference(module, self.command, self.path, headers, body)
            if challenge is not None:
                head, separator, content = reply.partition(b"\r\n\r\n")
                lines = [line for line in head.split(b"\r\n") if not line.lower().startswith(b"www-authenticate:")]
                lines[0] = f"HTTP/1.1 {challenge[0]} Fixture".encode()
                lines.append(b"WWW-Authenticate: " + challenge[1].encode())
                reply = b"\r\n".join(lines) + separator + content
            if transform is not None:
                reply = transform(self.command, self.path, reply)
            self.wfile.write(reply)
            self.close_connection = True

        do_GET = do_POST = respond

        def log_message(self, *_args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(material["server_cert"], material["server_key"])
    if security in {"tls12", "tls13"}:
        version = ssl.TLSVersion.TLSv1_2 if security == "tls12" else ssl.TLSVersion.TLSv1_3
        context.minimum_version = context.maximum_version = version
    elif security.startswith("mtls"):
        context.load_verify_locations(material["ca_cert"])
        context.verify_mode = ssl.CERT_REQUIRED
    context.set_servername_callback(lambda _socket, name, _context: names.append(name))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield server.server_port, requests, names
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        assert not thread.is_alive()


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("module", (*HTTP_PRODUCTS, *_ADDITIONAL))
def test_https_cli_retains_each_http_product_through_each_transport(
    tmp_path: Path, mtls_material: dict[str, Path], mode: str, module: str
) -> None:
    with (
        _https_reference(module, mtls_material) as (port, requests, names),
        _command(tmp_path, mode) as (host, prefix, extra, proxy),
    ):
        report = _run_cli(prefix + _scan_command(f"https://{host}:{port}/", module, extra + ["--timeout", "2"]))
    assert report["checks"] == report["identified"] == 1, json.dumps(report)
    roots = [row for row in report["results"] if row.get("check_kind") != "complementary"]
    assert len(roots) == 1 and roots[0]["module"] == module and roots[0]["status"] == "identified"
    assert requests and not any(auth for _, _, auth in requests)
    assert not any("user.login" in path or "Authenticate" in path for _, path, _ in requests)
    if host != "127.0.0.1":
        assert host in names, names
    if proxy is not None:
        assert proxy.requested_hosts
        assert all(address == (host, port) for address in proxy.requested_hosts)


@pytest.mark.parametrize("mode", ["direct", "proxychains4"])
@pytest.mark.parametrize("module", ["nexus", "docker-registry", "grafana"])
@pytest.mark.parametrize("security", ["tls12", "tls13", "mtls-deny"])
def test_https_identity_requires_a_supported_tls_handshake(
    tmp_path: Path, mtls_material: dict[str, Path], mode: str, module: str, security: str
) -> None:
    with (
        _https_reference(module, mtls_material, security=security) as (port, requests, _names),
        _command(tmp_path, mode) as (host, prefix, extra, proxy),
    ):
        report = _run_cli(prefix + _scan_command(f"https://{host}:{port}/", module, extra + ["--timeout", "2"]))
    # These three CLIs intentionally have no custom TLS credential options.
    # Explicit CA/mTLS positive policies use the supported transport API and
    # ClickHouse CLI contracts, not invented --module-config fields.
    allowed = security != "mtls-deny"
    assert report["checks"] == 1 and report["identified"] == int(allowed), json.dumps(report)
    assert bool(requests) is allowed
    assert not any(auth for _, _, auth in requests)
    if not allowed:
        assert not any(row["status"] == "identified" for row in report["results"])
