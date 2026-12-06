"""Completed negative API probes must not be reported as transport failures."""

from __future__ import annotations

import json
import threading
from contextlib import nullcontext
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest

from redposture_core import stage_scan as scan
from redposture_core.clients.http_api import HttpResponse
from tests.test_proxy_end_to_end import _running, _TunnelProxy
from tests.test_scan_accuracy import _run_cli, _scan_command


def probe(monkeypatch: pytest.MonkeyPatch, module: str, responses: dict[str, HttpResponse], *, pinned: bool = False):
    calls = []

    class Pool:
        def __init__(self, **_kwargs: Any) -> None:
            pass

        def close(self) -> None:
            pass

        def request_once(self, method: str, url: str, **_kwargs: Any) -> HttpResponse:
            calls.append((method, url))
            return responses[urlsplit(url).scheme]

    monkeypatch.setattr(scan, "HttpSessionPool", Pool)
    ns = SimpleNamespace(timeout=1, retries=0, _proxy_config=None)
    target = SimpleNamespace(scheme="http" if pinned else None, path="")
    result = scan._api_probe(module, ns, "127.0.0.1", 18080, target)
    return result, calls


@pytest.mark.parametrize("module", scan._API_PORTS)
@pytest.mark.parametrize("status", (200, 404, 405))
def test_complete_foreign_api_response_is_negative(monkeypatch, module, status):
    result, calls = probe(
        monkeypatch,
        module,
        {
            "http": HttpResponse(status, b"<html>Other application</html>", {}),
            "https": HttpResponse(status, b"<html>Other application</html>", {}),
        },
    )
    assert result["status"] == "not_detected", result
    assert calls and {urlsplit(url).scheme for _, url in calls} == {"http", "https"}


@pytest.mark.parametrize(
    "response",
    (
        HttpResponse(401, b"", {}),
        HttpResponse(403, b"", {}),
        HttpResponse(407, b"", {}),
        HttpResponse(429, b"", {}),
        HttpResponse(502, b"", {}),
        HttpResponse(400, b"", {}),
        HttpResponse(404, b"", {}, truncated=True),
        HttpResponse(200, b"<html>Login</html>", {}, redirect_history=("http://127.0.0.1/login",)),
        HttpResponse(0, b"", {}, error="timed out"),
        HttpResponse(200, b'{"error":{"code":-32602,"message":"Not authorized"}}', {}),
        HttpResponse(200, b'{"PxgError":{"code":5}}', {}),
        HttpResponse(200, b"<soap:Envelope><soap:Fault>Denied</soap:Fault></soap:Envelope>", {}),
    ),
)
def test_gate_partial_redirect_or_failure_stays_unverified(monkeypatch, response):
    result, _ = probe(monkeypatch, "awx", {"http": response}, pinned=True)
    assert result["status"] == "unverified", result


@pytest.mark.parametrize(
    "error",
    (
        "timed out",
        "CERTIFICATE_VERIFY_FAILED",
        "TLSV13_ALERT_CERTIFICATE_REQUIRED",
        "EOF",
        "[SSL: WRONG_VERSION_NUMBER] wrong version number",
    ),
)
def test_http_negative_does_not_hide_unfinished_https(monkeypatch, error):
    result, _ = probe(
        monkeypatch,
        "awx",
        {
            "http": HttpResponse(404, b"", {}),
            "https": HttpResponse(0, b"", {}, error=error),
        },
    )
    assert result["status"] == "unverified", result


def test_tls_client_certificate_requirement_has_own_reason(monkeypatch):
    result, _ = probe(
        monkeypatch,
        "awx",
        {
            "http": HttpResponse(0, b"", {}, error="TLSV13_ALERT_CERTIFICATE_REQUIRED: certificate required"),
        },
        pinned=True,
    )
    assert "tls_client_certificate_required" in result["error"], result
    assert "tls_verification_failed" not in result["error"]


def test_http_error_code_remains_visible_in_diagnostics(monkeypatch):
    result, _ = probe(monkeypatch, "awx", {"http": HttpResponse(429, b"rate limit", {})}, pinned=True)
    assert "429" in result["error"], result


def test_positive_identity_wins_over_failed_alternative(monkeypatch):
    original = scan._api_probe_once

    def identify(module, pool, base):
        if base.startswith("https:"):
            return {"status": "identified", "product": "awx", "version": "24.6.1", "auth_required": True}
        return original(module, pool, base)

    monkeypatch.setattr(scan, "_api_probe_once", identify)
    result, _ = probe(monkeypatch, "awx", {"http": HttpResponse(0, b"", {}, error="EOF")})
    assert result["status"] == "identified" and result["auth_required"] is True


@pytest.mark.parametrize("module", scan._API_PORTS)
@pytest.mark.parametrize("proxied", (False, True))
def test_cli_foreign_http_keeps_unfinished_tls_visible_without_hiding_socks_route(module, proxied):
    class Handler(BaseHTTPRequestHandler):
        def respond(self):
            if self.headers.get("Content-Length"):
                self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = respond

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    proxy = _TunnelProxy("socks5h") if proxied else None
    try:
        with _running(proxy) if proxy else nullcontext():
            extra = ["--proxy", f"socks5://127.0.0.1:{proxy.server_address[1]}"] if proxy else []
            report = _run_cli(_scan_command(f"127.0.0.1:{server.server_port}", module, extra))
            assert report["checks"] == 1 and report["identified"] == 0 and report["unverified"] == 1, json.dumps(report)
            assert report["results"][0]["status"] == "unverified"
            if proxy:
                assert proxy.requested_hosts
                assert all(address == ("127.0.0.1", server.server_port) for address in proxy.requested_hosts)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        assert not thread.is_alive()
