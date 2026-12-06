"""Blocking HTTP TLS wire framing and request-bound foreign evidence."""

from __future__ import annotations

import socketserver
import threading
from contextlib import closing, contextmanager

import pytest

from redposture_core.clients.http_session import HttpSessionPool

PREFIX = b"\x16\x03\x01\x01"
REPLY = b"-ERR unknown command '" + PREFIX + b"', with args beginning with: \r\n"


@contextmanager
def foreign_tls_peer(reply=REPLY, *, chunked=False):
    seen = []

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(0.5)
            try:
                data = bytearray()
                while len(data) < 5:
                    data.extend(self.request.recv(5 - len(data)))
                seen.append(bytes(data))
                self.request.recv(65536)
                if chunked:
                    for byte in reply:
                        self.request.sendall(bytes([byte]))
                else:
                    self.request.sendall(reply)
                self.request.recv(1)
            except OSError:
                pass

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    peer = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=peer.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield f"https://127.0.0.1:{peer.server_address[1]}", seen
    finally:
        peer.shutdown()
        peer.server_close()
        thread.join(2)
        assert not thread.is_alive()


def test_pool_splits_generated_hello_without_changing_request_policy():
    with foreign_tls_peer() as (url, seen), closing(HttpSessionPool(timeout=0.2, insecure=True, retries=0)) as pool:
        pool.request("GET", url)
    assert len(seen) == 1
    assert seen[0][:3] == b"\x16\x03\x01"
    assert int.from_bytes(seen[0][3:5], "big") == 266


@pytest.mark.parametrize("chunked", [False, True])
def test_completed_target_tls_resp_echo_is_evidence_even_before_http_status(chunked):
    with (
        foreign_tls_peer(chunked=chunked) as (url, seen),
        closing(HttpSessionPool(timeout=0.2, insecure=True, retries=0)) as pool,
    ):
        response = pool.request("GET", url)
    assert len(seen) == 1
    assert response.status == 0 and response.body == b""
    assert response.foreign_protocol == "resp_unknown_command"


@pytest.mark.parametrize(
    "reply",
    [
        REPLY[:-2],
        REPLY.replace(PREFIX, b"GET"),
        b"-NOAUTH Authentication required\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        b'{"error":"wrong version number"}',
        b"wrong_version_number",
        b"-ERR unknown command " + b"x" * 5000 + b"\r\n",
    ],
)
def test_unbound_partial_denial_http_json_or_error_text_is_not_negative_evidence(reply):
    with foreign_tls_peer(reply) as (url, _), closing(HttpSessionPool(timeout=0.1, insecure=True, retries=0)) as pool:
        response = pool.request("GET", url)
    assert response.status == 0 and response.foreign_protocol is None


def test_mixed_foreign_and_unavailable_retains_uncertainty_and_complete_aggregate():
    from redposture_core.clients.http_api import HttpResponse
    from redposture_core.detect_diagnostics import HttpDetectionDiagnostics
    from redposture_core.stage_scan import _normalize_probe_row

    diagnostics = HttpDetectionDiagnostics()
    diagnostics.observe("https://qa.invalid/a", HttpResponse(0, b"", {}, foreign_protocol="resp_unknown_command"))
    for _ in range(10):
        diagnostics.observe(
            "http://qa.invalid/a", HttpResponse(0, b"", {}, error="Remote end closed connection without response")
        )
    payload = diagnostics.payload()
    assert payload["foreign_protocol_seen"] is True
    assert payload["foreign_protocol_attempts"] == 1
    assert payload["foreign_protocol_only"] is False
    assert not any("foreign_protocol" in x for x in payload["last_attempts"])
    row = _normalize_probe_row({"module": "grafana", "status": "unverified", "diagnostics": payload})
    assert row["status"] == "unverified" and row["reason_kind"] == "mixed_protocol_evidence"


@pytest.mark.parametrize(
    "bad_options",
    [
        {"truncated": True},
        {"redirect_history": ("https://other.invalid/",)},
        {"status": 401},
        {"status": 200, "body": b'{"error":"denied"}'},
    ],
)
def test_incomplete_or_http_gate_does_not_promote_a_foreign_tag(bad_options):
    from types import SimpleNamespace

    from redposture_core.clients.http_api import HttpResponse
    from redposture_core.detect_diagnostics import HttpDetectionDiagnostics
    from redposture_core.stage_scan import _IdentityHTTP

    response = HttpResponse(
        **({"status": 0, "body": b"", "headers": {}, "foreign_protocol": "resp_unknown_command"} | bad_options)
    )
    pool = SimpleNamespace(request_once=lambda *a, **k: response)
    observed = _IdentityHTTP(pool)
    observed.request_once("GET", "https://qa.invalid/")
    assert observed.verdict() != "not_detected"
    diagnostics = HttpDetectionDiagnostics()
    diagnostics.observe("https://qa.invalid/", response)
    assert diagnostics.payload()["foreign_protocol_only"] is False


@pytest.mark.parametrize("product", ["kubeapi", "elastic"])
def test_direct_http_adapters_share_framing_and_bound_tls_evidence(product):
    from typing import Any
    from urllib.parse import urlsplit

    from redposture_core.modules.elastic.http_session import ElasticHttpSession
    from redposture_core.modules.kubeapi.http_session import KubeApiHttpSession

    with foreign_tls_peer() as (url, seen):
        target = urlsplit(url)
        client: Any
        if product == "kubeapi":
            client = KubeApiHttpSession(
                target.hostname, target.port, use_https=True, timeout=0.2, insecure=True, ca_file=None
            )
        else:
            client = ElasticHttpSession(target.hostname, target.port, timeout=0.2, insecure=True)
        with closing(client):
            response = client.request("GET", url) if product == "kubeapi" else client.request("https", "GET", "/")
    assert len(seen) == 1 and int.from_bytes(seen[0][3:5], "big") == 266
    assert response.status == 0 and response.foreign_protocol == "resp_unknown_command"


def test_foreign_transport_error_text_alone_is_not_absence_proof():
    from redposture_core.clients.http_api import HttpResponse
    from redposture_core.detect_diagnostics import HttpDetectionDiagnostics
    from redposture_core.stage_scan import _normalize_probe_row

    error = "foreign protocol response during target TLS handshake: resp_unknown_command"
    diagnostics = HttpDetectionDiagnostics()
    diagnostics.observe("https://qa.invalid/", HttpResponse(0, b"", {}, error=error))
    assert diagnostics.payload()["foreign_protocol_only"] is False
    row = _normalize_probe_row({"module": "elastic", "status": "unverified", "error": error})
    assert row["status"] == "unverified" and row["reason_kind"] == "protocol_mismatch"


@pytest.mark.parametrize("bound", [False, True])
def test_generic_tls_error_cannot_complete_another_schemes_negative(monkeypatch, bound):
    from types import SimpleNamespace

    from redposture_core import stage_scan as scan
    from redposture_core.clients.http_api import HttpResponse

    def request(method, url, **options):
        if url.startswith("http://"):
            return HttpResponse(404, b"", {})
        return HttpResponse(
            0, b"", {}, error="wrong version number", foreign_protocol="resp_unknown_command" if bound else None
        )

    def inspect(module, http, base):
        http.request_once("GET", base + "/")
        return {"status": "unverified"}

    monkeypatch.setattr(scan, "_api_probe_once", inspect)
    row = scan._inspect_api_bases(
        "zabbix", ("http://qa.invalid", "https://qa.invalid"), SimpleNamespace(request_once=request)
    )
    assert row["status"] == ("not_detected" if bound else "unverified")


def test_unbound_tls_error_cannot_complete_a_foreign_transcript():
    from redposture_core.clients.http_api import HttpResponse
    from redposture_core.detect_diagnostics import HttpDetectionDiagnostics

    d = HttpDetectionDiagnostics()
    d.observe("http://qa.invalid/", HttpResponse(0, b"", {}, foreign_protocol="resp_unknown_command"))
    d.observe("https://qa.invalid/", HttpResponse(0, b"", {}, error="wrong version number"))
    assert d.payload()["foreign_protocol_only"] is False
