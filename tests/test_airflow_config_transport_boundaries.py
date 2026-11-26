"""Configuration streaming keeps network timeouts and safe redirect semantics."""

from __future__ import annotations

import gzip
import json
import threading
import time
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redposture_core.clients.airflow_api import AirflowClient
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.modules.airflow.config_reader import read_exposed_server_config

VALUE = "transport-boundary!42"
BODY = json.dumps({"sections": [{"name": "smtp", "options": [{"key": "smtp_password", "value": VALUE}]}]}).encode()
EXPECTED = [("$.sections[0].options[0].value", "smtp_password", VALUE, "smtp")]


@contextmanager
def owned_server(
    mode, *, compressed=False, final_status=200, final_body=None, content_type="application/json", corrupt_gzip=False
):
    calls = []
    body = BODY if final_body is None else final_body
    body = gzip.compress(body) if compressed else body
    if corrupt_gzip:
        assert compressed
        damaged = bytearray(body)
        damaged[-8] ^= 1
        body = bytes(damaged)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            calls.append((self.path, self.headers.get("Authorization")))
            if mode == "redirect" and self.path == "/prefix/api/v2/config":
                self.send_response(307)
                self.send_header("Location", "/prefix/final-config")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            assert self.path in {"/prefix/api/v2/config", "/prefix/final-config"}
            if mode == "headers":
                threading.Event().wait(0.3)
            self.send_response(final_status)
            self.send_header("Content-Type", content_type)
            if compressed:
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if mode == "body":
                threading.Event().wait(0.3)
            try:
                if mode == "steady":
                    for offset in range(0, len(body), 8):
                        self.wfile.write(body[offset : offset + 8])
                        self.wfile.flush()
                        threading.Event().wait(0.025)
                else:
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass  # The tested reader is allowed to close its own timed-out socket.

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield server, calls
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)
        assert not worker.is_alive()


def read(server, *, network_timeout, seconds=2):
    emitted = []
    with closing(HttpSessionPool(timeout=network_timeout, insecure=True)) as pool:
        client = AirflowClient(
            pool,
            scheme="http",
            host="127.0.0.1",
            port=server.server_port,
            base_path="/prefix",
            bearer_token="selected-qa-token",
        )
        started = time.monotonic()
        result = read_exposed_server_config(
            client, "v2", deadline=started + seconds, cancelled=None, on_option=lambda *row: emitted.append(row)
        )
        elapsed = time.monotonic() - started
    return result, emitted, elapsed


@pytest.mark.parametrize("mode", ["headers", "body"])
def test_network_inactivity_timeout_is_not_replaced_by_discovery_time(mode):
    with owned_server(mode) as (server, calls):
        result, emitted, _elapsed = read(server, network_timeout=0.05)
    assert len(calls) == 1
    assert not result.complete and result.reason == "transport_error"
    assert emitted == []


def test_global_deadline_still_bounds_a_long_network_timeout():
    with owned_server("headers") as (server, calls):
        result, emitted, elapsed = read(server, network_timeout=2, seconds=0.05)
    assert not result.complete and emitted == [] and len(calls) == 1
    assert elapsed < 0.25  # The server waits0.3s; operation timeout alone is2s.


def test_steady_stream_may_last_longer_than_the_inactivity_timeout():
    with owned_server("steady") as (server, calls):
        result, emitted, elapsed = read(server, network_timeout=0.1)
    assert result.complete and result.options_read == 1 and emitted == EXPECTED
    assert len(calls) == 1 and elapsed > 0.1


@pytest.mark.parametrize("compressed", [False, True])
def test_same_origin_redirect_is_validated_as_the_final_config(compressed):
    with owned_server("redirect", compressed=compressed) as (server, calls):
        result, emitted, _elapsed = read(server, network_timeout=1)
    assert result.complete and result.http_status == 200 and result.reason is None
    assert result.options_read == 1 and emitted == EXPECTED
    assert calls == [
        ("/prefix/api/v2/config", "Bearer selected-qa-token"),
        ("/prefix/final-config", "Bearer selected-qa-token"),
    ]


def test_same_origin_redirect_does_not_turn_a_final_denial_into_config():
    with owned_server("redirect", final_status=403) as (server, calls):
        result, emitted, _elapsed = read(server, network_timeout=1)
    assert not result.complete and result.http_status == 403 and result.reason == "http_403"
    assert not emitted and len(calls) == 2


@pytest.mark.parametrize(
    "fault,reason",
    [
        ("content-type", "invalid_content_type"),
        ("json", "invalid_configuration"),
        ("gzip", "invalid_configuration"),
    ],
)
def test_same_origin_redirect_keeps_the_final_response_validation_fault(fault, reason):
    kwargs = (
        {"content_type": "text/html"}
        if fault == "content-type"
        else ({"final_body": b'{"sections":[]'} if fault == "json" else {"compressed": True, "corrupt_gzip": True})
    )
    with owned_server("redirect", **kwargs) as (server, calls):
        result, emitted, _elapsed = read(server, network_timeout=1)
    assert not result.complete and result.http_status == 200 and result.reason == reason
    # A complete option preceding the final gzip CRC fault remains a valid
    # closed prefix; rejected MIME and malformed empty config produce none.
    assert emitted == (EXPECTED if fault == "gzip" else [])
    assert calls == [
        ("/prefix/api/v2/config", "Bearer selected-qa-token"),
        ("/prefix/final-config", "Bearer selected-qa-token"),
    ]
