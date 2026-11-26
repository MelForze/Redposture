"""Native shared-transport behavior of the read-only Airflow config reader."""

from __future__ import annotations

import base64
import gzip
import json
import threading
import time
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redposture_core.clients.airflow_api import AirflowClient
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.http_headers import custom_http_headers
from redposture_core.modules.airflow.config_reader import read_exposed_server_config


@contextmanager
def server(body, *, status=200, headers=None):
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append((self.path, dict(self.headers.items())))
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass

    owned = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=owned.serve_forever, daemon=True)
    worker.start()
    try:
        yield owned, calls
    finally:
        owned.shutdown()
        owned.server_close()
        worker.join(timeout=2)


def config_body(value="native-returned!42"):
    return json.dumps({"sections": [{"name": "smtp", "options": [{"key": "smtp_password", "value": value}]}]}).encode()


@pytest.mark.parametrize("generation,carrier", [("v1", "basic"), ("v2", "bearer"), ("v2", "custom")])
def test_native_reader_keeps_prefix_selected_actor_and_one_GET(generation, carrier):
    with server(config_body()) as (owned, calls):
        with closing(HttpSessionPool(timeout=2, insecure=True)) as pool:
            client = AirflowClient(
                pool,
                scheme="http",
                host="127.0.0.1",
                port=owned.server_port,
                base_path="/prefix",
                **(
                    {"basic_user": "reader", "basic_password": "selected"}
                    if carrier == "basic"
                    else {"bearer_token": "selected-jwt"}
                ),
            )
            emitted = []
            with custom_http_headers([("Authorization", "Bearer fixed-header")] if carrier == "custom" else []):
                outcome = read_exposed_server_config(
                    client,
                    generation,
                    deadline=time.monotonic() + 3,
                    cancelled=None,
                    on_option=lambda *row: emitted.append(row),
                )
    assert outcome.complete and len(calls) == 1
    path, headers = calls[0]
    assert path == f"/prefix/api/{generation}/config"
    expected = (
        "Basic " + base64.b64encode(b"reader:selected").decode()
        if carrier == "basic"
        else "Bearer fixed-header"
        if carrier == "custom"
        else "Bearer selected-jwt"
    )
    assert headers["Authorization"] == expected and headers["Accept"] == "application/json"
    assert emitted == [("$.sections[0].options[0].value", "smtp_password", "native-returned!42", "smtp")]


@pytest.mark.parametrize("corrupt", [False, True])
def test_native_gzip_closed_prefix_survives_CRC_failure(corrupt):
    body = bytearray(gzip.compress(config_body()))
    if corrupt:
        body[-8] ^= 1
    with server(bytes(body), headers={"Content-Encoding": "gzip"}) as (owned, calls):
        with closing(HttpSessionPool(timeout=2, insecure=True)) as pool:
            client = AirflowClient(pool, scheme="http", host="127.0.0.1", port=owned.server_port)
            emitted = []
            outcome = read_exposed_server_config(
                client, "v2", deadline=time.monotonic() + 3, cancelled=None, on_option=lambda *row: emitted.append(row)
            )
    assert outcome.complete is (not corrupt) and len(calls) == 1
    assert emitted == [("$.sections[0].options[0].value", "smtp_password", "native-returned!42", "smtp")]


def test_native_cross_origin_redirect_never_requests_foreign_config():
    with server(config_body()) as (foreign, foreign_calls):
        location = f"http://127.0.0.1:{foreign.server_port}/foreign-config"
        with server(b"", status=302, headers={"Location": location}) as (owned, calls):
            with closing(HttpSessionPool(timeout=2, insecure=True)) as pool:
                client = AirflowClient(
                    pool, scheme="http", host="127.0.0.1", port=owned.server_port, bearer_token="selected"
                )
                emitted = []
                outcome = read_exposed_server_config(
                    client,
                    "v2",
                    deadline=time.monotonic() + 3,
                    cancelled=None,
                    on_option=lambda *row: emitted.append(row),
                )
    assert not outcome.complete and not emitted
    assert len(calls) == 1 and not foreign_calls
