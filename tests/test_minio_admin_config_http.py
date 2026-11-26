"""Native shared HTTP transport and exact selected SigV4 config export."""

from __future__ import annotations

import datetime
import gzip
import threading
import time
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redposture_core.clients import s3_sigv4
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.clients.minio_api import MinioClient
from redposture_core.modules.minio.admin_config import read_admin_config
from tests.minio_admin_config_helpers import SECRET, encrypted


@contextmanager
def serve(body, *, status=200, headers=None):
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append((self.path, dict(self.headers.items())))
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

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


@pytest.mark.parametrize("gzip_body", [False, True])
def test_actual_signed_GET_is_one_selected_actor_and_preserves_base_path(gzip_body):
    plaintext = b"identity_ldap lookup_bind_password=owned-native-transport!42\n"
    body = encrypted(plaintext)
    if gzip_body:
        body = gzip.compress(body)
    with serve(body, headers={"Content-Encoding": "gzip"} if gzip_body else {}) as (server, calls):
        with closing(HttpSessionPool(timeout=2, insecure=True)) as pool:
            client = MinioClient(
                pool,
                scheme="http",
                host="127.0.0.1",
                port=server.server_port,
                base_path="/prefix",
                access_key="selected-reader",
                secret_key=SECRET,
                session_token="selected-session",
            )
            emitted = []
            result = read_admin_config(
                client, deadline=time.monotonic() + 3, cancelled=None, on_plaintext=emitted.append
            )
    assert result.complete and b"".join(emitted) == plaintext
    assert len(calls) == 1 and calls[0][0] == "/prefix/minio/admin/v3/config"
    headers = calls[0][1]
    timestamp = datetime.datetime.strptime(headers["x-amz-date"], "%Y%m%dT%H%M%SZ").replace(
        tzinfo=datetime.timezone.utc
    )
    expected = s3_sigv4.sign_request(
        method="GET",
        host=headers["Host"],
        path=calls[0][0],
        query="",
        headers={"Accept": "application/json", "Accept-Encoding": "identity"},
        payload_hash=s3_sigv4.EMPTY_PAYLOAD_HASH,
        access_key="selected-reader",
        secret_key=SECRET,
        session_token="selected-session",
        timestamp=timestamp,
    )
    assert headers["Authorization"] == expected["Authorization"]
    assert headers["x-amz-security-token"] == "selected-session"


def test_actual_redirect_never_contacts_foreign_origin_or_exports_there():
    with serve(encrypted(b"api requests_max=0\n")) as (foreign, foreign_calls):
        with serve(b"", status=302, headers={"Location": f"http://127.0.0.1:{foreign.server_port}/config"}) as (
            server,
            calls,
        ):
            with closing(HttpSessionPool(timeout=2, insecure=True)) as pool:
                client = MinioClient(
                    pool,
                    scheme="http",
                    host="127.0.0.1",
                    port=server.server_port,
                    access_key="selected-reader",
                    secret_key=SECRET,
                )
                emitted = []
                result = read_admin_config(
                    client, deadline=time.monotonic() + 3, cancelled=None, on_plaintext=emitted.append
                )
    assert result.http_status == 302 and not result.complete and not emitted
    assert len(calls) == 1 and not foreign_calls
