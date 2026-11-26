"""Owned-loopback timeout/inactivity contracts; no crypto/KDF.

All responses are403, so the authenticated decoder never derives a key. Root
must grant the sequential runtime lease before executing this isolated file.
"""

from __future__ import annotations

import threading
import time
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.clients.minio_api import MinioClient
from redposture_core.modules.minio.admin_config import read_admin_config


@contextmanager
def owned_peer(*, header_delay=0, body_delay=0, portions=1, portion_gap=0):
    stopped = threading.Event()
    calls = []
    body = b"known-readonly-denial" * portions

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            if stopped.wait(header_delay):
                return
            self.send_response(403)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if stopped.wait(body_delay):
                return
            try:
                for offset in range(0, len(body), len(b"known-readonly-denial")):
                    if stopped.wait(portion_gap):
                        return
                    self.wfile.write(body[offset : offset + len(b"known-readonly-denial")])
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    worker.start()
    try:
        yield server.server_port, calls
    finally:
        stopped.set()
        server.shutdown()
        server.server_close()
        worker.join(timeout=1)
        assert not worker.is_alive()


class RecordingClient(MinioClient):
    def admin_config_stream(self, **kwargs):
        self.stream_arguments = kwargs
        self.stream_result = super().admin_config_stream(**kwargs)
        return self.stream_result


def observe(port, *, pool_timeout, deadline_seconds):
    with closing(HttpSessionPool(timeout=pool_timeout, insecure=True)) as pool:
        client = RecordingClient(
            pool,
            scheme="http",
            host="127.0.0.1",
            port=port,
            access_key="owned-qa-only",
            secret_key="owned-qa-only-secret",
        )
        started = time.monotonic()
        outcome = read_admin_config(
            client,
            deadline=started + deadline_seconds,
            cancelled=None,
            on_plaintext=lambda _chunk: pytest.fail("403 must not reach any plaintext/KDF"),
        )
        elapsed = time.monotonic() - started
        return elapsed, outcome, client.stream_result


@pytest.mark.parametrize("delay", ["headers", "body"])
def test_configured_per_operation_timeout_is_not_replaced_by_long_discover_deadline(delay):
    kwargs = {"header_delay": 0.35} if delay == "headers" else {"body_delay": 0.35}
    with owned_peer(**kwargs) as (port, calls):
        elapsed, outcome, transport = observe(port, pool_timeout=0.05, deadline_seconds=2)
    assert calls == ["/minio/admin/v3/config"]
    assert transport.transport_error is not None
    assert elapsed < 0.25, f"one idle network operation exceeded configured0.05s: {elapsed}"
    assert not outcome.complete
    assert outcome.http_status == (0 if delay == "headers" else 403)


@pytest.mark.parametrize("delay", ["headers", "body"])
def test_shorter_global_deadline_still_bounds_network_operation(delay):
    kwargs = {"header_delay": 0.35} if delay == "headers" else {"body_delay": 0.35}
    with owned_peer(**kwargs) as (port, calls):
        elapsed, outcome, transport = observe(port, pool_timeout=0.5, deadline_seconds=0.08)
    assert calls == ["/minio/admin/v3/config"]
    assert transport.transport_error is not None and elapsed < 0.25
    assert not outcome.complete


def test_steady_portions_keep_inactivity_timeout_semantics_within_global_deadline():
    # Eight timely portions last longer than one idle timeout. This must not
    # become a0.05-second total response cap when the idle timeout is restored.
    with owned_peer(portions=8, portion_gap=0.02) as (port, calls):
        elapsed, outcome, transport = observe(port, pool_timeout=0.05, deadline_seconds=2)
    assert calls == ["/minio/admin/v3/config"]
    assert transport.transport_error is None and elapsed >= 0.12
    assert outcome.http_status == 403 and outcome.reason == "http_403" and not outcome.complete


def test_global_deadline_stops_even_steady_portions():
    with owned_peer(portions=32, portion_gap=0.02) as (port, calls):
        elapsed, outcome, transport = observe(port, pool_timeout=0.5, deadline_seconds=0.08)
    assert calls == ["/minio/admin/v3/config"]
    assert transport.transport_error is not None and elapsed < 0.25
    assert outcome.http_status == 403 and not outcome.complete
