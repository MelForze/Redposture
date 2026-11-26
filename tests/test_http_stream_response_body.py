"""Full response streaming is opt-in and does not replay or mix redirects."""

import gzip
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redposture_core.clients.http_session import HttpSessionPool


@contextmanager
def peer(*, status=200, chunked=False, compressed=False, incomplete=False):
    body = b"API response payload " + b"ordinary " * 500
    wire = gzip.compress(body) if compressed else body
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append((self.path, self.headers.get("Authorization")))
            code = 302 if self.path == "/redirect" else status
            actual = b"intermediate body" if self.path == "/redirect" else wire
            self.send_response(code)
            if code == 302:
                self.send_header("Location", "/final")
            if compressed:
                self.send_header("Content-Encoding", "gzip")
            if chunked:
                self.send_header("Transfer-Encoding", "chunked")
            else:
                self.send_header("Content-Length", str(len(actual) + (20 if incomplete else 0)))
            self.end_headers()
            try:
                for offset in range(0, len(actual), 113):
                    piece = actual[offset : offset + 113]
                    self.wfile.write((f"{len(piece):x}\r\n".encode() + piece + b"\r\n") if chunked else piece)
                if chunked:
                    self.wfile.write(b"0\r\n\r\n")
            except OSError:
                pass

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", calls, wire
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


@pytest.mark.parametrize("status", [200, 403, 404, 429, 500, 503])
def test_full_api_error_body_is_explicitly_streamed_without_replay(status):
    with peer(status=status) as (url, calls, body):
        pool = HttpSessionPool(timeout=1)
        chunks = []
        try:
            result = pool.request_stream(
                "GET", url + "/raw", on_chunk=chunks.append, stream_response_body=True, follow_redirects_enabled=False
            )
            assert result.status == status and result.error is None and not result.truncated
            assert b"".join(chunks) == body and result.body == b""
            assert len(calls) == 1 and pool.stats()["retries"] == 0
            assert not pool._active_sockets
        finally:
            pool.close()
        assert not pool._connections


def test_default_error_body_is_not_streamed():
    with peer(status=403) as (url, calls, _body):
        pool = HttpSessionPool(timeout=1)
        chunks = []
        try:
            result = pool.request_stream("GET", url, on_chunk=chunks.append)
            assert result.status == 403 and chunks == [] and len(calls) == 1
        finally:
            pool.close()


@pytest.mark.parametrize("follow", [False, True])
def test_redirect_body_is_only_included_when_not_following(follow):
    with peer() as (url, calls, body):
        pool = HttpSessionPool(timeout=1)
        chunks = []
        try:
            result = pool.request_stream(
                "GET",
                url + "/redirect",
                on_chunk=chunks.append,
                stream_response_body=True,
                follow_redirects_enabled=follow,
            )
            assert b"".join(chunks) == (body if follow else b"intermediate body")
            assert result.status == (200 if follow else 302)
            assert [path for path, _auth in calls] == (["/redirect", "/final"] if follow else ["/redirect"])
        finally:
            pool.close()


@pytest.mark.parametrize("mode", ["chunked", "gzip", "incomplete", "sink_error"])
def test_raw_streaming_keeps_framing_and_owns_failed_sink_cleanup(mode):
    with peer(chunked=mode == "chunked", compressed=mode == "gzip", incomplete=mode == "incomplete") as (
        url,
        calls,
        body,
    ):
        pool = HttpSessionPool(timeout=1)
        chunks = []

        def accept(chunk):
            if mode == "sink_error":
                raise OSError("owned response sink failed")
            chunks.append(chunk)

        try:
            result = pool.request_stream(
                "GET", url, on_chunk=accept, stream_response_body=True, follow_redirects_enabled=False, chunk_size=79
            )
            assert len(calls) == 1 and pool.stats()["retries"] == 0 and not pool._active_sockets
            if mode == "sink_error":
                assert result.error and chunks == []
            else:
                assert b"".join(chunks) == body and max(map(len, chunks)) <= 79
                assert bool(result.error) == (mode == "incomplete")
                assert result.truncated is (mode == "incomplete")
        finally:
            pool.close()
        assert not pool._connections


def test_opt_in_error_body_cancel_close_releases_the_active_socket_without_replay():
    release = threading.Event()
    started = threading.Event()
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            calls.append(self.path)
            self.send_response(403)
            self.send_header("Content-Length", "1000000")
            self.end_headers()
            self.wfile.write(b"first-prefix")
            self.wfile.flush()
            started.set()
            release.wait(3)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    pool = HttpSessionPool(timeout=3)
    chunks = []
    results = []
    first = threading.Event()

    def read():
        results.append(
            pool.request_stream(
                "GET",
                f"http://127.0.0.1:{server.server_port}",
                on_chunk=lambda chunk: (chunks.append(chunk), first.set()),
                stream_response_body=True,
                follow_redirects_enabled=False,
                chunk_size=5,
            )
        )

    reader = threading.Thread(target=read, daemon=True)
    try:
        reader.start()
        assert started.wait(1) and first.wait(1)
        pool.close()
        reader.join(1)
        assert not reader.is_alive() and len(results) == 1 and results[0].status == 403
        assert results[0].error and results[0].truncated and chunks and len(calls) == 1
        assert not pool._active_sockets and not pool._connections and pool.stats()["retries"] == 0
    finally:
        release.set()
        pool.close()
        reader.join(2)
        server.shutdown()
        server.server_close()
        server_thread.join(2)
