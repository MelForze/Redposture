"""Actual owned loopback HTTP and session transport; not native Qdrant proof."""

from __future__ import annotations

import gzip
import hashlib
import shutil
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from redposture_core.clients.http_api import http_target_context
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.qdrant import actions
from tests.test_qdrant_full_info_reader import KEY, URI, _context, _encode, _info, _options, _prior, _text


@pytest.mark.parametrize("size,bad_crc", [(1_000, False), (11_000_000, False), (11_000_000, True)])
def test_real_pool_owned_prefix_full_response_and_gzip_fault(tmp_path, size, bad_crc):
    plain = tmp_path / "info.json"
    before, after = _encode(_info({"dsn": URI, "note": "__FILL__"})).split(b'"__FILL__"')
    with plain.open("wb") as stream:
        stream.write(before + b'"')
        portion = b"neutral " * 8192
        left = size
        while left:
            part = portion[: min(left, len(portion))]
            stream.write(part)
            left -= len(part)
        stream.write(b'"' + after)
    body = plain
    if bad_crc:
        body = tmp_path / "info.gz"
        with plain.open("rb") as source, gzip.open(body, "wb") as destination:
            shutil.copyfileobj(source, destination, 65_536)
        with body.open("r+b") as stream:
            stream.seek(-8, 2)
            byte = stream.read(1)
            stream.seek(-1, 1)
            stream.write(bytes([byte[0] ^ 1]))
    calls = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            self.connection.settimeout(0.1)

        def log_message(self, *_args):
            pass

        def do_GET(self):
            calls.append(("GET", self.path, self.headers.get("api-key")))
            assert self.path == "/owned/collections/qa-selected" and self.headers.get("api-key") == KEY
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(body.stat().st_size))
            if self.headers.get("Connection", "").lower() == "close":
                self.send_header("Connection", "close")
            if bad_crc:
                self.send_header("Content-Encoding", "gzip")
            self.end_headers()
            try:
                with body.open("rb") as source:
                    shutil.copyfileobj(source, self.wfile, 65_536)
            except (OSError, ConnectionError):
                pass  # a capped first response correctly closes its connection

        def do_POST(self):
            calls.append(("POST", self.path, self.headers.get("api-key")))
            assert self.path == "/owned/collections/qa-selected/points/scroll"
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            payload = _encode({"status": "ok", "result": {"points": [], "next_page_offset": None}})
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    pool = HttpSessionPool(timeout=5, retries=0, insecure=True)
    ctx = _context(pool)
    ctx.host, ctx.port = server.server_address[0], server.server_address[1]
    ctx.args.timeout = 5
    ctx.args.discover_time = 60
    state = ctx.lifecycle_state
    state.host, state.port, state.origin_resolved = ctx.host, ctx.port, True
    state.readonly_discovery = True
    target = SimpleNamespace(scheme="http", path="/owned")
    try:
        with http_target_context(target, route_state=state, api_prefixes=("/collections", "/service/info")):
            result = actions.collect_qdrant_data(ctx, _prior(["qa-selected"]), _options())
        findings = result["content_discovery"]["findings"]
        assert [_text(finding["value"]) for finding in findings] == [URI], (
            result.get("payload_discovery_errors"),
            calls,
        )
        assert findings[0]["object_path"] == "$.collection.qa-selected.info.config.metadata.dsn"
        source = next(row for row in result["content_discovery"]["sources"] if row["id"] == "qdrant.collection_info")
        assert source["read"] == int(not bad_crc) and source["complete"] is (not bad_crc)
        assert len([row for row in calls if row[0] == "GET"]) == (2 if size > 10 * 1024 * 1024 else 1)
        assert all(row[2] == KEY for row in calls)
        assert len([row for row in calls if row[0] == "POST"]) == 1
        if not bad_crc:
            raw = result["collection_dump_items"][0]["info_raw"]
            digest = hashlib.sha256()
            for chunk in raw.iter_text_chunks() if isinstance(raw, DiskBackedText) else (raw,):
                digest.update(chunk.encode())
            with plain.open("rb") as stream:
                assert digest.hexdigest() == hashlib.file_digest(stream, "sha256").hexdigest()
        else:
            assert result["content_discovery"]["status"] == "partial"
    finally:
        state.close()
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)
        assert not worker.is_alive()


def test_initial_info_redirect_does_not_send_api_key_to_another_origin():
    foreign_calls = []

    class Foreign(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            foreign_calls.append(self.headers.get("api-key"))
            body = _encode(_info({"dsn": URI}))
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    foreign = ThreadingHTTPServer(("127.0.0.1", 0), Foreign)

    class Origin(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{foreign.server_port}/foreign-info")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            body = _encode({"status": "ok", "result": {"points": [], "next_page_offset": None}})
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (origin, foreign)]
    for thread in threads:
        thread.start()
    pool = HttpSessionPool(timeout=2, retries=0, insecure=True)
    ctx = _context(pool)
    ctx.host, ctx.port = "127.0.0.1", origin.server_port
    state = ctx.lifecycle_state
    state.host, state.port, state.origin_resolved, state.readonly_discovery = ctx.host, ctx.port, True, True
    try:
        result = actions.collect_qdrant_data(ctx, _prior(["qa-selected"]), _options())
        assert foreign_calls == []
        assert result["content_discovery"]["findings"] == []
        assert result["content_discovery"]["status"] == "partial"
        assert any("redirect" in reason.lower() for reason in result["content_discovery"]["partial_reasons"])
        assert (state.host, state.port) == ("127.0.0.1", origin.server_port)
    finally:
        state.close()
        for server in (origin, foreign):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=2)
            assert not thread.is_alive()
