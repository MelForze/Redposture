"""Opt-in real-wire regressions for request isolation after HTTP failures."""

from __future__ import annotations

import asyncio
import os
import threading
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run HTTP recovery regressions", allow_module_level=True)

from redposture_core.clients.async_http_detect import AsyncDetectionHttp  # noqa: E402
from redposture_core.clients.http_session import HttpSessionPool  # noqa: E402


@contextmanager
def sync_peer():
    requests: list[tuple[object, str]] = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            requests.append((self.connection, self.path))
            if self.path == "/short":
                payload = b"partial-response"
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload) + 32))
                self.send_header("Connection", "close")
                self.end_headers()
                self.close_connection = True
                try:
                    self.wfile.write(payload)
                    self.wfile.flush()
                except OSError:
                    pass
                return
            if self.path == "/cancel":
                payload = b"callback-cancel-fixture-" * 1024
            elif self.path == "/bad-gzip":
                payload = b"not-a-gzip-member"
            else:
                payload = b'{"path":"/good","value":"isolated"}'
            self.send_response(200)
            if self.path == "/bad-gzip":
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            try:
                self.wfile.write(payload)
                self.wfile.flush()
            except OSError:
                pass

        def log_message(self, *_args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


def test_sync_truncated_stream_then_valid_request_uses_fresh_connection() -> None:
    with sync_peer() as (base, requests):
        chunks: list[bytes] = []
        with closing(HttpSessionPool(timeout=1)) as pool:
            failed = pool.request_stream("GET", base + "/short", on_chunk=chunks.append, follow_redirects_enabled=False)
            recovered = pool.request_once("GET", base + "/good")

        assert failed.status == 200 and failed.error and failed.truncated
        assert b"".join(chunks) == b"partial-response"
        assert recovered.status == 200 and recovered.error is None and not recovered.truncated
        assert recovered.body == b'{"path":"/good","value":"isolated"}'
        assert [path for _connection, path in requests] == ["/short", "/good"]
        assert requests[0][0] is not requests[1][0]


def test_sync_stream_callback_failure_then_valid_request_does_not_reuse_poisoned_socket() -> None:
    with sync_peer() as (base, requests):
        calls: list[bytes] = []

        def cancel_after_first_chunk(chunk: bytes) -> None:
            calls.append(chunk)
            raise OSError("fixture sink cancelled")

        with closing(HttpSessionPool(timeout=1)) as pool:
            failed = pool.request_stream(
                "GET",
                base + "/cancel",
                on_chunk=cancel_after_first_chunk,
                chunk_size=16,
                follow_redirects_enabled=False,
            )
            recovered = pool.request_once("GET", base + "/good")

        assert failed.status == 200 and failed.error and failed.truncated
        assert len(calls) == 1 and calls[0]
        assert recovered.status == 200 and recovered.body == b'{"path":"/good","value":"isolated"}'
        assert [path for _connection, path in requests] == ["/cancel", "/good"]
        assert requests[0][0] is not requests[1][0]


def test_sync_framed_invalid_gzip_keeps_connection_reusable_for_next_response() -> None:
    with sync_peer() as (base, requests):
        with closing(HttpSessionPool(timeout=1)) as pool:
            malformed = pool.request_once("GET", base + "/bad-gzip")
            recovered = pool.request_once("GET", base + "/good")
            stats = pool.stats()

        assert malformed.status == 200 and malformed.error == "invalid gzip HTTP response"
        assert not malformed.truncated
        assert recovered.status == 200 and recovered.error is None
        assert recovered.body == b'{"path":"/good","value":"isolated"}'
        assert [path for _connection, path in requests] == ["/bad-gzip", "/good"]
        assert requests[0][0] is requests[1][0]
        assert stats["connections"] == 1 and stats["reused"] == 1


def test_async_incomplete_response_then_valid_request_isolated_on_new_connection() -> None:
    async def scenario() -> None:
        connections: list[object] = []
        requests: list[tuple[object, bytes]] = []

        async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            connections.append(writer)
            try:
                raw = await reader.readuntil(b"\r\n\r\n")
                path = raw.split(b" ", 2)[1]
                requests.append((writer, path))
                if path == b"/short":
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\nConnection: close\r\n\r\npartial-response")
                    await writer.drain()
                    return
                payload = b'{"path":"/good","value":"isolated"}'
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Length: "
                    + str(len(payload)).encode()
                    + b"\r\nConnection: close\r\n\r\n"
                    + payload
                )
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server, AsyncDetectionHttp(timeout=1, retries=0, max_bytes=1024) as client:
            failed = await client.get(f"http://127.0.0.1:{port}/short")
            recovered = await client.get(f"http://127.0.0.1:{port}/good")
            stats = client.stats()

        assert failed.status == 0 and failed.error and not failed.body
        assert recovered.status == 200 and recovered.error is None and not recovered.truncated
        assert recovered.body == b'{"path":"/good","value":"isolated"}'
        assert [path for _connection, path in requests] == [b"/short", b"/good"]
        assert requests[0][0] is not requests[1][0]
        assert stats["connections"] == 2 and stats["reused"] == 0

    asyncio.run(scenario())


def test_async_success_control_reuses_one_connection_without_mixing_bodies() -> None:
    async def scenario() -> None:
        connections: list[object] = []
        requests: list[bytes] = []

        async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            connections.append(writer)
            try:
                while True:
                    try:
                        raw = await reader.readuntil(b"\r\n\r\n")
                    except asyncio.IncompleteReadError:
                        return
                    path = raw.split(b" ", 2)[1]
                    requests.append(path)
                    payload = b'{"path":"' + path + b'","value":"clean"}'
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(payload)).encode() + b"\r\n\r\n" + payload
                    )
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        async with server, AsyncDetectionHttp(timeout=1, retries=0, max_bytes=1024) as client:
            first = await client.get(f"http://127.0.0.1:{port}/one")
            second = await client.get(f"http://127.0.0.1:{port}/two")
            stats = client.stats()

        assert first.status == second.status == 200
        assert first.body == b'{"path":"/one","value":"clean"}'
        assert second.body == b'{"path":"/two","value":"clean"}'
        assert requests == [b"/one", b"/two"] and len(connections) == 1
        assert stats["connections"] == 1 and stats["reused"] == 1

    asyncio.run(scenario())


def test_async_framed_invalid_gzip_keeps_connection_reusable_for_next_response() -> None:
    async def scenario() -> None:
        requests: list[tuple[object, bytes]] = []
        first_response_sent = asyncio.Event()
        peer_done = asyncio.Event()

        async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while True:
                    try:
                        raw = await reader.readuntil(b"\r\n\r\n")
                    except asyncio.IncompleteReadError:
                        return
                    path = raw.split(b" ", 2)[1]
                    requests.append((writer, path))
                    if path == b"/bad-gzip":
                        payload = b"not-a-gzip-member"
                        headers = b"Content-Encoding: gzip\r\n"
                    else:
                        payload = b'{"path":"/good","value":"isolated"}'
                        headers = b""
                    writer.write(
                        b"HTTP/1.1 200 OK\r\n"
                        + headers
                        + b"Content-Length: "
                        + str(len(payload)).encode()
                        + b"\r\n\r\n"
                        + payload
                    )
                    await writer.drain()
                    if path == b"/bad-gzip":
                        first_response_sent.set()
            finally:
                writer.close()
                await writer.wait_closed()
                peer_done.set()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            async with AsyncDetectionHttp(timeout=1, retries=0, max_bytes=1024) as client:
                malformed = await client.get(f"http://127.0.0.1:{port}/bad-gzip")
                await asyncio.wait_for(first_response_sent.wait(), 1)
                recovered = await client.get(f"http://127.0.0.1:{port}/good")
                stats = client.stats()

            assert malformed.status == 200 and malformed.error == "invalid gzip HTTP response"
            assert not malformed.truncated
            assert recovered.status == 200 and recovered.error is None
            assert recovered.body == b'{"path":"/good","value":"isolated"}'
            assert [path for _connection, path in requests] == [b"/bad-gzip", b"/good"]
            assert requests[0][0] is requests[1][0]
            assert stats["connections"] == 1 and stats["reused"] == 1
        finally:
            server.close()
            await server.wait_closed()
            await asyncio.wait_for(peer_done.wait(), 1)

    asyncio.run(scenario())


def test_async_cancelled_mid_response_then_valid_request_uses_fresh_connection() -> None:
    async def scenario() -> None:
        requests: list[tuple[object, bytes]] = []
        partial_response_sent = asyncio.Event()
        cancelled_peer_closed = asyncio.Event()
        peer_tasks: set[asyncio.Task[object]] = set()

        async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            task = asyncio.current_task()
            if task is not None:
                peer_tasks.add(task)
                task.add_done_callback(peer_tasks.discard)
            try:
                while True:
                    try:
                        raw = await reader.readuntil(b"\r\n\r\n")
                    except asyncio.IncompleteReadError:
                        return
                    path = raw.split(b" ", 2)[1]
                    requests.append((writer, path))
                    if path == b"/cancel":
                        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial-response")
                        await writer.drain()
                        partial_response_sent.set()
                        try:
                            await reader.read()
                        except ConnectionResetError:
                            pass
                        finally:
                            cancelled_peer_closed.set()
                        return
                    payload = b'{"path":"/good","value":"isolated"}'
                    writer.write(
                        b"HTTP/1.1 200 OK\r\nContent-Length: "
                        + str(len(payload)).encode()
                        + b"\r\nConnection: close\r\n\r\n"
                        + payload
                    )
                    await writer.drain()
                    return
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except ConnectionResetError:
                    # The client deliberately aborts the incomplete response.
                    pass

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            async with AsyncDetectionHttp(timeout=1, retries=0, max_bytes=1024) as client:
                pending = asyncio.create_task(client.get(f"http://127.0.0.1:{port}/cancel"))
                await asyncio.wait_for(partial_response_sent.wait(), 1)
                pending.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await pending
                await asyncio.wait_for(cancelled_peer_closed.wait(), 1)

                recovered = await client.get(f"http://127.0.0.1:{port}/good")
                stats = client.stats()

            assert recovered.status == 200 and recovered.error is None and not recovered.truncated
            assert recovered.body == b'{"path":"/good","value":"isolated"}'
            assert [path for _connection, path in requests] == [b"/cancel", b"/good"]
            assert requests[0][0] is not requests[1][0]
            assert stats["connections"] == 2 and stats["reused"] == 0
        finally:
            server.close()
            await server.wait_closed()
            if peer_tasks:
                await asyncio.wait_for(asyncio.gather(*tuple(peer_tasks), return_exceptions=True), 1)

    asyncio.run(scenario())
