"""Native read-only POSTs fall back on the same response, never a second write."""

from __future__ import annotations

import ast
import asyncio
import gzip
import inspect
import ssl
import textwrap
from contextlib import closing
from types import SimpleNamespace

import pytest

from redposture_core.clients.foreign_protocol import foreign_resp_line
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.clients.scan_api_async import ApiBeforeExchangeFallback, NativeApiHttp
from redposture_core.clients.tls_cache import shared_client_ssl_context

BODY = b'{"value":"wire-confirmed"}'
POST = b'{"jsonrpc":"2.0","method":"apiinfo.version","params":[],"id":1}'


def frame(kind):
    if kind == "large_headers":
        return (
            b"HTTP/1.1 200 OK\r\nX-One: "
            + b"a" * 40000
            + b"\r\nX-Two: "
            + b"b" * 40000
            + b"\r\nContent-Length: "
            + str(len(BODY)).encode()
            + b"\r\nConnection: close\r\n\r\n"
            + BODY
        )
    if kind == "long_chunk_gzip":
        payload = gzip.compress(BODY)
        return (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n"
            + f"{len(payload):x};".encode()
            + b"x" * 160
            + b"\r\n"
            + payload
            + b"\r\n0\r\n\r\n"
        )
    if kind == "long_trailers":
        return (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            + f"{len(BODY):x}\r\n".encode()
            + BODY
            + b"\r\n0\r\nX-One: "
            + b"a" * 40000
            + b"\r\nX-Two: "
            + b"b" * 40000
            + b"\r\n\r\n"
        )
    if kind == "duplicate_length":
        value = str(len(BODY)).encode()
        return (
            b"HTTP/1.1 200 OK\r\nContent-Length: "
            + value
            + b"\r\nContent-Length: "
            + value
            + b"\r\nConnection: close\r\n\r\n"
            + BODY
        )
    if kind == "identity_encoding":
        return (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\nContent-Length: "
            + str(len(BODY)).encode()
            + b"\r\nConnection: close\r\n\r\n"
            + BODY
        )
    if kind == "redirect":
        return b"HTTP/1.1 302 Found\r\nLocation: /must-not-follow\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    if kind == "incomplete":
        return b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n" + BODY
    if kind == "eof":
        return b""
    if kind == "resp":
        return b"-ERR unknown command 'POST'\r\n"
    if kind == "resp_partial":
        return b"-ERR unknown command 'POST'"
    if kind == "close_delimited":
        return b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + BODY
    final = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(BODY)).encode() + b"\r\nConnection: close\r\n\r\n" + BODY
    return b"HTTP/1.1 100 Continue\r\nX-Probe: yes\r\n\r\n" * 3 + final if kind == "interim" else final


async def read_request(reader):
    raw = await reader.readuntil(b"\r\n\r\n")
    headers = {
        line.split(b":", 1)[0].lower(): line.split(b":", 1)[1].strip()
        for line in raw.split(b"\r\n")[1:]
        if b":" in line
    }
    body = await reader.readexactly(int(headers.get(b"content-length", b"0")))
    return raw, body


async def close_writer(writer):
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        # Reset/broken pipe is expected when the client times out/cancels or
        # discards an orderly TLS close. Payload and request assertions remain.
        pass


@pytest.mark.parametrize(
    "kind",
    [
        "fixed",
        "interim",
        "large_headers",
        "long_chunk_gzip",
        "long_trailers",
        "duplicate_length",
        "identity_encoding",
        "redirect",
        "close_delimited",
        "incomplete",
        "eof",
        "resp",
        "resp_partial",
    ],
)
def test_original_sync_and_native_post_results_match_and_each_sends_once(kind):
    async def run():
        requests = []
        handlers = set()

        async def serve(reader, writer):
            task = asyncio.current_task()
            handlers.add(task)
            try:
                requests.append(await read_request(reader))
                payload = frame(kind)
                # Fragment the header, status and chunk boundaries across reads.
                for offset in range(0, len(payload), 997):
                    writer.write(payload[offset : offset + 997])
                    await writer.drain()
                    await asyncio.sleep(0)
            except (OSError, ConnectionError):
                pass
            finally:
                await close_writer(writer)
                handlers.discard(task)

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/api_jsonrpc.php"
        async with server, NativeApiHttp(args=SimpleNamespace(), timeout=0.5) as native:
            actual = await native.request_once("POST", url, body=POST, response_size_cap=8192)
            assert len(requests) == 1 and requests[0][1] == POST
            if kind in {"large_headers", "long_chunk_gzip", "long_trailers", "duplicate_length", "identity_encoding"}:
                assert native.stdlib_fallbacks == 1

            def original():
                with closing(HttpSessionPool(timeout=0.5, retries=9)) as sync:
                    return sync.request_once("POST", url, body=POST, response_size_cap=8192)

            expected = await asyncio.to_thread(original)
            assert len(requests) == 2 and all(body == POST for _, body in requests)
            assert all(raw.startswith(b"POST /api_jsonrpc.php HTTP/1.1\r\n") for raw, _ in requests)
            assert (actual.status, actual.body, actual.headers, actual.truncated, actual.foreign_protocol) == (
                expected.status,
                expected.body,
                expected.headers,
                expected.truncated,
                expected.foreign_protocol,
            )
            assert bool(actual.error) == bool(expected.error)
            assert actual.redirect_history == expected.redirect_history == ()
            assert native._stats["requests"] == 1
            if kind == "resp":
                assert actual.foreign_protocol == foreign_resp_line(frame(kind))
            if handlers:
                await asyncio.gather(*handlers)
        assert not native._io.sockets and native._capture is None

    asyncio.run(run())


def test_same_socket_fallback_source_contains_no_network_write_or_request_replay():
    tree = ast.parse(textwrap.dedent(inspect.getsource(NativeApiHttp._stdlib_response)))
    calls = {
        node.func.attr for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert not calls & {"write", "drain", "send", "sendall", "request", "request_once", "_once"}
    assert "read" in calls


def test_cancellation_during_spooled_fallback_closes_capture_and_original_socket():
    async def run():
        accepted = asyncio.Event()
        closed = asyncio.Event()
        requests = []

        async def serve(reader, writer):
            try:
                requests.append(await read_request(reader))
                writer.write(b"HTTP/1.1 200 OK\r\nX-One: " + b"a" * 40000 + b"\r\nX-Two: " + b"b" * 30000)
                await writer.drain()
                accepted.set()
                assert await reader.read() == b""
            finally:
                await close_writer(writer)
                closed.set()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/api_jsonrpc.php"
        async with server, NativeApiHttp(args=SimpleNamespace(), timeout=3) as native:
            task = asyncio.create_task(native.request_once("POST", url, body=POST))
            await asyncio.wait_for(accepted.wait(), 1)
            # Give the native reader a chance to enter its >64k stdlib fallback.
            for _ in range(100):
                if native.stdlib_fallbacks:
                    break
                await asyncio.sleep(0.001)
            assert native.stdlib_fallbacks == 1
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            await asyncio.wait_for(closed.wait(), 1)
            assert len(requests) == 1 and not native._io.sockets and native._capture is None

    asyncio.run(run())


@pytest.mark.parametrize("field,value", [("_proxy_config", object()), ("_disable_async_detection", True)])
def test_existing_native_runtime_guards_apply_before_connecting(field, value):
    async def run():
        with pytest.raises(ApiBeforeExchangeFallback):
            NativeApiHttp(args=SimpleNamespace(**{field: value}), timeout=0.5)

    asyncio.run(run())


def test_socket_interposer_environment_guard_is_not_bypassed(monkeypatch):
    monkeypatch.setenv("DYLD_INSERT_LIBRARIES", "/fixture/never-loaded-in-this-process")

    async def run():
        with pytest.raises(ApiBeforeExchangeFallback):
            NativeApiHttp(args=SimpleNamespace(), timeout=0.5)

    asyncio.run(run())


def test_explicit_timeout_is_one_budget_and_never_retries_post():
    async def run():
        requests = []
        closed = asyncio.Event()

        async def serve(reader, writer):
            try:
                requests.append(await read_request(reader))
                await reader.read()
            finally:
                await close_writer(writer)
                closed.set()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/api_jsonrpc.php"
        async with server, NativeApiHttp(args=SimpleNamespace(retries=9), timeout=1) as native:
            response = await native.request_once("POST", url, body=POST, timeout=0.05)
            assert response.status == 0 and response.error
            await asyncio.wait_for(closed.wait(), 1)
            assert len(requests) == 1 and native._stats["requests"] == 1

    asyncio.run(run())


def test_tls_context_and_hostname_are_shared_with_original_reader(mtls_material):
    async def run():
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(mtls_material["server_cert"], mtls_material["server_key"])
        client_context = shared_client_ssl_context(insecure=False, ca_file=str(mtls_material["ca_cert"]))
        seen = []

        async def serve(reader, writer):
            try:
                seen.append(await read_request(reader))
                writer.write(frame("fixed"))
                await writer.drain()
            finally:
                await close_writer(writer)

        server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server_context)
        url = f"https://localhost:{server.sockets[0].getsockname()[1]}/api_jsonrpc.php"
        async with server, NativeApiHttp(args=SimpleNamespace(), timeout=1, ssl_context=client_context) as native:
            response = await native.request_once("POST", url, body=POST)
            assert response.status == 200 and response.body == BODY and len(seen) == 1
        assert not native._io.sockets

    asyncio.run(run())


@pytest.mark.parametrize("tls", [False, True])
def test_closed_idle_keepalive_is_reconnected_before_next_post_without_replay(tls, mtls_material):
    async def run():
        server_context = None
        client_context = None
        if tls:
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(mtls_material["server_cert"], mtls_material["server_key"])
            client_context = shared_client_ssl_context(insecure=False, ca_file=str(mtls_material["ca_cert"]))
        requests = []
        closing_first = asyncio.Event()
        handlers = set()

        async def serve(reader, writer):
            task = asyncio.current_task()
            handlers.add(task)
            try:
                requests.append(await read_request(reader))
                # The peer omits Connection:close, then closes while idle.
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(BODY)).encode() + b"\r\n\r\n" + BODY)
                await writer.drain()
                writer.close()
                if len(requests) == 1:
                    closing_first.set()
                await close_writer(writer)
            finally:
                writer.close()
                handlers.discard(task)

        server = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server_context)
        url = f"{'https' if tls else 'http'}://localhost:{server.sockets[0].getsockname()[1]}/api_jsonrpc.php"
        async with server, NativeApiHttp(args=SimpleNamespace(), timeout=1, ssl_context=client_context) as native:
            first = await native.request_once("POST", url, body=POST)
            await asyncio.wait_for(closing_first.wait(), 1)
            # Ensure the orderly close/close_notify has reached the socket.
            await asyncio.sleep(0.02)
            second = await native.request_once("POST", url, body=POST)
            assert first.body == second.body == BODY and first.status == second.status == 200
            assert len(requests) == 2 and all(body == POST for _, body in requests)
            assert native._stats["connections"] == 2 and native._stats["requests"] == 2
        if handlers:
            await asyncio.gather(*handlers)

    asyncio.run(run())


def test_explicit_timeout_is_updated_on_a_reused_socket_before_network_io():
    async def run():
        requests = []
        closed = asyncio.Event()

        async def serve(reader, writer):
            try:
                for index in range(2):
                    requests.append(await read_request(reader))
                    if index:
                        await asyncio.sleep(0.12)
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(BODY)).encode() + b"\r\n\r\n" + BODY)
                    await writer.drain()
            finally:
                await close_writer(writer)
                closed.set()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/api_jsonrpc.php"
        async with server, NativeApiHttp(args=SimpleNamespace(), timeout=0.05) as native:
            first = await native.request_once("GET", url)
            second = await native.request_once("GET", url, timeout=1)
            assert first.status == second.status == 200 and second.body == BODY
            assert native._stats["connections"] == 1 and len(requests) == 2
            await asyncio.wait_for(closed.wait(), 1)

    asyncio.run(run())


@pytest.mark.parametrize("fallback", [False, True])
def test_implicit_timeout_is_inactivity_while_explicit_is_one_whole_deadline(fallback):
    async def run():
        requests = []
        handlers = set()

        async def serve(reader, writer):
            task = asyncio.current_task()
            handlers.add(task)
            try:
                requests.append(await read_request(reader))
                length = b"Content-Length: " + str(len(BODY)).encode() + b"\r\n"
                writer.write(
                    b"HTTP/1.1 200 OK\r\n" + length + (length if fallback else b"") + b"Connection: close\r\n\r\n"
                )
                await writer.drain()
                for byte in BODY:
                    writer.write(bytes([byte]))
                    await writer.drain()
                    await asyncio.sleep(0.02)
            except (OSError, ConnectionError):
                pass
            finally:
                await close_writer(writer)
                handlers.discard(task)

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/api_jsonrpc.php"
        async with server, NativeApiHttp(args=SimpleNamespace(), timeout=0.15) as native:
            implicit = await native.request_once("POST", url, body=POST)
            explicit = await native.request_once("POST", url, body=POST, timeout=0.15)
            assert implicit.status == 200 and implicit.body == BODY
            assert explicit.status == 0 and explicit.error
            assert len(requests) == 2 and native._stats["requests"] == 2
        if handlers:
            await asyncio.gather(*handlers)

    asyncio.run(run())
