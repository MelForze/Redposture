"""Native HTTP framing/evidence and exact transport ownership."""

from __future__ import annotations

import asyncio
import ssl
from contextlib import closing

import pytest

from redposture_core.clients.async_http_detect import AsyncDetectionHttp
from redposture_core.clients.http_handoff import HttpHandoffBudget, RetainedDetectionHttp
from redposture_core.clients.http_session import HttpSessionPool
from tests.test_http_detect_handoff import peer
from tests.test_http_tls_shaping import foreign_tls_peer


@pytest.mark.parametrize("retained", [False, True])
def test_native_fragment_and_target_resp_do_not_need_executor(retained, monkeypatch):
    with foreign_tls_peer() as (url, seen):

        async def run():
            monkeypatch.setattr(
                asyncio.get_running_loop(), "run_in_executor", lambda *a, **k: pytest.fail("blocking native TLS")
            )
            options = dict(timeout=0.2, retries=0, max_bytes=1024, ssl_context=ssl._create_unverified_context())
            client = (
                RetainedDetectionHttp(budget=HttpHandoffBudget(1), **options)
                if retained
                else AsyncDetectionHttp(**options)
            )
            async with client:
                response = await client.get(url)
            return response

        response = asyncio.run(run())
    assert len(seen) == 1 and int.from_bytes(seen[0][3:5], "big") == 266
    assert response.status == 0 and response.foreign_protocol == "resp_unknown_command"


def test_native_engine_is_preserved_in_detect_to_auth_handoff(mtls_material, monkeypatch):
    with peer(secure=True, material=mtls_material) as (url, connections, requests):
        with closing(HttpSessionPool(timeout=1, insecure=True)) as pool:

            async def run():
                monkeypatch.setattr(
                    asyncio.get_running_loop(), "run_in_executor", lambda *a, **k: pytest.fail("executor")
                )
                async with RetainedDetectionHttp(
                    timeout=1,
                    retries=0,
                    max_bytes=1024,
                    budget=HttpHandoffBudget(1),
                    ssl_context=pool._target_context(),
                ) as client:
                    client._pool = pool
                    r = await client.get(url + "/detect")
                    assert r.status == 200
                    sock = client._connection[2].sock
                    assert hasattr(sock, "_ssl"), "native TLS still lacks record control"
                    engine = sock._ssl
                    assert client.handoff()
                    assert next(iter(pool._connections)).sock._ssl is engine

            asyncio.run(run())
            assert pool.request("GET", url + "/auth").status == 200
    assert len(connections) == 1 and [x[0] for x in requests] == ["/detect", "/auth"]


@pytest.mark.parametrize("retained", [False, True])
def test_close_wakes_pending_native_tls_read_without_waiting_for_service_timeout(mtls_material, retained):
    async def run():
        received, finish = asyncio.Event(), asyncio.Event()
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(mtls_material["server_cert"], mtls_material["server_key"])

        async def handler(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                received.set()
                await finish.wait()
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

        server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=server_context)
        async with server:
            opts = dict(timeout=30, retries=0, max_bytes=1024, ssl_context=ssl._create_unverified_context())
            client = (
                RetainedDetectionHttp(budget=HttpHandoffBudget(1), **opts) if retained else AsyncDetectionHttp(**opts)
            )
            task = asyncio.create_task(client.get(f"https://127.0.0.1:{server.sockets[0].getsockname()[1]}/"))
            try:
                await asyncio.wait_for(received.wait(), 1)
                await client.close()
                response = await asyncio.wait_for(task, 0.2)
                assert response.status == 0 and client._connection is None
            finally:
                finish.set()
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                await client.close()

    asyncio.run(run())


def test_native_http_close_resolves_owned_waits_without_an_os_readiness_notification(monkeypatch):
    import socket

    from redposture_core.clients.native_http_tls import NativeHttpIO

    async def run():
        io = NativeHttpIO()
        left, right = socket.socketpair()
        left.setblocking(False)
        registered = {}
        monkeypatch.setattr(io.loop, "add_reader", lambda fd, callback: registered.setdefault(fd, callback))
        monkeypatch.setattr(io.loop, "remove_reader", lambda fd: registered.pop(fd, None))
        io.sockets[left] = 30
        task = asyncio.create_task(io._ready(left))
        try:
            await asyncio.sleep(0)
            assert registered
            io.close()
            await asyncio.sleep(0)
            assert task.done(), "cleanup still depends on the OS notifying a closed descriptor"
            with pytest.raises(ConnectionError):
                await task
            assert not registered
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            io.close()
            right.close()

    asyncio.run(run())


def test_native_api_tls_foreign_proof_before_http_request(monkeypatch):
    from types import SimpleNamespace

    from redposture_core.clients.scan_api_async import NativeApiHttp

    with foreign_tls_peer() as (url, seen):

        async def run():
            monkeypatch.setattr(asyncio.get_running_loop(), "run_in_executor", lambda *a, **k: pytest.fail("executor"))
            async with NativeApiHttp(
                args=SimpleNamespace(_proxy_config=None), timeout=0.2, ssl_context=ssl._create_unverified_context()
            ) as client:
                return await client.request_once("GET", url)

        response = asyncio.run(run())
    assert len(seen) == 1 and int.from_bytes(seen[0][3:5], "big") == 266
    assert response.status == 0 and response.foreign_protocol == "resp_unknown_command"


def test_native_tls_partial_writes_keep_exact_plaintext_after_readiness_yields(mtls_material):
    import hashlib

    from redposture_core.clients.native_http_tls import NativeHttpIO

    async def run():
        payload = bytes(range(256)) * 2048
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(mtls_material["server_cert"], mtls_material["server_key"])
        received, stopped = [], asyncio.Event()

        async def handler(reader, writer):
            try:
                header = await reader.readuntil(b"\r\n\r\n")
                assert f"Content-Length: {len(payload)}\r\n".encode() in header
                received.append(await reader.readexactly(len(payload)))
                writer.write(hashlib.sha256(received[0]).hexdigest().encode())
                await writer.drain()
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
                stopped.set()

        server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=context)
        async with server:
            io = NativeHttpIO()
            sock = await io.open(("127.0.0.1", server.sockets[0].getsockname()[1]), 3)
            tls = await io.wrap(ssl._create_unverified_context(), sock, server_hostname="localhost")
            raw = tls._raw

            class Partial:
                calls = 0

                def __getattr__(self, name):
                    return getattr(raw, name)

                def send(self, data):
                    self.calls += 1
                    if self.calls % 3 == 0:
                        raise BlockingIOError()
                    return raw.send(data[:997])

            partial = Partial()
            tls._raw = partial
            try:
                request = f"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {len(payload)}\r\n\r\n".encode()
                await io.sendall(tls, request + payload)
                digest = bytearray()
                while len(digest) < 64:
                    digest.extend(await io.recv(tls, 64 - len(digest)))
                assert bytes(digest) == hashlib.sha256(payload).hexdigest().encode()
                assert received == [payload] and partial.calls > 100
                io.close()
                await asyncio.wait_for(stopped.wait(), 1)
            finally:
                io.close()

    asyncio.run(run())


@pytest.mark.parametrize("cancel", [False, True])
def test_native_tls_incomplete_handshake_timeout_or_cancel_cleans_readiness(cancel):
    from redposture_core.clients.native_http_tls import NativeHttpIO

    async def run():
        received, finish, stopped = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def handler(reader, writer):
            try:
                assert await reader.read(1024)
                received.set()
                await finish.wait()
            finally:
                writer.close()
                await writer.wait_closed()
                stopped.set()

        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        async with server:
            io = NativeHttpIO()
            sock = await io.open(("127.0.0.1", server.sockets[0].getsockname()[1]), 0.1 if not cancel else 30)
            task = asyncio.create_task(io.wrap(ssl._create_unverified_context(), sock, server_hostname="localhost"))
            try:
                await asyncio.wait_for(received.wait(), 1)
                if cancel:
                    task.cancel()
                with pytest.raises(asyncio.CancelledError if cancel else TimeoutError):
                    await asyncio.wait_for(task, 0.5)
                assert not io.sockets and not io._waits and sock.fileno() == -1
            finally:
                finish.set()
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                io.close()
                await asyncio.wait_for(stopped.wait(), 1)

    asyncio.run(run())


def test_native_unshapable_first_flight_delegates_on_same_tcp_before_send(mtls_material, monkeypatch):
    from redposture_core.clients import http_tls

    def decline(_data):
        raise http_tls.HelloNotFragmented("control: no bytes sent")

    monkeypatch.setattr(http_tls, "fragment_client_hello", decline)
    with peer(secure=True, material=mtls_material) as (url, connections, requests):

        async def run():
            async with RetainedDetectionHttp(
                budget=HttpHandoffBudget(1),
                timeout=1,
                retries=0,
                max_bytes=1024,
                ssl_context=ssl._create_unverified_context(),
            ) as client:
                result = await client.get(url + "/detect")
                assert isinstance(client._connection[2].sock, ssl.SSLSocket)
                return result

        result = asyncio.run(run())
    assert result.status == 200 and len(connections) == 1 and len(requests) == 1


@pytest.mark.parametrize("flavor", ["standard", "retained", "api"])
@pytest.mark.parametrize(
    "reply",
    [
        b"-ERR unknown command '\x16\x03\x01\x01', with args beginning with: ",
        b"-ERR unknown command 'GET', with args beginning with: \r\n",
        b"-NOAUTH Authentication required\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        b"-ERR unknown command " + b"x" * 5000 + b"\r\n",
    ],
)
def test_native_unbound_partial_or_auth_gate_is_never_foreign_proof(flavor, reply):
    from types import SimpleNamespace

    from redposture_core.clients.scan_api_async import NativeApiHttp

    with foreign_tls_peer(reply) as (url, _):

        async def run():
            options = dict(timeout=0.1, ssl_context=ssl._create_unverified_context())
            client = (
                NativeApiHttp(args=SimpleNamespace(_proxy_config=None), **options)
                if flavor == "api"
                else RetainedDetectionHttp(budget=HttpHandoffBudget(1), retries=0, max_bytes=1024, **options)
                if flavor == "retained"
                else AsyncDetectionHttp(retries=0, max_bytes=1024, **options)
            )
            async with client:
                return await client.request_once("GET", url) if flavor == "api" else await client.get(url)

        response = asyncio.run(run())
    assert response.status == 0 and response.foreign_protocol is None
