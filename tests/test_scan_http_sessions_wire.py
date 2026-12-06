"""Real-wire reuse candidate: same reads, fewer connections, exact cleanup.

The model is deliberately separate from a real-product or 50k performance
claim. Its returned counters can be saved by the sequential QA benchmark.
"""

from __future__ import annotations

import asyncio
import json
import ssl
import time
from contextlib import closing
from types import SimpleNamespace

import pytest

from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.clients.scan_api_async import NativeApiHttp
from redposture_core.clients.scan_http_sessions import (
    NativeScanHttpSessions,
    ScanHttpSessionKey,
    SyncScanHttpSessions,
)
from redposture_core.clients.tls_cache import shared_client_ssl_context


def session_key(base, context):
    return ScanHttpSessionKey.create((base,), tls_context=context, route_context=None, timeout=1, retries=0)


async def native_reuse_model(*, reuse, rounds=4, origins=3, server_context=None, client_context=None):
    """Return measured logical-job counters; each job performs two exact reads."""
    seen = []
    connections = []
    handlers = set()
    servers = []

    async def serve(reader, writer):
        task = asyncio.current_task()
        handlers.add(task)
        connections.append(writer.get_extra_info("peername"))
        try:
            while True:
                try:
                    raw = await reader.readuntil(b"\r\n\r\n")
                except asyncio.IncompleteReadError:
                    return
                seen.append(raw)
                path = raw.split(b" ", 2)[1]
                payload = json.dumps({"path": path.decode(), "value": "unchanged"}).encode()
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: must-not-carry=server\r\nContent-Length: "
                    + str(len(payload)).encode()
                    + b"\r\n\r\n"
                    + payload
                )
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()
            handlers.discard(task)

    args = SimpleNamespace()
    manager = NativeScanHttpSessions(
        args=args,
        workers=origins,
        idle_fd_allowance=origins,
        factory=lambda scope: NativeApiHttp(args=args, timeout=scope.timeout, ssl_context=client_context),
    )
    cpu_start, start = time.process_time(), time.monotonic()
    first = None
    results = []
    try:
        for _ in range(origins):
            servers.append(await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server_context))
        bases = [
            f"{'https' if server_context else 'http'}://localhost:{server.sockets[0].getsockname()[1]}/mounted"
            for server in servers
        ]
        for _ in range(rounds):
            for base in bases:
                scope = session_key(base, client_context)
                lease = await manager.acquire(scope) if reuse else None
                client = (
                    lease.client
                    if lease is not None
                    else NativeApiHttp(args=args, timeout=1, ssl_context=client_context)
                )
                try:
                    row = []
                    for endpoint in ("/identity", "/protected"):
                        response = await client.request_once("GET", base + endpoint, headers={"X-Probe": "exact"})
                        row.append((response.status, response.body, response.headers, response.error))
                        if first is None:
                            first = time.monotonic() - start
                    results.append(row)
                finally:
                    if lease is not None:
                        await lease.release()
                    else:
                        await client.close()
        stats = manager.stats()
    finally:
        await manager.close()
        for server in servers:
            server.close()
            await server.wait_closed()
        if handlers:
            await asyncio.wait_for(asyncio.gather(*handlers), 3)
    return {
        "wall": time.monotonic() - start,
        "cpu": time.process_time() - cpu_start,
        "first": first,
        "logical_jobs": rounds * origins,
        "requests": len(seen),
        "connections": len(connections),
        "results": results,
        "trace": [raw.split(b"\r\n", 1)[0] for raw in seen],
        "unexpected_cookie_requests": sum(b"\r\nCookie:" in raw for raw in seen),
        "registry": stats,
    }


@pytest.mark.parametrize("tls", [False, True])
def test_native_reuse_candidate_preserves_all_reads_and_reduces_tcp_tls_handshakes(tls, mtls_material):
    async def run():
        server_context = None
        client_context = None
        if tls:
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(mtls_material["server_cert"], mtls_material["server_key"])
            client_context = shared_client_ssl_context(insecure=False, ca_file=str(mtls_material["ca_cert"]))
        before = await native_reuse_model(reuse=False, server_context=server_context, client_context=client_context)
        after = await native_reuse_model(reuse=True, server_context=server_context, client_context=client_context)
        assert before["results"] == after["results"]
        assert before["trace"] == after["trace"]
        assert before["requests"] == after["requests"] == 24
        assert before["connections"] == 12 and after["connections"] == 3
        assert before["unexpected_cookie_requests"] == after["unexpected_cookie_requests"] == 0
        assert after["registry"]["hits"] == 9 and after["registry"]["active"] == 0

    asyncio.run(run())


def test_sync_reuse_candidate_keeps_wire_headers_and_closes_before_foreign_protocol():
    async def run():
        requests = []
        connections = []
        handlers = set()

        async def serve(reader, writer):
            task = asyncio.current_task()
            handlers.add(task)
            connections.append(writer.get_extra_info("peername"))
            try:
                while True:
                    try:
                        requests.append(await reader.readuntil(b"\r\n\r\n"))
                    except asyncio.IncompleteReadError:
                        return
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()
                handlers.discard(task)

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        base = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        scope = session_key(base, None)

        def work():
            manager = SyncScanHttpSessions(
                args=SimpleNamespace(),
                workers=1,
                idle_fd_allowance=2,
                factory=lambda key: HttpSessionPool(timeout=key.timeout),
            )
            with closing(manager):
                for _ in range(3):
                    with manager.acquire(scope) as client:
                        response = client.request_once("GET", base + "/identity")
                        assert response.status == 200 and response.body == b"ok"
                assert manager.stats()["hits"] == 2
                # The next detector may speak a non-HTTP protocol. Nothing
                # from this registry is allowed to hold the endpoint open.
                manager.invalidate(scope.endpoint)
                assert manager.stats()["idle"] == 0

        async with server:
            await asyncio.to_thread(work)
            if handlers:
                await asyncio.wait_for(asyncio.gather(*handlers), 2)
        assert len(connections) == 1 and len(requests) == 3
        assert all(raw.startswith(b"GET /identity HTTP/1.1\r\n") for raw in requests)

    asyncio.run(run())
