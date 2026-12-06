"""QA candidate parity: route bytes, target DNS/TLS, timeout and cleanup."""

from __future__ import annotations

import asyncio
import socket
import ssl
from contextlib import closing
from pathlib import Path

import pytest

from redposture_core import network_proxy
from redposture_core.clients.async_http_detect import AsyncHttpFallback
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.clients.scan_proxy_async_candidate import (
    CandidateProxyHttp,
    CandidateProxySocketIO,
    proxy_candidate_supported,
)
from redposture_core.network_proxy import ProxyConfig
from tests.test_proxy_end_to_end import _DestinationHandler, _HttpServer, _running, _TunnelProxy


def config(scheme="socks5h", *, port=1080, host="127.0.0.1", username=None, password=None):
    return ProxyConfig(scheme, host, port, username, password, f"{scheme}://{host}:{port}")


class MemorySocket:
    def __init__(self, replies):
        self.pending = bytearray(replies)
        self.sent = []
        self.closed = False

    def sendall(self, data):
        self.sent.append(bytes(data))

    def recv(self, size):
        data = bytes(self.pending[:size])
        del self.pending[:size]
        return data

    def close(self):
        self.closed = True


@pytest.mark.parametrize("scheme", ["socks4", "socks4a", "socks5", "socks5h"])
@pytest.mark.parametrize("host", ["127.0.0.1", "service.remote.test"])
def test_socks_negotiation_has_identical_bytes_to_current_sync_transport(monkeypatch, scheme, host):
    proxy = config(scheme, username="üser", password="päss")
    replies = (
        b"\x00\x5a\x00\x00\x7f\x00\x00\x01"
        if scheme.startswith("socks4")
        else b"\x05\x02\x01\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00"
    )
    sync_socket = MemorySocket(replies)
    monkeypatch.setattr(network_proxy, "_open_proxy_connection", lambda *a: sync_socket)
    assert network_proxy.open_connection_via_proxy(proxy, (host, 8443), timeout=1) is sync_socket
    async_socket = MemorySocket(replies)

    class MemoryIO(CandidateProxySocketIO):
        async def sendall(self, sock, data, *args):
            sock.sendall(data)

        async def recv_exact(self, sock, size):
            data = sock.recv(size)
            assert len(data) == size
            return data

    async def run():
        io = MemoryIO(proxy)
        method = io._socks4 if scheme.startswith("socks4") else io._socks5
        await method(async_socket, host, 8443)

    asyncio.run(run())
    assert async_socket.sent == sync_socket.sent
    assert async_socket.pending == sync_socket.pending == b""


@pytest.mark.parametrize(
    "scheme,host", [("http", "127.0.0.1"), ("https", "127.0.0.1"), ("socks5", "proxy.remote.test")]
)
def test_unsupported_proxy_routes_decline_before_any_socket(scheme, host):
    proxy = config(scheme, host=host)
    assert not proxy_candidate_supported(proxy)
    with pytest.raises(AsyncHttpFallback, match="does not support"):
        CandidateProxyHttp(proxy=proxy, timeout=1, retries=0, max_bytes=1024)


@pytest.mark.parametrize("variable", ["DYLD_INSERT_LIBRARIES", "LD_PRELOAD"])
def test_interposers_are_not_bypassed(monkeypatch, variable):
    monkeypatch.setenv(variable, "qa-interposer")
    assert not proxy_candidate_supported(config())


@pytest.mark.parametrize("scheme", ["socks5", "socks5h"])
def test_real_socks_remote_dns_http_response_and_cleanup(monkeypatch, scheme):
    server, proxy = _HttpServer(_DestinationHandler), _TunnelProxy("socks5h")
    original = socket.getaddrinfo

    def resolve(host, *a, **k):
        assert host != "service.remote.test", "target DNS escaped the SOCKS route"
        return original(host, *a, **k)

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    with _running(server), _running(proxy):
        route = config(scheme, port=proxy.server_address[1])

        async def run():
            async with CandidateProxyHttp(proxy=route, timeout=1, retries=0, max_bytes=1024) as client:
                response = await client.get(f"http://service.remote.test:{server.server_port}/exact?q=1")
                assert response.status == 200 and response.body == b"proxy-tls-ok" and response.error is None
                assert client.stats()["requests"] == 1 and client.network_attempts == 1
            assert client.socket_free()
            assert client._proxy_io is not None and not client._proxy_io.sockets

        asyncio.run(run())
    assert proxy.requested_hosts == [("service.remote.test", server.server_port)]
    assert server.calls == ["/exact?q=1"]


@pytest.mark.parametrize("valid_name", [False, True])
def test_target_tls_verification_and_sni_remain_bound_to_original_host(mtls_material: dict[str, Path], valid_name):
    server, proxy = _HttpServer(_DestinationHandler), _TunnelProxy("socks5h")
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(mtls_material["server_cert"], mtls_material["server_key"])
    server.socket = server_tls.wrap_socket(server.socket, server_side=True)
    host = "secure.service.test" if valid_name else "wrong.remote.test"
    target_tls = ssl.create_default_context(cafile=str(mtls_material["ca_cert"]))
    with _running(server), _running(proxy):
        route = config(port=proxy.server_address[1])

        async def run():
            async with CandidateProxyHttp(
                proxy=route, timeout=1, retries=0, max_bytes=1024, ssl_context=target_tls
            ) as client:
                response = await client.get(f"https://{host}:{server.server_port}/verified")
                assert (response.status == 200) is valid_name
                if valid_name:
                    assert response.body == b"proxy-tls-ok" and response.error is None
                else:
                    assert response.status == 0 and response.error and "certificate" in response.error.lower()
            assert client.socket_free()

        asyncio.run(run())
    assert proxy.requested_hosts == [(host, server.server_port)]


def test_candidate_and_original_http_preserve_failure_retry_attempts(monkeypatch):
    from http.server import BaseHTTPRequestHandler

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.calls.append(self.path)
            if len(self.server.calls) == 1:
                return
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *args):
            pass

    outcomes = []
    for candidate in (False, True):
        server, proxy = _HttpServer(Handler), _TunnelProxy("socks5h")
        with _running(server), _running(proxy):
            route = config(port=proxy.server_address[1])
            url = f"http://service.remote.test:{server.server_port}/retry"
            if candidate:

                async def run(selected_route=route, selected_url=url):
                    async with CandidateProxyHttp(
                        proxy=selected_route, timeout=0.2, retries=1, max_bytes=1024
                    ) as client:
                        return await client.get(selected_url)

                response = asyncio.run(run())
            else:
                with closing(HttpSessionPool(proxy=route, timeout=0.2, retries=1)) as pool:
                    response = pool.request("GET", url)
            outcomes.append(
                (
                    response.status,
                    response.body,
                    response.error,
                    response.truncated,
                    list(server.calls),
                    len(proxy.requested_hosts),
                )
            )
    assert outcomes[0] == outcomes[1] == (200, b"ok", None, False, ["/retry", "/retry"], 2)


def test_cancel_during_socks_negotiation_closes_owned_socket(monkeypatch):
    from redposture_core.clients.async_retained_socket import RetainedSocketIO

    async def run():
        left, right = socket.socketpair()
        left.setblocking(False)

        async def raw_open(self, address, timeout=None, **options):
            self.sockets[left] = timeout
            return left

        monkeypatch.setattr(RetainedSocketIO, "open", raw_open)
        io = CandidateProxySocketIO(config())
        task = asyncio.create_task(io.open(("service.remote.test", 443), 1))
        try:
            await asyncio.sleep(0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert left.fileno() == -1 and not io.sockets
        finally:
            io.close()
            right.close()

    asyncio.run(run())


@pytest.mark.parametrize("workers", [1, 2, 4])
def test_qa_cli_loader_shares_one_budget_between_native_and_sync_jobs(monkeypatch, workers):
    import importlib.util
    import threading
    import time
    from collections import Counter
    from types import SimpleNamespace

    path = Path(__file__).with_name("scan_proxy_candidate_loader.py")
    spec = importlib.util.spec_from_file_location("qa_proxy_scan_loader", path)
    assert spec is not None and spec.loader is not None
    loader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loader)
    lock = threading.Lock()
    busy = peak = 0
    origins = Counter()
    origin_peaks = Counter()

    def enter(job):
        nonlocal busy, peak
        key = job[2], job[3]
        with lock:
            busy += 1
            peak = max(peak, busy)
            origins[key] += 1
            origin_peaks[key] = max(origin_peaks[key], origins[key])

    def leave(job):
        nonlocal busy
        with lock:
            busy -= 1
            origins[job[2], job[3]] -= 1

    def row(job):
        return {"module": job[0], "host": job[2], "port": job[3], "status": "identified"}

    async def native(job, logger):
        enter(job)
        try:
            await asyncio.sleep(0.005)
            return row(job)
        finally:
            leave(job)

    def sync(job, logger):
        enter(job)
        try:
            time.sleep(0.005)
            return row(job)
        finally:
            leave(job)

    namespaces = {name: SimpleNamespace(_proxy_config=config()) for name in ("qdrant", "redis")}
    jobs = [
        (name, namespaces[name], f"qa{i // 2}.invalid", 80, SimpleNamespace())
        for i in range(24)
        for name in [("qdrant", "redis")[i % 2]]
    ]
    monkeypatch.setattr(loader, "candidate_probe", native)
    monkeypatch.setattr(loader.stage_scan, "_probe", sync)
    monkeypatch.setattr(loader.stage_scan, "_mixed_jobs", lambda *a: iter(jobs))
    original_read = loader.detection_io.read_http
    original_factory = loader.http_handoff.RetainedDetectionHttp
    results = list(loader.scan_results(tuple(namespaces), namespaces, None, None, None, workers, None))
    assert len(results) == 24 and len({(job[0], job[2]) for job, result in results}) == 24
    assert peak == workers and busy == 0
    assert set(origin_peaks.values()) == {1} and not any(origins.values())
    assert loader.META["origin_count_after_close"] == 0
    assert loader.detection_io.read_http is original_read
    assert loader.http_handoff.RetainedDetectionHttp is original_factory


@pytest.mark.parametrize("modules", [("qdrant",), ("qdrant", "grafana")])
def test_qa_loader_direct_path_does_not_replace_native_transport(monkeypatch, modules):
    import importlib.util
    from types import SimpleNamespace

    path = Path(__file__).with_name("scan_proxy_candidate_loader.py")
    spec = importlib.util.spec_from_file_location("qa_proxy_scan_direct_loader", path)
    assert spec is not None and spec.loader is not None
    loader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loader)
    original_read = loader.detection_io.read_http
    original_factory = loader.http_handoff.RetainedDetectionHttp
    sentinel = object()

    def original(*args):
        assert loader.detection_io.read_http is original_read
        assert loader.http_handoff.RetainedDetectionHttp is original_factory
        return sentinel

    monkeypatch.setattr(loader, "ORIGINAL_RESULTS", original)
    namespaces = {name: SimpleNamespace(_proxy_config=None) for name in modules}
    assert loader.scan_results(modules, namespaces, None, None, None, 4, None) is sentinel
