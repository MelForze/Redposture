"""Scan-only TLS record framing never changes standalone binary sockets."""

from __future__ import annotations

import asyncio
import ssl
from contextlib import closing
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from redposture_core.clients import zookeeper as zk
from redposture_core.clients.async_retained_socket import detect_native
from redposture_core.clients.foreign_protocol import exception_protocol_evidence
from tests.test_http_tls_shaping import foreign_tls_peer


@pytest.mark.parametrize("native", [False, True])
def test_scan_zk_tls_gets_complete_foreign_proof_without_executor(native, monkeypatch):
    from redposture_core.clients.scan_tls import scan_tls_scope

    with foreign_tls_peer() as (url, seen):
        target = urlsplit(url)
        config = zk.ZkTransportConfig(mode="tls", insecure=True)
        if native:

            async def run():
                monkeypatch.setattr(
                    asyncio.get_running_loop(), "run_in_executor", lambda *a, **k: pytest.fail("executor")
                )
                with scan_tls_scope(SimpleNamespace(_scan_target_count=32), "zookeeper"):
                    return await detect_native(
                        zk._open_zk_socket_detect_steps(
                            target.hostname, target.port, 0.15, transport="tls", config=config
                        ),
                        None,
                        zk._ASYNC_RETAINED_STEPS,
                    )

            operation = run
        else:

            def operation():
                with scan_tls_scope(SimpleNamespace(_scan_target_count=1), "zookeeper"):
                    return zk._open_zk_socket(target.hostname, target.port, 0.15, transport="tls", config=config)

        with pytest.raises(ssl.SSLError) as failed:
            asyncio.run(operation()) if native else operation()
    assert len(seen) == 1 and int.from_bytes(seen[0][3:5], "big") == 266
    assert exception_protocol_evidence(failed.value) == "resp_unknown_command"


def test_standalone_zk_tls_remains_an_ordinary_ssl_socket(mtls_material):
    from redposture_core.clients.scan_tls import scan_tls_scope
    from tests.test_http_detect_handoff import peer

    with peer(secure=True, material=mtls_material) as (url, connections, _):
        target = urlsplit(url)
        with scan_tls_scope(SimpleNamespace(), "zookeeper"):
            with closing(
                zk._open_zk_socket(
                    target.hostname, target.port, 1, transport="tls", config=zk.ZkTransportConfig(insecure=True)
                )
            ) as sock:
                assert isinstance(sock, ssl.SSLSocket)
                sock.sendall(b"GET /detect HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                assert b"200" in sock.recv(1024)
    assert len(connections) == 1


def test_scan_tls_scope_does_not_spread_to_other_binary_modules():
    from redposture_core.clients.scan_tls import scan_tls_enabled, scan_tls_scope

    assert not scan_tls_enabled()
    with scan_tls_scope(SimpleNamespace(_scan_target_count=32), "zookeeper"):
        assert scan_tls_enabled()
        with scan_tls_scope(SimpleNamespace(_scan_target_count=32), "kafka"):
            assert not scan_tls_enabled()
        assert scan_tls_enabled()
    assert not scan_tls_enabled()


@pytest.mark.parametrize("native", [False, True])
@pytest.mark.parametrize(
    "reply",
    [
        b"-NOAUTH Authentication required\r\n",
        b"-ERR unknown command 'GET'\r\n",
        b"-ERR unknown command '\x16\x03\x01\x01', with args beginning with: ",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
    ],
)
def test_scan_binary_unbound_gate_or_partial_reply_is_not_foreign_proof(native, reply):
    from redposture_core.clients.scan_tls import scan_tls_scope

    with foreign_tls_peer(reply) as (url, _):
        target = urlsplit(url)
        config = zk.ZkTransportConfig(mode="tls", insecure=True)

        async def run():
            with scan_tls_scope(SimpleNamespace(_scan_target_count=32), "keeper"):
                return await detect_native(
                    zk._open_zk_socket_detect_steps(target.hostname, target.port, 0.1, transport="tls", config=config),
                    None,
                    zk._ASYNC_RETAINED_STEPS,
                )

        with pytest.raises((ssl.SSLError, TimeoutError)) as failed:
            if native:
                asyncio.run(run())
            else:
                with scan_tls_scope(SimpleNamespace(_scan_target_count=1), "keeper"):
                    zk._open_zk_socket(target.hostname, target.port, 0.1, transport="tls", config=config)
    assert exception_protocol_evidence(failed.value) is None
