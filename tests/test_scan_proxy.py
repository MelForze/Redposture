"""SDK proxy ownership, TLS and no-direct-fallback contracts for scan."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.clients import scan_proxy
from redposture_core.network_proxy import ProxyConfig


def proxy(port: int = 3128) -> ProxyConfig:
    return ProxyConfig("http", "127.0.0.1", port, None, None, f"http://127.0.0.1:{port}")


class Socket:
    def __init__(self) -> None:
        self.closed = False
        self.options: list[Any] = []

    def setsockopt(self, *args: Any) -> None:
        self.options.append(args)

    def close(self) -> None:
        self.closed = True


def mongo_pool_module() -> Any:
    """Return the PyMongo pool module across legacy and split SDK layouts."""
    try:
        from pymongo import pool_shared
    except ImportError:
        from pymongo import pool

        return pool
    return pool_shared


@pytest.mark.parametrize("failure", (False, True))
def test_scan_sdk_factories_are_restored_even_on_cancellation(failure: bool) -> None:
    from clickhouse_driver.connection import Connection

    pool_shared = mongo_pool_module()
    original = Connection._create_socket, pool_shared._create_connection
    try:
        with scan_proxy.scan_driver_proxy_context(("mongodb", "clickhouse"), proxy()):
            assert Connection._create_socket is not original[0]
            assert pool_shared._create_connection is not original[1]
            if failure:
                raise KeyboardInterrupt
    except KeyboardInterrupt:
        assert failure
    assert (Connection._create_socket, pool_shared._create_connection) == original


def test_no_proxy_does_not_import_or_patch_drivers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan_proxy.importlib, "import_module", lambda *_: pytest.fail("unnecessary SDK import"))
    with scan_proxy.scan_driver_proxy_context(("mongodb", "clickhouse"), None):
        pass


@pytest.mark.parametrize("remaining", (None, 0.125, 0.0))
def test_mongo_tcp_preserves_deadline_and_does_not_resolve_target_locally(
    monkeypatch: pytest.MonkeyPatch, remaining: float | None
) -> None:
    from pymongo import _csot

    pool_shared = mongo_pool_module()
    calls: list[Any] = []
    sock = Socket()
    monkeypatch.setattr(_csot, "remaining", lambda: remaining)
    monkeypatch.setattr(scan_proxy, "open_connection_via_proxy", lambda *a, **k: calls.append((a, k)) or sock)
    with scan_proxy.scan_driver_proxy_context(("mongodb",), proxy()):
        options = SimpleNamespace(connect_timeout=2.5)
        if remaining == 0:
            with pytest.raises(TimeoutError):
                pool_shared._create_connection(("remote.test", 27017), options)
            assert calls == []
        else:
            assert pool_shared._create_connection(("remote.test", 27017), options) is sock
            assert calls == [((proxy(), ("remote.test", 27017)), {"timeout": 2.5 if remaining is None else remaining})]
            assert len(sock.options) == 2


@pytest.mark.parametrize("tls", (False, True))
@pytest.mark.parametrize("failure", (False, True))
def test_clickhouse_tcp_keeps_tls_policy_and_closes_failed_handshake(
    monkeypatch: pytest.MonkeyPatch, tls: bool, failure: bool
) -> None:
    from clickhouse_driver.connection import Connection

    calls: list[Any] = []
    raw = Socket()
    secured = Socket()

    def wrap(sock: Any, *, server_hostname: str) -> Any:
        assert sock is raw and server_hostname == "sni.test"
        if failure:
            raise OSError("TLS failed")
        return secured

    def context(options: Any) -> Any:
        calls.append(options)
        return SimpleNamespace(wrap_socket=wrap)

    connection = SimpleNamespace(
        secure_socket=tls,
        ssl_options={"ca_certs": "private-ca.pem"},
        verify_cert=True,
        server_hostname="sni.test",
        connect_timeout=3.0,
        _create_ssl_context=context,
    )
    monkeypatch.setattr(scan_proxy, "open_connection_via_proxy", lambda *a, **k: calls.append((a, k)) or raw)
    with scan_proxy.scan_driver_proxy_context(("clickhouse",), proxy()):
        if tls and failure:
            with pytest.raises(OSError, match="TLS failed"):
                Connection._create_socket(connection, "remote.test", 9440)
            assert raw.closed
        else:
            assert Connection._create_socket(connection, "remote.test", 9440) is (secured if tls else raw)
        tunnel = calls[-1]
        assert tunnel == ((proxy(), ("remote.test", 9440)), {"timeout": 3.0})
        if tls:
            assert calls[0] == {"ca_certs": "private-ca.pem", "cert_reqs": scan_proxy.ssl.CERT_REQUIRED}


def test_nested_proxy_scopes_restore_the_outer_route(monkeypatch: pytest.MonkeyPatch) -> None:
    from clickhouse_driver.connection import Connection

    calls: list[Any] = []
    monkeypatch.setattr(scan_proxy, "open_connection_via_proxy", lambda p, *a, **k: calls.append(p.port) or Socket())
    conn = SimpleNamespace(secure_socket=False, connect_timeout=1)
    with scan_proxy.scan_driver_proxy_context(("clickhouse",), proxy(1111)):
        Connection._create_socket(conn, "host", 9000)
        with scan_proxy.scan_driver_proxy_context(("clickhouse",), proxy(2222)):
            Connection._create_socket(conn, "host", 9000)
        Connection._create_socket(conn, "host", 9000)
    assert calls == [1111, 2222, 1111]
