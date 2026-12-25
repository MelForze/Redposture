"""Retained native SDK objects cannot reopen direct sockets after scan exits."""

from __future__ import annotations

import copy
import socket
from typing import Any

import pytest

from redposture_core.clients import scan_proxy
from tests.test_scan_proxy import Socket, proxy


@pytest.mark.parametrize("connect_before_exit", (False, True))
def test_retained_clickhouse_connection_keeps_proxy_scope_after_hooks_restore(
    monkeypatch: pytest.MonkeyPatch, connect_before_exit: bool
) -> None:
    from clickhouse_driver.connection import Connection

    calls: list[str] = []
    monkeypatch.setattr(Connection, "_create_socket", lambda *_: calls.append("DIRECT") or Socket())
    monkeypatch.setattr(scan_proxy, "open_connection_via_proxy", lambda *_a, **_k: calls.append("PROXY") or Socket())
    with scan_proxy.scan_driver_proxy_context(("clickhouse",), proxy()):
        retained = Connection("service.test", port=9000)
        if connect_before_exit:
            retained._create_socket("service.test", 9000).close()
    with pytest.raises(OSError, match="scope closed"):
        retained._create_socket("service.test", 9000)
    assert calls == (["PROXY"] if connect_before_exit else [])


def test_retained_mongodb_pool_blocks_before_dns_after_hooks_restore(monkeypatch: pytest.MonkeyPatch) -> None:
    try:
        from pymongo.synchronous.pool import Pool
    except ImportError:
        from pymongo.pool import Pool
    try:
        from pymongo.pool_options import PoolOptions
    except ImportError:
        # PyMongo 4.7 defines PoolOptions in the legacy pool module.
        from pymongo.pool import PoolOptions

    calls: list[str] = []
    with scan_proxy.scan_driver_proxy_context(("mongodb",), proxy()):
        retained = Pool(("service.test", 27017), PoolOptions(connect_timeout=0.1))
        addresses = [retained.address, copy.copy(retained.address), copy.deepcopy(retained.address)]
        for address in addresses:
            assert isinstance(address, tuple) and address == ("service.test", 27017)
            assert hash(address) == hash(("service.test", 27017))
            assert tuple(address) == ("service.test", 27017)
            assert {address: "same"}[("service.test", 27017)] == "same"

    def no_direct(*_args: Any, **_kwargs: Any) -> Any:
        calls.append("DIRECT DNS")
        raise OSError("direct DNS attempted")

    monkeypatch.setattr(socket, "getaddrinfo", no_direct)
    try:
        # Pool.connect uses this address with the SDK's original configured
        # socket factory. That function unpacks/indexes it before DNS or TCP.
        try:
            from pymongo import pool_shared
        except ImportError:
            from pymongo import pool as pool_shared  # type: ignore[no-redef]
        for address in addresses:
            assert address == ("service.test", 27017) and hash(address) == hash(("service.test", 27017))
            with pytest.raises(OSError, match="scope closed"):
                pool_shared._create_connection(address, retained.opts)
        assert calls == []
    finally:
        retained.close()


def test_scoped_clickhouse_factory_does_not_create_self_cycle():
    import weakref

    from clickhouse_driver.connection import Connection

    with scan_proxy.scan_driver_proxy_context(("clickhouse",), proxy()):
        connection = Connection("service.test", port=9000)
        reference = weakref.ref(connection)
        del connection
        assert reference() is None, "binding the proxy must not delay every scanned connection until cyclic GC"
