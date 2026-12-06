"""Fractional SDK timeout compatibility must precede the very first I/O."""

from __future__ import annotations

import asyncio
from inspect import signature
from typing import Any

import pytest

from redposture_core.clients.async_clickhouse_http_detect import ClickHouseHttpProtocolMismatch, NativeClickHouseHttp
from redposture_core.clients.clickhouse_timeout_compat import (
    create_http_client_precise_timeouts,
    needs_precise_http_timeout,
)
from tests.test_scan_clickhouse_wire_evidence import MemoryIO


class FirstRequest(BaseException):
    """Stop before real I/O without triggering SDK retry or exception wrapping."""


class TripwirePool:
    def __init__(self) -> None:
        self.requests: list[tuple[str, str, dict[str, Any]]] = []

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        self.requests.append((method, url, kwargs))
        raise FirstRequest

    def clear(self) -> None:
        # Connect may expire an externally supplied pool before first I/O.
        # This fake still trips on the first actual network request.
        pass


@pytest.mark.parametrize("timeout", [0.05, 0.5, 1.5, 2.75])
def test_original_sdk_first_request_has_exact_fractional_connect_and_read_timeout(timeout):
    from clickhouse_connect.driver.httpclient import HttpClient

    pool = TripwirePool()
    options = {
        "host": "chosen.invalid",
        "port": 8123,
        "username": "qa",
        "password": "password",
        "database": "default",
        "interface": "http",
        "secure": False,
        "pool_mgr": pool,
        "headers": {"X-Probe": "kept"},
        "connect_timeout": timeout,
        "send_receive_timeout": timeout,
    }
    path = "/chosen/route" if "proxy_path" in signature(HttpClient.__init__).parameters else ""
    if path:
        options["proxy_path"] = path
    with pytest.raises(FirstRequest):
        create_http_client_precise_timeouts(options)
    assert len(pool.requests) == 1
    method, url, request = pool.requests[0]
    assert method == "POST" and url.startswith(f"http://chosen.invalid:8123{path}")
    assert request["headers"]["X-Probe"] == "kept"
    assert request["timeout"].connect_timeout == timeout
    assert request["timeout"].read_timeout == timeout
    assert options["connect_timeout"] == timeout and options["send_receive_timeout"] == timeout


@pytest.mark.parametrize("timeout", [0.05, 0.5, 1.5])
def test_native_original_initializer_uses_exact_timeout_on_first_transport_open(timeout, monkeypatch):
    from clickhouse_connect.driver import httputil

    monkeypatch.setattr(httputil, "check_env_proxy", lambda *_: None)
    backend = MemoryIO([b"-ERR unknown command\r\n"], forbid_read_after_chunks=True)
    transport = NativeClickHouseHttp(backend, "127.0.0.1", 8123, timeout, "default", "", "default", None, None)
    with pytest.raises(ClickHouseHttpProtocolMismatch):
        asyncio.run(transport.initialize())
    assert backend.opened == [(("127.0.0.1", 8123), timeout)]
    assert len(backend.sent) == 1 and backend.sock.closed


@pytest.mark.parametrize("value,expected", [(0.5, True), (1.5, True), (1.0, False), (2, False), (None, False)])
def test_precise_timeout_adapter_only_needed_for_positive_fractional_values(value, expected):
    assert needs_precise_http_timeout({"connect_timeout": value, "send_receive_timeout": value}) is expected
