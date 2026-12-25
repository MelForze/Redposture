"""Opt-in in-memory proxy-session isolation across complete and partial replies."""

from __future__ import annotations

import asyncio
import os

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run item 55 proxy fixtures", allow_module_level=True)

from tests.test_scan_proxy_framing_compat import URL, MemoryProxyHttp  # noqa: E402


def test_complete_truncated_complete_replies_do_not_mix_session_bytes_or_metadata() -> None:
    replies = [
        b"HTTP/1.1 200 First\r\nContent-Length: 3\r\nX-Fixture: first\r\n\r\none",
        b"HTTP/1.1 200 Partial\r\nContent-Length: 4\r\nX-Fixture: partial\r\n\r\nab",
        b"HTTP/1.1 201 Last\r\nContent-Length: 3\r\nX-Fixture: last\r\n\r\ntwo",
    ]

    async def run() -> None:
        async with MemoryProxyHttp(replies, split=2, stall=True) as client:
            first = await client.get(URL.replace("/exact", "/first"))
            partial = await client.get(URL.replace("/exact", "/partial"))
            assert client._capture is None and client.socket_free()
            last = await client.get(URL.replace("/exact", "/last"))

            assert (first.status, first.body, first.headers.get("X-Fixture")) == (200, b"one", "first")
            assert partial.status == 0 and partial.error and partial.body == b""
            assert partial.headers == {}
            assert (last.status, last.body, last.headers.get("X-Fixture")) == (201, b"two", "last")
            assert client.network_attempts == 2
            assert len(client.wire.sent) == 3
            assert b"GET /first HTTP/1.1" in client.wire.sent[0]
            assert b"GET /partial HTTP/1.1" in client.wire.sent[1]
            assert b"GET /last HTTP/1.1" in client.wire.sent[2]
            assert client._capture is None and not client.socket_free()
        assert client._capture is None and client.socket_free()

    asyncio.run(run())
