"""Deterministic FIN-after-peek race: a completed transport is unsafe for POST."""

from __future__ import annotations

import asyncio
import http.client
import json
from types import SimpleNamespace
from urllib.parse import urlsplit

from redposture_core import stage_scan
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.scan_api_async import NativeApiHttp, inspect_native_api
from tests.scan_corpus import api_document
from tests.test_scan_api_native import Sync, response_for


def test_post_never_uses_completed_transport_even_when_stale_preflight_reports_alive(monkeypatch):
    async def run():
        base = "http://service.test:8080"
        attempts, successful, stale_writes, sockets = [], [], [], []

        class Socket:
            def __init__(self):
                self.closed = False
                self.peek_calls = 0

            def fileno(self):
                return -1 if self.closed else 73

            def recv(self, _size):
                self.peek_calls += 1
                # The peer's FIN arrives immediately AFTER the liveness peek.
                # No amount of repeating a nonblocking peek proves a POST safe.
                raise BlockingIOError()

            def close(self):
                self.closed = True

        class Writer:
            def __init__(self, sock):
                self.sock = sock

            def close(self):
                self.sock.close()

            async def wait_closed(self):
                pass

        async def exchange(client, url, timeout, headers, *, method="GET", body=None):
            call = (method, url, headers, body)
            attempts.append(call)
            client._request_started = True
            client._stats["requests"] += 1
            if client._connection is not None:
                stale_writes.append(call)
                raise http.client.RemoteDisconnected("peer retired the completed connection after its liveness peek")
            assert timeout == 1
            status, doc, response_headers = api_document("zabbix", method, urlsplit(url).path, body or b"", base, True)
            successful.append(call)
            sock = Socket()
            sockets.append(sock)
            client._stream = SimpleNamespace(sock=sock)
            client._io.sockets[sock] = timeout
            client._connection = (("http", "service.test", 8080), None, Writer(sock))
            client._stats["connections"] += 1
            return HttpResponse(status, json.dumps(doc).encode(), response_headers)

        monkeypatch.setattr(NativeApiHttp, "_once", exchange)

        def inspect(pool):
            return stage_scan._api_probe_once("zabbix", pool, base)

        original = Sync(response_for("zabbix", base))
        expected = inspect(original)
        async with NativeApiHttp(args=SimpleNamespace(), timeout=1) as native:
            actual = await inspect_native_api("zabbix", base, inspect, native)
        assert actual == expected and actual["status"] == "identified"
        reference = [(request.method, request.url, dict(request.headers), request.body) for request in original.sent]
        assert successful == attempts == reference
        assert [json.loads(body)["method"] for _method, _url, _headers, body in successful] == [
            "apiinfo.version",
            "host.get",
            "template.get",
            "hostgroup.get",
        ]
        assert not stale_writes and len(sockets) == 4 and all(sock.closed for sock in sockets)
        assert all(sock.peek_calls == 0 for sock in sockets), "POST ownership must not depend on a racy liveness peek"

    asyncio.run(run())
