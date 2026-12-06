"""One safe retained GET/HEAD reconnect, with no new-request/partial retry."""

from __future__ import annotations

import asyncio
import http.client
from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.scan_api_async import NativeApiHttp


def retained(client):
    class Socket:
        def __init__(self):
            self.closed = False

        def fileno(self):
            return -1 if self.closed else 73

        def recv(self, _size):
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

    sock = Socket()
    client._io.sockets[sock] = 1
    client._stream = SimpleNamespace(sock=sock)
    client._connection = (("http", "service.test", 8080), None, Writer(sock))
    return sock


@pytest.mark.parametrize("method", ["GET", "HEAD"])
@pytest.mark.parametrize("error_type", [ConnectionResetError, http.client.RemoteDisconnected])
def test_retained_safe_read_reconnects_once_only_before_any_response_bytes(monkeypatch, method, error_type):
    async def run():
        calls = []

        async def once(client, url, timeout, headers, *, method="GET", body=None):
            reused = client._connection is not None
            calls.append((method, url, timeout, headers, body, reused))
            client._request_started = True
            client._stats["requests"] += 1
            if reused:
                raise error_type("peer closed after a successful liveness peek")
            return HttpResponse(200, b"complete" if method == "GET" else b"", {"X-Read": "same"})

        monkeypatch.setattr(NativeApiHttp, "_once", once)
        async with NativeApiHttp(args=SimpleNamespace(), timeout=1) as client:
            old = retained(client)
            result = await client.request_once(method, "http://service.test:8080/read", headers={"X-Probe": "exact"})
            assert result == HttpResponse(200, b"complete" if method == "GET" else b"", {"X-Read": "same"})
            assert len(calls) == 2 and [call[-1] for call in calls] == [True, False]
            assert calls[0][:-1] == calls[1][:-1] and old.closed
            assert client._stats["requests"] == 2

    asyncio.run(run())


@pytest.mark.parametrize("case", ["fresh", "partial", "timeout", "post"])
def test_safe_reconnect_never_retries_fresh_partial_timeout_or_post(monkeypatch, case):
    async def run():
        calls = []

        async def once(client, *_args, **_options):
            calls.append(True)
            client._request_started = True
            if case == "partial":
                client._capture.write(b"H")
            if case == "timeout":
                raise TimeoutError("timed out")
            raise ConnectionResetError("closed")

        monkeypatch.setattr(NativeApiHttp, "_once", once)
        async with NativeApiHttp(args=SimpleNamespace(), timeout=1) as client:
            if case != "fresh":
                retained(client)
            result = await client.request_once("POST" if case == "post" else "GET", "http://service.test:8080/read")
            assert result.status == 0 and result.error and len(calls) == 1

    asyncio.run(run())


def test_explicit_deadline_covers_retained_failure_and_its_one_safe_reconnect(monkeypatch):
    async def run():
        calls = []
        budgets = []
        inside_budget = False
        original_wait_for = asyncio.wait_for

        async def controlled_wait_for(awaitable, timeout):
            nonlocal inside_budget
            if timeout == 0.06:
                budgets.append(timeout)
                inside_budget = True
                try:
                    # Check budget ownership structurally, rather than relying
                    # on two short sleeps during a loaded CI event loop.
                    return await original_wait_for(awaitable, 1)
                finally:
                    inside_budget = False
            return await original_wait_for(awaitable, timeout)

        async def once(client, *_args, **_options):
            assert inside_budget
            calls.append(client._connection is not None)
            client._request_started = True
            await asyncio.sleep(0)
            if len(calls) == 1:
                raise ConnectionResetError("retained peer retired")
            return HttpResponse(200, b"complete", {})

        monkeypatch.setattr(NativeApiHttp, "_once", once)
        monkeypatch.setattr(asyncio, "wait_for", controlled_wait_for)
        async with NativeApiHttp(args=SimpleNamespace(), timeout=1) as client:
            retained(client)
            result = await client.request_once("GET", "http://service.test:8080/read", timeout=0.06)
            assert result.status == 200 and result.body == b"complete"
            assert budgets == [0.06] and calls == [True, False]

    asyncio.run(run())


def test_actual_cancellation_during_second_safe_attempt_closes_capture_and_transport(monkeypatch):
    async def run():
        calls = []
        second_started = asyncio.Event()
        second_cancelled = False

        async def once(client, *_args, **_options):
            nonlocal second_cancelled
            calls.append(client._connection is not None)
            client._request_started = True
            if len(calls) == 1:
                raise ConnectionResetError("retained peer retired")
            second_started.set()
            try:
                await asyncio.Event().wait()
            finally:
                second_cancelled = True

        monkeypatch.setattr(NativeApiHttp, "_once", once)
        async with NativeApiHttp(args=SimpleNamespace(), timeout=1) as client:
            old = retained(client)
            request = asyncio.create_task(client.request_once("GET", "http://service.test:8080/read", timeout=10))
            await asyncio.wait_for(second_started.wait(), 2)
            request.cancel()
            with pytest.raises(asyncio.CancelledError):
                await request
            assert calls == [True, False] and second_cancelled and old.closed
            assert client._capture is None and not client._io.sockets

    asyncio.run(run())


def test_second_eof_finishes_unverified_instead_of_repeating_again(monkeypatch):
    async def run():
        calls = []

        async def once(client, *_args, **_options):
            calls.append(client._connection is not None)
            if len(calls) > 2:
                pytest.fail("retained read retried more than once")
            client._request_started = True
            raise http.client.RemoteDisconnected("no response")

        monkeypatch.setattr(NativeApiHttp, "_once", once)
        async with NativeApiHttp(args=SimpleNamespace(), timeout=1) as client:
            retained(client)
            result = await client.request_once("GET", "http://service.test:8080/read")
            assert result.status == 0 and result.error and calls == [True, False]

    asyncio.run(run())


def test_cancel_during_retained_close_never_starts_the_second_get_and_closes_capture(monkeypatch):
    async def run():
        calls = []
        close_entered = asyncio.Event()
        never = asyncio.Event()
        original_wait_for = asyncio.wait_for

        async def controlled_wait_for(awaitable, timeout):
            if timeout == 0.25:
                # Keep the fixture's cleanup barrier deterministic even when
                # CI is paused; the production request deadline is untouched.
                return await awaitable
            return await original_wait_for(awaitable, timeout)

        async def once(client, *_args, **_options):
            calls.append(client._connection is not None)
            client._request_started = True
            if len(calls) == 1:
                raise ConnectionResetError("retained peer retired")
            return HttpResponse(200, b"must-not-send-after-cancellation", {})

        monkeypatch.setattr(NativeApiHttp, "_once", once)
        monkeypatch.setattr(asyncio, "wait_for", controlled_wait_for)
        async with NativeApiHttp(args=SimpleNamespace(), timeout=1) as client:
            old = retained(client)

            class BlockingClose:
                @property
                def transport(self):
                    return self

                def close(self):
                    old.close()

                abort = close

                async def wait_closed(self):
                    close_entered.set()
                    await never.wait()

            client._connection = (client._connection[0], client._connection[1], cast(Any, BlockingClose()))
            request = asyncio.create_task(client.request_once("GET", "http://service.test:8080/read"))
            await asyncio.wait_for(close_entered.wait(), 2)
            capture = client._capture
            assert capture is not None and not capture.closed
            request.cancel()
            with pytest.raises(asyncio.CancelledError):
                await request
            assert calls == [True] and old.closed
            assert capture.closed and client._capture is None and not client._io.sockets

    asyncio.run(run())
