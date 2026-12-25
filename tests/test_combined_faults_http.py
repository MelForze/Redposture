"""Advanced-only offline HTTP fault combinations and owned-resource recovery."""

from __future__ import annotations

import asyncio
import os
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 for combined HTTP faults", allow_module_level=True)

from redposture_core.clients.async_http_detect import AsyncDetectionHttp  # noqa: E402
from redposture_core.clients.http_session import HttpSessionPool  # noqa: E402

_BASE = "http://offline.invalid"
_BEFORE = b'{"neighbor":"before"}'
_AFTER = b'{"neighbor":"after"}'
_PREFIX = b'{"partial":'


class _Sink:
    def __init__(self, *, fail: bool = False) -> None:
        self.parts: list[bytes] = []
        self.fail = fail
        self.closed = False

    def write(self, chunk: bytes) -> None:
        assert not self.closed
        if self.fail:
            raise OSError("offline storage full")
        self.parts.append(chunk)

    def close(self) -> None:
        self.closed = True


class _Socket:
    def __init__(self) -> None:
        self.closed = False
        self.shutdowns = 0

    def settimeout(self, _timeout: float) -> None:
        pass

    def shutdown(self, _how: int) -> None:
        self.shutdowns += 1

    def close(self) -> None:
        self.closed = True


class _Response:
    status = 200
    will_close = True

    def __init__(self, body: bytes, *, timeout: bool = False, cleanup_fail: bool = False) -> None:
        self.body = body
        self.timeout = timeout
        self.cleanup_fail = cleanup_fail
        self.length = len(body) + (100 if timeout or cleanup_fail else 0)
        self.reads = 0
        self.closed = False

    def getheaders(self) -> list[tuple[str, str]]:
        return [("Content-Type", "application/json"), ("Content-Length", str(self.length))]

    def getheader(self, _name: str) -> None:
        return None

    def read1(self, _size: int) -> bytes:
        self.reads += 1
        if self.reads == 1:
            self.length -= len(self.body)
            return self.body
        if self.timeout:
            raise TimeoutError("offline body timeout")
        return b""

    def close(self) -> None:
        self.closed = True
        if self.cleanup_fail:
            raise OSError("offline response cleanup failure")


class _Connection:
    def __init__(self, response: _Response) -> None:
        self.response = response
        self.sock = _Socket()
        self.timeout = 1.0
        self.paths: list[str] = []
        self.closed = False

    def request(self, method: str, path: str, **_kwargs: Any) -> None:
        assert method == "GET"
        self.paths.append(path)

    def getresponse(self) -> _Response:
        return self.response

    def close(self) -> None:
        self.closed = True
        self.sock.close()


def _sync_pool(
    monkeypatch: pytest.MonkeyPatch, responses: list[_Response]
) -> tuple[HttpSessionPool, list[_Connection]]:
    pool = HttpSessionPool(timeout=1, retries=0)
    owned: list[_Connection] = []
    pending = iter(responses)

    def open_connection(_key: Any, _timeout: float) -> _Connection:
        connection = _Connection(next(pending))
        owned.append(connection)
        pool._connections.add(connection)
        pool._stats["connections"] += 1
        return connection

    monkeypatch.setattr(pool, "_new_connection", open_connection)
    return pool, owned


def _stream(pool: HttpSessionPool, path: str, sink: _Sink) -> Any:
    return pool.request_stream("GET", _BASE + path, on_chunk=sink.write, follow_redirects_enabled=False, chunk_size=64)


def _assert_sync_closed(pool: HttpSessionPool, connections: list[_Connection]) -> None:
    assert not pool._active_sockets and not pool._connections and not pool._idle
    assert all(c.closed and c.sock.closed and c.response.closed for c in connections)
    assert pool.stats()["retries"] == 0


def test_sync_partial_body_timeout_with_cleanup_failure_keeps_neighbor_and_recovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    responses = [_Response(_BEFORE), _Response(_PREFIX, timeout=True, cleanup_fail=True), _Response(_AFTER)]
    pool, connections = _sync_pool(monkeypatch, responses)
    sinks = [_Sink(), _Sink(), _Sink()]
    try:
        before = _stream(pool, "/before", sinks[0])
        failed = _stream(pool, "/partial", sinks[1])
        assert not pool._active_sockets and not pool._connections
        recovered = _stream(pool, "/after", sinks[2])
        assert before.status == recovered.status == 200
        assert before.error is recovered.error is None
        assert not before.truncated and not recovered.truncated
        assert sinks[0].parts == [_BEFORE] and sinks[2].parts == [_AFTER]
        assert (failed.status, failed.body, failed.error, failed.truncated) == (200, b"", "offline body timeout", True)
        assert sinks[1].parts == [_PREFIX]
        assert responses[1].length == 100 and responses[1].reads == 2
        assert [c.paths for c in connections] == [["/before"], ["/partial"], ["/after"]]
    finally:
        for sink in sinks:
            sink.close()
        pool.close()
    assert all(sink.closed for sink in sinks)
    _assert_sync_closed(pool, connections)


def test_sync_partial_storage_failure_during_pool_cancellation_recovers_on_new_pool(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pool, connections = _sync_pool(monkeypatch, [_Response(_BEFORE), _Response(_PREFIX, cleanup_fail=True)])
    before_sink, failed_sink, after_sink = _Sink(), _Sink(fail=True), _Sink()
    recovery, recovery_connections = _sync_pool(monkeypatch, [_Response(_AFTER)])
    calls: list[bytes] = []

    def cancel_and_store(chunk: bytes) -> None:
        calls.append(chunk)
        pool.close()  # deterministic cancellation with an incomplete response owned
        failed_sink.write(chunk)  # independently fails after cancellation

    try:
        before = _stream(pool, "/before", before_sink)
        failed = pool.request_stream(
            "GET", _BASE + "/partial", on_chunk=cancel_and_store, follow_redirects_enabled=False
        )
        recovered = _stream(recovery, "/after", after_sink)
        assert before.error is recovered.error is None
        assert before_sink.parts == [_BEFORE] and after_sink.parts == [_AFTER]
        assert calls == [_PREFIX] and failed_sink.parts == []
        assert (failed.status, failed.body, failed.error, failed.truncated) == (200, b"", "offline storage full", True)
        assert connections[1].response.length == 100
        assert connections[1].sock.shutdowns >= 1
        assert [c.paths for c in connections + recovery_connections] == [["/before"], ["/partial"], ["/after"]]
    finally:
        for sink in (before_sink, failed_sink, after_sink):
            sink.close()
        pool.close()
        recovery.close()
    assert before_sink.closed and failed_sink.closed and after_sink.closed
    _assert_sync_closed(pool, connections)
    _assert_sync_closed(recovery, recovery_connections)


class _AsyncReader:
    def __init__(self, body: bytes, *, fault: str = "") -> None:
        advertised = len(body) + (100 if fault else 0)
        self.pending = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
            + str(advertised).encode()
            + b"\r\n\r\n"
            + body
        )
        self.fault = fault
        self.body_waiting = asyncio.Event()
        self.release = asyncio.Event()
        self.blocked = False

    async def read(self, size: int) -> bytes:
        if self.pending:
            part, self.pending = self.pending[:size], self.pending[size:]
            return part
        self.body_waiting.set()
        if self.fault == "cancel":
            self.blocked = True
            try:
                await self.release.wait()
            finally:
                self.blocked = False
        return b""


class _AsyncWriter:
    def __init__(self, *, cleanup_fail: bool = False) -> None:
        self.cleanup_fail = cleanup_fail
        self.closed = False
        self.aborted = False
        self.waited = False
        self.requests: list[bytes] = []
        self.transport = self

    def write(self, value: bytes) -> None:
        assert not self.closed
        self.requests.append(value)

    async def drain(self) -> None:
        pass

    def is_closing(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        self.waited = True
        if self.cleanup_fail:
            raise OSError("offline writer cleanup failure")

    def abort(self) -> None:
        self.aborted = True
        self.closed = True


class _IOLease:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


def _async_client(
    monkeypatch: pytest.MonkeyPatch, fault: str
) -> tuple[AsyncDetectionHttp, list[_AsyncReader], list[_AsyncWriter], list[_IOLease]]:
    client = AsyncDetectionHttp(timeout=5, retries=0, max_bytes=1024)
    readers = [_AsyncReader(_BEFORE), _AsyncReader(_PREFIX, fault=fault), _AsyncReader(_AFTER)]
    writers = [_AsyncWriter(), _AsyncWriter(cleanup_fail=True), _AsyncWriter()]
    leases = [_IOLease(), _IOLease(), _IOLease()]
    pending = iter(zip(readers, writers, leases, strict=True))

    async def open_connection(*_args: Any) -> tuple[_AsyncReader, _AsyncWriter]:
        reader, writer, lease = next(pending)
        client._raw_http_io = lease
        return reader, writer

    monkeypatch.setattr(client, "_open", open_connection)
    return client, readers, writers, leases


def _assert_async_closed(client: AsyncDetectionHttp, writers: list[_AsyncWriter], leases: list[_IOLease]) -> None:
    assert client._connection is None and not client._buffer and client._raw_http_io is None
    assert all(writer.closed and writer.waited for writer in writers)
    assert writers[1].aborted
    assert all(lease.closed for lease in leases)
    assert client.stats()["retries"] == 0
    assert [writer.requests[0].split(b" ")[1] for writer in writers] == [b"/before", b"/partial", b"/after"]


def test_async_incomplete_body_and_writer_cleanup_failure_do_not_override_primary_or_neighbors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def scenario() -> None:
        client, readers, writers, leases = _async_client(monkeypatch, "incomplete")
        try:
            before = await client.get(_BASE + "/before")
            failed = await client.get(_BASE + "/partial")
            assert readers[1].body_waiting.is_set()
            assert client._connection is None and not client._buffer
            recovered = await client.get(_BASE + "/after")
            assert before.body == _BEFORE and recovered.body == _AFTER
            assert before.error is recovered.error is None
            assert (failed.status, failed.body, failed.error, failed.truncated) == (
                0,
                b"",
                "unexpected EOF: incomplete HTTP response",
                False,
            )
        finally:
            await client.close()
        _assert_async_closed(client, writers, leases)

    asyncio.run(scenario())


def test_async_event_gated_partial_cancellation_and_writer_failure_allow_clean_recovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def scenario() -> None:
        client, readers, writers, leases = _async_client(monkeypatch, "cancel")
        pending: asyncio.Task[Any] | None = None
        try:
            before = await client.get(_BASE + "/before")
            pending = asyncio.create_task(client.get(_BASE + "/partial"))
            await asyncio.wait_for(readers[1].body_waiting.wait(), 1)
            assert readers[1].blocked
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending
            assert not readers[1].blocked
            assert client._connection is None and not client._buffer
            recovered = await client.get(_BASE + "/after")
            assert before.body == _BEFORE and recovered.body == _AFTER
            assert before.error is recovered.error is None
            assert not before.truncated and not recovered.truncated
            assert client.last_exception is None
        finally:
            if pending is not None and not pending.done():
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)
            readers[1].release.set()
            await client.close()
        assert pending is not None and pending.done()
        _assert_async_closed(client, writers, leases)

    asyncio.run(scenario())
