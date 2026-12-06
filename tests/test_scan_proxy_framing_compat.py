"""Stdlib parity on already-sent SOCKS HTTP responses; never replay a request.

The memory wire deliberately splits every byte. Live SOCKS/CLI tests are run
sequentially by the coordinating agent, using the same candidate implementation.
"""

from __future__ import annotations

import asyncio
import gzip
import http.client
import io
from collections import deque
from typing import Any, cast

import pytest

from redposture_core.clients import scan_proxy_async_candidate as candidate_module
from redposture_core.clients.http_api import HttpResponse, decode_http_content
from redposture_core.clients.http_handoff import _SocketStream
from redposture_core.clients.http_session import _response_headers
from redposture_core.clients.scan_proxy_async_candidate import CandidateProxyHttp
from redposture_core.network_proxy import ProxyConfig

URL = "http://memory.remote.test:8080/exact"


class WireSocket:
    def __init__(self) -> None:
        self.closed = False

    def fileno(self) -> int:
        return -1 if self.closed else 123

    def close(self) -> None:
        self.closed = True


class WireIO:
    def __init__(self, replies: list[bytes], split: int, *, stall: bool = False) -> None:
        self.replies = deque(replies)
        self.chunks: deque[bytes] = deque()
        self.split = split
        self.sockets: dict[Any, float] = {}
        self.sent: list[bytes] = []
        self.network_attempts = 0
        self.read_calls = 0
        self.stall = stall
        self.blocked = asyncio.Event()
        self.release = asyncio.Event()

    async def sendall(self, sock: WireSocket, data: bytes) -> None:
        assert not sock.closed
        self.sent.append(bytes(data))
        reply = self.replies.popleft()
        self.chunks.extend(reply[i : i + self.split] for i in range(0, len(reply), self.split))

    async def recv(self, sock: WireSocket, size: int) -> bytes:
        self.read_calls += 1
        await asyncio.sleep(0)
        if self.chunks:
            chunk = self.chunks.popleft()
            if len(chunk) > size:
                self.chunks.appendleft(chunk[size:])
                chunk = chunk[:size]
            return chunk
        if self.stall:
            self.blocked.set()
            try:
                await asyncio.wait_for(self.release.wait(), self.sockets[sock])
            except TimeoutError as error:
                raise TimeoutError("timed out") from error
        return b""

    def close(self) -> None:
        for sock in self.sockets:
            sock.close()
        self.sockets.clear()


class MemoryProxyHttp(CandidateProxyHttp):
    def __init__(self, replies: list[bytes], split: int, *, stall: bool = False, retries: int = 0) -> None:
        super().__init__(
            proxy=ProxyConfig("socks5h", "127.0.0.1", 1080, None, None, "socks5h://127.0.0.1:1080"),
            timeout=0.1,
            retries=retries,
            max_bytes=4096,
        )
        self.wire = WireIO(replies, split, stall=stall)

    async def _open(self, host, port, tls, timeout):
        assert (host, port, tls) == ("memory.remote.test", 8080, None)
        sock = WireSocket()
        self.wire.sockets[sock] = timeout
        self.wire.network_attempts += 1
        self._proxy_io = cast(Any, self.wire)
        recording = getattr(candidate_module, "_CandidateRecordingStream", None)
        stream = (
            recording(self, self.wire, sock)
            if recording is not None
            else _SocketStream(cast(Any, self.wire), cast(Any, sock))
        )
        cast(Any, self)._stream = stream
        return cast(asyncio.StreamReader, stream), cast(asyncio.StreamWriter, stream)


class ReferenceSocket:
    def __init__(self, wire: bytes) -> None:
        self.wire = wire

    def makefile(self, *_args, **_kwargs):
        return io.BytesIO(self.wire)


def reference(wire: bytes, method: str = "GET") -> HttpResponse:
    message = http.client.HTTPResponse(cast(Any, ReferenceSocket(wire)), method=method)
    try:
        message.begin()
        body = message.read(4097)
        if len(body) <= 4096 and message.length is not None and message.length > 0:
            raise ConnectionError("unexpected EOF: incomplete HTTP response body")
        return decode_http_content(
            HttpResponse(
                message.status, body[:4096], _response_headers(message.getheaders()), truncated=len(body) > 4096
            ),
            max_bytes=4096,
        )
    finally:
        message.close()


def projection(response: HttpResponse):
    return response.status, response.body, response.headers, response.error, response.truncated


GZIP = gzip.compress(b"decoded exact", mtime=0)
FRAMES = [
    pytest.param(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok", 0, id="identical-cl"),
    pytest.param(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\ncontent-length: 2\r\n\r\nok", 0, id="cl-spelling-preserved"),
    pytest.param(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 9\r\n\r\nok", 1, id="conflicting-cl-stdlib-first"
    ),
    pytest.param(b"HTTP/1.1 200 OK\r\nContent-Length: 02\r\nContent-Length: 2\r\n\r\nok", 1, id="equivalent-cl-stdlib"),
    pytest.param(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Trailer: yes\r\n\r\n",
        0,
        id="chunk-trailer",
    ),
    pytest.param(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 100\r\n\r\n2\r\nok\r\n0\r\n\r\n",
        1,
        id="te-overrides-cl",
    ),
    pytest.param(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
        1,
        id="duplicate-te",
    ),
    pytest.param(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;" + b"x" * 256 + b"\r\nok\r\n0\r\n\r\n",
        1,
        id="large-valid-chunk-extension",
    ),
    pytest.param(
        b"HTTP/1.1 100 Continue\r\nX-Interim: one\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok",
        0,
        id="continue-duplicate-cl",
    ),
    pytest.param(b"HTTP/1.1 103 Early Hints\r\nLink: </asset>\r\n\r\n", 1, id="103-stdlib-result"),
    pytest.param(b"HTTP/1.1 204 No Content\r\nContent-Length: 2\r\n\r\n", 0, id="204-zero-body"),
    pytest.param(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nclose-body", 0, id="eof-framing"),
    pytest.param(
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip \r\nContent-Length: "
        + str(len(GZIP)).encode()
        + b"\r\nContent-Length: "
        + str(len(GZIP)).encode()
        + b"\r\n\r\n"
        + GZIP,
        0,
        id="gzip-duplicate-cl",
    ),
]


@pytest.mark.parametrize("wire,fallbacks", FRAMES)
@pytest.mark.parametrize("split", [1, 2, 7, 65536])
def test_native_or_same_socket_stdlib_matches_reference_without_http_replay(wire, fallbacks, split):
    expected = reference(wire)

    async def run():
        async with MemoryProxyHttp([wire], split) as client:
            response = await client.get(URL)
            assert projection(response) == projection(expected)
            assert client.stdlib_fallbacks == fallbacks
            assert client.stats()["requests"] == len(client.wire.sent) == 1
            assert client._capture is None
        assert not client.wire.sockets and client.socket_free()

    asyncio.run(run())


def test_identical_duplicate_cl_reuses_keepalive_and_preserves_every_request():
    wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok"

    async def run():
        async with MemoryProxyHttp([wire, wire], 1) as client:
            for path in ("/first", "/second"):
                response = await client.get(URL.replace("/exact", path))
                assert projection(response) == projection(reference(wire))
            assert client.network_attempts == client.stats()["connections"] == 1
            assert client.stdlib_fallbacks == 0 and len(client.wire.sent) == 2
            assert b"GET /first HTTP/1.1" in client.wire.sent[0]
            assert b"GET /second HTTP/1.1" in client.wire.sent[1]

    asyncio.run(run())


@pytest.mark.parametrize("method", ["HEAD", "POST"])
def test_same_socket_fallback_never_resends_non_get_request(method):
    wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 9\r\n\r\n" + (b"" if method == "HEAD" else b"ok")

    async def run():
        async with MemoryProxyHttp([wire], 1) as client:
            response = await client.request(method, URL, body=b"payload" if method == "POST" else None)
            assert projection(response) == projection(reference(wire, method))
            assert len(client.wire.sent) == 1 and client.stdlib_fallbacks == 1

    asyncio.run(run())


def test_head_with_duplicate_transfer_encoding_does_not_read_a_body():
    wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"

    async def run():
        async with MemoryProxyHttp([wire], 1, stall=True) as client:
            response = await client.request("HEAD", URL)
            assert projection(response) == projection(reference(wire, "HEAD"))
            assert not client.wire.blocked.is_set() and len(client.wire.sent) == 1
            assert client.stdlib_fallbacks == 1

    asyncio.run(run())


@pytest.mark.parametrize(
    "partial",
    [
        b"HTTP/1.1 2",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\na",
    ],
)
def test_partial_eof_is_not_reported_as_a_complete_finding_and_does_not_replay(partial):
    async def run():
        async with MemoryProxyHttp([partial], 1) as client:
            response = await client.get(URL)
            assert response.status == 0 and response.error and not response.body
            assert len(client.wire.sent) == 1
            assert client._capture is None and client.socket_free()

    asyncio.run(run())


@pytest.mark.parametrize("cancel", [False, True])
@pytest.mark.parametrize(
    "wire,fallbacks",
    [
        (b"HTTP/1.1 200", 0),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab", 0),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 9\r\n\r\nab", 1),
    ],
)
def test_timeout_or_cancel_during_header_body_or_stdlib_suffix_closes_capture_and_socket(cancel, wire, fallbacks):

    async def run():
        client = MemoryProxyHttp([wire], 1, stall=True)
        try:
            task = asyncio.create_task(client.get(URL))
            await client.wire.blocked.wait()
            if cancel:
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            else:
                response = await task
                assert response.status == 0 and response.error and "timed out" in response.error
            assert len(client.wire.sent) == 1 and client.stdlib_fallbacks == fallbacks
            assert client._capture is None and client.socket_free()
        finally:
            await client.close()

    asyncio.run(run())


def test_byte_split_stdlib_body_suffix_is_batched_before_reparsing_prefix():
    body = b"body" * 256
    wire = b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nContent-Length: 2048\r\n\r\n" + body

    async def run():
        async with MemoryProxyHttp([wire], 1) as client:
            response = await client.get(URL)
            assert response.body == body and response.status == 200 and not response.error
            assert client.stdlib_fallbacks == 1 and client.stdlib_parser_resumes <= 3
            assert len(client.wire.sent) == 1

    asyncio.run(run())


@pytest.mark.parametrize("conflicting", [False, True])
def test_existing_body_cap_is_preserved_in_native_and_same_socket_paths(conflicting):
    body = b"x" * 5000
    second = b"5001" if conflicting else b"5000"
    wire = b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\nContent-Length: " + second + b"\r\n\r\n" + body

    async def run():
        async with MemoryProxyHttp([wire], 7) as client:
            response = await client.get(URL)
            assert projection(response) == projection(reference(wire))
            assert response.truncated and len(response.body) == 4096
            assert client.stdlib_fallbacks == int(conflicting) and len(client.wire.sent) == 1
            assert client.socket_free()

    asyncio.run(run())


def test_large_valid_header_continues_same_socket_and_closes_disk_backed_capture(monkeypatch):
    from redposture_core.clients import scan_proxy_async_candidate as candidate

    wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Large: " + b"x" * 65500 + b"\r\n\r\nok"
    captures = []
    original = candidate.tempfile.SpooledTemporaryFile

    def create(*args, **kwargs):
        file = original(*args, **kwargs)
        captures.append(file)
        return file

    monkeypatch.setattr(candidate.tempfile, "SpooledTemporaryFile", create)

    async def run():
        async with MemoryProxyHttp([wire], 65536) as client:
            response = await client.get(URL)
            assert projection(response) == projection(reference(wire))
            assert client.stdlib_fallbacks == 1 and len(client.wire.sent) == 1

    asyncio.run(run())
    assert len(captures) == 1 and captures[0].closed and getattr(captures[0], "_rolled", False)


@pytest.mark.parametrize("count", [16, 256])
def test_many_tiny_chunks_do_not_reparse_completed_body_quadratically(count):
    # Duplicate transfer-encoding forces the same-socket stdlib branch before
    # body parsing. Each completed chunk must remain committed across waits.
    wire = (
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"
        + b"1\r\nx\r\n" * count
        + b"0\r\nX-Trailer: yes\r\n\r\n"
    )

    async def run():
        async with MemoryProxyHttp([wire], 1) as client:
            response = await client.get(URL)
            assert projection(response) == projection(reference(wire))
            assert client.stdlib_fallbacks == 1 and client.stdlib_header_parses == 1
            assert client.stdlib_parser_bytes <= len(wire) * 6
            assert client.stdlib_parser_resumes <= count * 6 + 20
            assert client.wire.read_calls <= len(wire) + 2
            assert len(client.wire.sent) == 1

    asyncio.run(run())


@pytest.mark.parametrize("replacement", ["origin", "closing"])
def test_capture_prefix_ownership_changes_with_actual_selected_stream(replacement):
    first = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    poison = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nWRONG"
    second = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 9\r\n\r\nOK"

    class OtherHostMemory(MemoryProxyHttp):
        async def _open(self, host, port, tls, timeout):
            return await super()._open("memory.remote.test", port, tls, timeout)

    async def run():
        async with OtherHostMemory([first, second], 65536) as client:
            assert (await client.get(URL)).body == b"ok"
            client._buffer.extend(poison)
            target = URL
            if replacement == "origin":
                target = URL.replace("memory.remote.test", "other.remote.test")
            else:
                assert client._stream is not None
                client._stream.sock.close()
            response = await client.get(target)
            assert response.body == b"OK" and response.status == 200 and not response.error
            assert client.stdlib_fallbacks == 1 and client.network_attempts == 2
            assert len(client.wire.sent) == 2

    asyncio.run(run())


@pytest.mark.parametrize(
    "wire",
    [
        b"HTTP/1.1 200 OK\nContent-Length: 2\n\nok",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\n\nok",
        b"HTTP/1.1 200 OK\nContent-Length: 2\r\n\r\nok",
        b"HTTP/1.1 200 OK\nContent-Length: 2\nContent-Length: 2\n\nok",
    ],
)
def test_complete_lf_header_is_recognized_before_timeout_without_more_io(wire):
    import time

    async def run():
        async with MemoryProxyHttp([wire], 1, stall=True) as client:
            response = await client.get(URL, deadline=time.monotonic() + 0.2)
            assert projection(response) == projection(reference(wire))
            assert not client.wire.blocked.is_set(), "complete framed response waited for bytes it did not need"
            assert len(client.wire.sent) == 1

    asyncio.run(run())


@pytest.mark.parametrize("failure_at", ["initial_prefix", "read_prefix"])
def test_capture_disk_write_failure_closes_resources_without_accepting_partial_data(monkeypatch, failure_at):
    from redposture_core.clients import scan_proxy_async_candidate as candidate

    original = candidate.tempfile.SpooledTemporaryFile
    captures = []

    class DiskFailure:
        def __init__(self, *args, **kwargs):
            self.file = original(*args, **kwargs)
            captures.append(self)

        def write(self, data):
            if data:
                raise OSError("QA capture disk full")
            return self.file.write(data)

        def __getattr__(self, name):
            return getattr(self.file, name)

    wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

    async def run():
        client = MemoryProxyHttp([wire, wire], 1)
        try:
            if failure_at == "initial_prefix":
                assert (await client.get(URL)).body == b"ok"
                client._buffer.extend(b"old prefix")
            monkeypatch.setattr(candidate.tempfile, "SpooledTemporaryFile", DiskFailure)
            response = await client.get(URL)
            assert response.status == 0 and not response.body and response.error
            assert "QA capture disk full" in response.error
            assert client._capture is None and client.socket_free()
            assert len(client.wire.sent) == 1
        finally:
            await client.close()

    asyncio.run(run())
    assert len(captures) == 1 and captures[0].file.closed


def test_negative_chunk_in_stdlib_suffix_never_becomes_truncated_success():
    # Duplicate TE takes the same-socket stdlib branch. A negative chunk then
    # must not turn _safe_read(-1) plus a body over the cap into HTTP 200.
    wire = (
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"-1\r\n" + b"x" * 5000 + b"\r\n0\r\n\r\n"
    )
    with pytest.raises(http.client.IncompleteRead):
        reference(wire)

    async def run():
        async with MemoryProxyHttp([wire], 7) as client:
            response = await client.get(URL)
            assert response.status == 0 and response.error and not response.body
            assert not response.truncated
            assert client.stdlib_fallbacks == 1 and len(client.wire.sent) == 1
            assert client._capture is None and client.socket_free()

    asyncio.run(run())
