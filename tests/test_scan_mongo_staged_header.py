"""READY Mongo terminal-header regressions; root alone executes runtime checks."""

from __future__ import annotations

import struct

import pytest
from bson import BSON

from redposture_core.clients.scan_mongodb_wire import ScanMongoFactory, ScanMongoWire, WireUnsupported


class MemorySocket:
    def __init__(self, chunks: list[bytes], *, final_error: Exception | None = None):
        self.chunks = list(chunks)
        self.final_error = final_error or AssertionError("reader requested bytes beyond a terminal prefix")
        self.reads: list[int] = []
        self.sent: list[bytes] = []
        self.timeout = 9.0
        self.timeout_changes: list[float] = []
        self.closed = False

    def recv(self, size):
        self.reads.append(size)
        if not self.chunks:
            raise self.final_error
        payload = self.chunks.pop(0)
        if len(payload) > size:
            self.chunks.insert(0, payload[size:])
        return payload[:size]

    def sendall(self, value):
        self.sent.append(value)

    def gettimeout(self):
        return self.timeout

    def settimeout(self, value):
        self.timeout_changes.append(value)
        self.timeout = value

    def close(self):
        self.closed = True


def _wire(sock):
    factory = ScanMongoFactory(None)
    wire = ScanMongoWire(factory, "mongodb://127.0.0.1:27017", {"socketTimeoutMS": 500})
    wire.sock = sock
    return factory, wire


@pytest.mark.parametrize("raw", [b"HTTP", b"-ERR", struct.pack("<i", 0), struct.pack("<i", 20)])
def test_mongo_invalid_length_prefix_requests_sdk_before_reading_rest_of_header(raw):
    sock = MemorySocket([raw])
    factory, wire = _wire(sock)
    with pytest.raises(WireUnsupported, match="length|correlation"):
        wire.command("admin", "hello")
    assert sock.reads == [4]
    assert factory.needs_sdk and sock.closed and wire.sock is None
    assert len(sock.sent) == 1  # Same original probe, not an extra request.


def test_mongo_unsupported_opcode_requests_sdk_without_waiting_for_ignored_body():
    # OP_COMPRESSED belongs to SDK verification. Its body is not decoded by
    # this restricted Scan transport, so waiting for it adds no proof.
    sock = MemorySocket([struct.pack("<iiii", 2000, 7, 1, 2012)])
    factory, wire = _wire(sock)
    with pytest.raises(WireUnsupported, match="opcode"):
        wire.command("admin", "hello")
    assert sum(sock.reads) == 16
    assert factory.needs_sdk and sock.closed and len(sock.sent) == 1


def _legacy_reply(*, response_to=1):
    body = struct.pack("<iqii", 0, 0, 0, 1) + BSON.encode({"ok": 1, "maxWireVersion": 17})
    return struct.pack("<iiii", 16 + len(body), 7, response_to, 1), body


def test_mongo_valid_legacy_frame_and_correlated_ack_are_still_complete():
    header, body = _legacy_reply()
    sock = MemorySocket([header[:4], header[4:9], header[9:], body[:3], body[3:]])
    factory, wire = _wire(sock)
    try:
        assert wire.command("admin", "hello") == {"ok": 1, "maxWireVersion": 17}
        assert not sock.chunks and not factory.needs_sdk
        assert len(sock.sent) == 1 and wire.wire_version == 17
    finally:
        wire.close()


def test_mongo_valid_header_with_incomplete_body_keeps_original_timeout():
    header, body = _legacy_reply()
    sock = MemorySocket([header, body[:3]], final_error=TimeoutError("original timeout"))
    factory, wire = _wire(sock)
    with pytest.raises(TimeoutError, match="original timeout"):
        wire.command("admin", "hello")
    assert not factory.needs_sdk and sock.closed and len(sock.sent) == 1


def test_mongo_wrong_correlation_keeps_sdk_verification():
    header, _body = _legacy_reply(response_to=2)
    sock = MemorySocket([header])
    factory, wire = _wire(sock)
    with pytest.raises(WireUnsupported, match="correlation"):
        wire.command("admin", "hello")
    assert factory.needs_sdk and sock.closed and len(sock.sent) == 1
