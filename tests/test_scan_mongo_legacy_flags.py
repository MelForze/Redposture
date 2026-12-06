"""One-socket Scan accepts the standard AwaitCapable legacy Hello flag only."""

import struct

import pytest
from bson import BSON

from redposture_core.clients.scan_mongodb_wire import WireUnsupported
from tests.test_scan_mongo_staged_header import MemorySocket, _wire

HELLO = {"ok": 1, "isWritablePrimary": True, "minWireVersion": 0, "maxWireVersion": 21}


def _reply(document, *, flags=8, cursor=0, start=0, count=1, response_to=1):
    body = struct.pack("<iqii", flags, cursor, start, count) + BSON.encode(document)
    return struct.pack("<iiii", 16 + len(body), 7, response_to, 1) + body


def _msg(document, *, flags=0, response_to):
    body = struct.pack("<iB", flags, 0) + BSON.encode(document)
    return struct.pack("<iiii", 16 + len(body), 7, response_to, 2013) + body


@pytest.mark.parametrize("command", ["hello", "isMaster"])
@pytest.mark.parametrize("flags", [0, 8])
def test_legacy_handshake_accepts_only_safe_await_capable_bit(command, flags):
    sock = MemorySocket([_reply(HELLO, flags=flags)])
    factory, wire = _wire(sock)
    try:
        assert wire.command("admin", command) == HELLO
        assert not factory.needs_sdk and wire.sock is sock and not sock.closed
        assert wire.wire_version == 21
        assert len(sock.sent) == 1 and not sock.chunks
        request = sock.sent[0]
        assert struct.unpack("<iiii", request[:16])[3] == 2004
        assert BSON.encode({command: 1}) in request
    finally:
        wire.close()


def test_await_capable_hello_keeps_build_info_and_catalog_on_same_socket():
    names = {"ok": 1, "databases": [{"name": "admin"}, {"name": "app"}]}
    sock = MemorySocket(
        [_reply(HELLO), _msg({"ok": 1, "version": "7.0.43"}, response_to=2), _msg(names, response_to=3)]
    )
    factory, wire = _wire(sock)
    try:
        assert wire.command("admin", "hello") == HELLO
        assert wire.server_info() == {"ok": 1, "version": "7.0.43"}
        assert wire.list_database_names() == ["admin", "app"]
        assert not factory.needs_sdk and wire.sock is sock and not sock.closed
        assert [struct.unpack("<iiii", data[:16])[3] for data in sock.sent] == [2004, 2013, 2013]
        assert not sock.chunks and wire.timeout == 0.5
    finally:
        wire.close()


@pytest.mark.parametrize(
    "envelope",
    [
        {"flags": 1},
        {"flags": 2},
        {"flags": 4},
        {"flags": 9},
        {"flags": 10},
        {"flags": 12},
        {"flags": 16},
        {"flags": -1},
        {"cursor": 1},
        {"start": 1},
        {"count": 0},
        {"count": 2},
        {"response_to": 2},
    ],
)
def test_await_capable_exception_does_not_weaken_legacy_envelope_guards(envelope):
    sock = MemorySocket([_reply(HELLO, **envelope)])
    factory, wire = _wire(sock)
    with pytest.raises(WireUnsupported, match="envelope|correlation"):
        wire.command("admin", "hello")
    assert factory.needs_sdk and sock.closed and wire.sock is None
    assert len(sock.sent) == 1 and wire.wire_version is None


@pytest.mark.parametrize("flags", [2, 10])
def test_query_failure_is_never_an_acknowledged_handshake(flags):
    sock = MemorySocket([_reply({"$err": "query failed", "code": 13}, flags=flags)])
    factory, wire = _wire(sock)
    with pytest.raises(WireUnsupported, match="envelope"):
        wire.command("admin", "hello")
    assert factory.needs_sdk and sock.closed and len(sock.sent) == 1


def test_await_capable_legacy_bit_does_not_relax_op_msg_flags():
    sock = MemorySocket([_reply(HELLO, flags=0), _msg({"ok": 1, "version": "7.0.43"}, flags=8, response_to=2)])
    factory, wire = _wire(sock)
    assert wire.command("admin", "hello") == HELLO
    with pytest.raises(WireUnsupported, match="flags/sequences"):
        wire.server_info()
    assert factory.needs_sdk and sock.closed and len(sock.sent) == 2
