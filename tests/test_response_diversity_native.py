"""Advanced-only offline compatibility controls; no service or socket is opened."""

from __future__ import annotations

import hashlib
import json
import os
import struct
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 for offline decoder replay", allow_module_level=True)

CORPUS = Path(__file__).parent / "fixtures/response_resilience/native/decoder_controls.json"
RECORDED = Path(__file__).parent / "fixtures/response_resilience/recorded"


def sample(name: str) -> bytes:
    corpus = json.loads(CORPUS.read_text(encoding="utf-8"))
    assert corpus["provenance"] == "synthetic handwritten decoder controls; not recorded service responses"
    return bytes.fromhex(corpus["samples"][name])


class Replay:
    """Finite read-only stream, deliberately fragmented at every byte."""

    def __init__(self, data: bytes, max_chunk: int | None = 1) -> None:
        self.data = data
        self.max_chunk = max_chunk

    def recv(self, count: int) -> bytes:
        if self.max_chunk is not None:
            count = min(count, self.max_chunk)
        chunk, self.data = self.data[:count], self.data[count:]
        return chunk


@pytest.mark.parametrize("name", ["redis7", "redis8"])
def test_recorded_redis_info_body_and_following_reply(name: str) -> None:
    from redposture_core.modules.redis.actions import _read_resp

    entries = json.loads((RECORDED / f"{name}-provenance.json").read_text(encoding="utf-8"))
    assert len(entries) == 1
    entry = entries[0]
    assert entry["kind"] == "fresh-owned-product-response"
    assert entry["request"] == "INFO server"
    assert entry["image_id"].startswith("sha256:")
    assert entry["captured_utc"]
    assert entry["sanitization"].startswith("none;")
    payload = (RECORDED / entry["file"]).read_bytes()
    assert hashlib.sha256(payload).hexdigest() == entry["sha256"]
    following = b"+offline-boundary\r\n"
    decoded = []
    for max_chunk in (None, 1):
        stream = Replay(payload + following, max_chunk=max_chunk)
        kind, body = _read_resp(stream)
        assert kind == "bulk"
        assert hashlib.sha256(body).hexdigest() == entry["expected_body_sha256"]
        assert f"redis_version:{entry['version']}\r\n".encode("ascii") in body
        assert stream.data == following
        assert _read_resp(stream) == ("simple", "offline-boundary")
        assert stream.data == b""
        decoded.append(body)
    assert decoded[0] == decoded[1]


@pytest.mark.parametrize("name", ["postgres16", "postgres18"])
def test_recorded_postgres_query_response_frames_and_next_message(name: str) -> None:
    """Replay the recorded query response, not an entire connection/session."""
    from redposture_core.modules.postgres.actions import _pg_read_discovery_message

    entries = json.loads((RECORDED / f"{name}-provenance.json").read_text(encoding="utf-8"))
    assert len(entries) == 1
    entry = entries[0]
    assert entry["kind"] == "fresh-owned-product-response"
    assert entry["request"] == "SHOW server_version"
    assert entry["session_keys_saved"] is False
    assert entry["image_id"].startswith("sha256:")
    assert entry["captured_utc"]
    assert entry["sanitization"].startswith("none;")
    assert entry["frame_kinds"] == ["T", "D", "C", "Z"]
    payload = (RECORDED / entry["file"]).read_bytes()
    assert hashlib.sha256(payload).hexdigest() == entry["sha256"]
    # One text field with no relation/attribute source, PostgreSQL text OID 25.
    description = b"\x00\x01server_version\x00" + struct.pack(">IhIhih", 0, 0, 25, -1, -1, 0)
    expected = [
        (b"T", description),
        (b"D", [entry["version"]]),
        (b"C", b"SHOW\x00"),
        (b"Z", b"I"),
    ]
    following = b"Z\x00\x00\x00\x05T"
    for max_chunk in (None, 1):
        stream = Replay(payload + following, max_chunk=max_chunk)
        frames = [_pg_read_discovery_message(stream) for _ in entry["frame_kinds"]]
        assert frames == expected
        assert b"K" not in [kind for kind, _ in frames]
        assert stream.data == following
        assert _pg_read_discovery_message(stream) == (b"Z", b"T")
        assert stream.data == b""


def test_redis_nested_null_empty_binary_and_next_reply_are_distinct() -> None:
    from redposture_core.modules.redis.actions import _read_resp

    payload = sample("redis_nested")
    stream = Replay(payload + b"-ERR replay sentinel\r\n")
    assert _read_resp(stream) == ("array", [None, b"", [b"\x00\xff", 0]])
    assert stream.data == b"-ERR replay sentinel\r\n"
    assert _read_resp(stream) == ("error", "ERR replay sentinel")
    assert stream.data == b""
    for stop in range(len(payload)):
        with pytest.raises(ConnectionError):
            _read_resp(Replay(payload[:stop]))


def test_postgres_datarow_null_empty_and_utf8_have_distinct_lengths() -> None:
    from redposture_core.modules.postgres.actions import _pg_parse_data_row, _pg_read_discovery_message

    payload = sample("postgres_row")
    assert _pg_parse_data_row(payload) == [None, "", "é"]
    frame = b"D" + (len(payload) + 4).to_bytes(4, "big") + payload
    ready = b"Z\x00\x00\x00\x05I"
    stream = Replay(frame + ready)
    assert _pg_read_discovery_message(stream) == (b"D", [None, "", "é"])
    assert stream.data == ready
    assert _pg_read_discovery_message(stream) == (b"Z", b"I")
    assert stream.data == b""
    extra = b"D" + (len(payload) + 5).to_bytes(4, "big") + payload + b"x"
    with pytest.raises(ValueError, match="unexpected bytes after DataRow values"):
        _pg_read_discovery_message(Replay(extra))
    for stop in range(len(payload)):
        with pytest.raises(ValueError):
            _pg_parse_data_row(payload[:stop])


def test_zookeeper_keeper_chained_nullable_buffers_preserve_offset() -> None:
    from redposture_core.clients.zookeeper import _decode_zk_buffer

    payload = sample("zk_buffers")
    offset = 0
    for expected in (None, b"", b"\x00\xff"):
        value, offset = _decode_zk_buffer(payload, offset)
        assert value == expected
    assert offset == len(payload) - 4
    assert payload[offset:] == b"next"
    for stop in range(8, 14):
        with pytest.raises(ValueError):
            _decode_zk_buffer(payload[:stop], 8)


def test_grpc_zero_message_before_unknown_field_message_is_retained() -> None:
    from redposture_core.clients.grpc import _decode_grpc_frames, _parse_health_message

    payload = sample("grpc_default_unknown")
    messages, error = _decode_grpc_frames(payload)
    assert (messages, error) == ([b"", b"\x08\x01\x98\x06\x07"], None)
    assert [_parse_health_message(message) for message in messages] == ["UNKNOWN", "SERVING"]
    for stop in range(6, len(payload)):
        retained, error = _decode_grpc_frames(payload[:stop])
        assert retained == [b""]
        assert error == ("trailing bytes after gRPC frames" if stop < 10 else "truncated gRPC frame")


def test_clickhouse_incomplete_read_does_not_consume_next_value() -> None:
    from redposture_core.clients.async_clickhouse_detect import _MemoryReader, _NeedBytes

    reader = _MemoryReader(b"\x00\xfftail")
    assert reader.read(0) == b""
    assert reader.read(2) == b"\x00\xff"
    with pytest.raises(_NeedBytes) as failure:
        reader.read(5)
    assert failure.value.size == 1
    assert reader.position == 2
    assert reader.read(4) == b"tail"


def test_oracle_packet_length_excludes_following_packet_bytes() -> None:
    from redposture_core.clients.oracle import OracleTnsError, parse_tns_packet

    payload = sample("oracle_empty_data")
    parsed = parse_tns_packet(payload + b"next")
    assert (parsed["length"], parsed["type"], parsed["payload"], parsed["text"]) == (8, 6, b"", "")
    for stop in range(len(payload)):
        with pytest.raises(OracleTnsError):
            parse_tns_packet(payload[:stop])
