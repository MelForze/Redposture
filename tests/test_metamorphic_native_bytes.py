"""Advanced-only offline byte fragmentation and DataRow codec equivalence."""

from __future__ import annotations

import hashlib
import json
import os
import struct
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 for native codec metamorphic cases", allow_module_level=True)

from redposture_core.modules.postgres.actions import (  # noqa: E402
    _pg_parse_data_row,
    _pg_read_discovery_message,
)
from redposture_core.modules.redis.actions import _read_resp  # noqa: E402

RECORDED = Path(__file__).parent / "fixtures/response_resilience/recorded"


class FragmentedBytes:
    def __init__(self, data, chunk):
        self.data = data
        self.chunk = chunk

    def recv(self, size):
        size = min(size, self.chunk)
        result, self.data = self.data[:size], self.data[size:]
        return result


def capture(name):
    entries = json.loads((RECORDED / f"{name}-provenance.json").read_text(encoding="utf-8"))
    assert len(entries) == 1
    entry = entries[0]
    assert entry["kind"] == "fresh-owned-product-response"
    payload = (RECORDED / entry["file"]).read_bytes()
    assert hashlib.sha256(payload).hexdigest() == entry["sha256"]
    return payload, entry


def data_row(fields):
    encoded = [struct.pack(">H", len(fields))]
    for field in fields:
        if field is None:
            encoded.append(struct.pack(">i", -1))
        else:
            raw = field.encode("utf-8")
            encoded.extend((struct.pack(">i", len(raw)), raw))
    return b"".join(encoded)


def framed_row(body):
    return b"D" + struct.pack(">I", len(body) + 4) + body


@pytest.mark.parametrize("chunk", [1, 2, 7, 64])
def test_recorded_redis_concatenation_matches_independent_decode(chunk):
    captures = [capture(name) for name in ("redis7", "redis8")]
    independent = []
    for payload, entry in captures:
        stream = FragmentedBytes(payload, len(payload))
        kind, body = _read_resp(stream)
        assert kind == "bulk" and stream.data == b""
        assert hashlib.sha256(body).hexdigest() == entry["expected_body_sha256"]
        independent.append((kind, body))
    sentinel = b":0\r\n"
    joined = FragmentedBytes(b"".join(payload for payload, _ in captures) + sentinel, chunk)
    assert _read_resp(joined) == independent[0]
    assert joined.data == captures[1][0] + sentinel
    assert _read_resp(joined) == independent[1]
    assert joined.data == sentinel
    assert _read_resp(joined) == ("integer", 0)
    assert joined.data == b""


@pytest.mark.parametrize("chunk", [1, 2, 7, 64])
def test_recorded_postgres_query_concatenation_preserves_all_frames(chunk):
    captures = [capture(name) for name in ("postgres16", "postgres18")]
    independently_decoded = []
    for payload, entry in captures:
        assert entry["session_keys_saved"] is False
        stream = FragmentedBytes(payload, len(payload))
        frames = [_pg_read_discovery_message(stream) for _ in range(4)]
        assert [kind.decode("ascii") for kind, _ in frames] == entry["frame_kinds"] == ["T", "D", "C", "Z"]
        assert frames[1] == (b"D", [entry["version"]])
        assert stream.data == b""
        independently_decoded.append(frames)
    sentinel = b"Z\x00\x00\x00\x05T"
    joined = FragmentedBytes(b"".join(payload for payload, _ in captures) + sentinel, chunk)
    assert [_pg_read_discovery_message(joined) for _ in range(4)] == independently_decoded[0]
    assert joined.data == captures[1][0] + sentinel
    assert [_pg_read_discovery_message(joined) for _ in range(4)] == independently_decoded[1]
    assert joined.data == sentinel
    assert _pg_read_discovery_message(joined) == (b"Z", b"T")
    assert joined.data == b""


@pytest.mark.parametrize("fields", [[None, "", "雪é"], [], ["", None, "line\n\x00end"]])
def test_wellformed_datarow_legacy_and_streaming_are_equivalent(fields):
    body = data_row(fields)
    assert _pg_parse_data_row(body) == fields
    sentinel = b"Z\x00\x00\x00\x05I"
    for chunk in (1, 2, 7, 64):
        stream = FragmentedBytes(framed_row(body) + sentinel, chunk)
        assert _pg_read_discovery_message(stream) == (b"D", _pg_parse_data_row(body))
        assert stream.data == sentinel
        assert _pg_read_discovery_message(stream) == (b"Z", b"I")
        assert stream.data == b""


@pytest.mark.parametrize(
    "body",
    [
        b"\x00\x01\x00\x00\x00",
        b"\x00\x01\x00\x00\x00\x02x",
        b"\x00\x01\xff\xff\xff\xfe",
    ],
    ids=["truncated-field-length", "truncated-field-value", "invalid-negative-length"],
)
def test_malformed_datarow_legacy_and_streaming_both_refuse(body):
    with pytest.raises(ValueError):
        _pg_parse_data_row(body)
    sentinel = b"Z\x00\x00\x00\x05I"
    stream = FragmentedBytes(framed_row(body) + sentinel, 2)
    with pytest.raises(ValueError):
        _pg_read_discovery_message(stream)
    # Refusal must not consume any byte belonging to the next outer message.
    assert stream.data.endswith(sentinel)


@pytest.mark.parametrize("fields", [[], ["", None], [None, "", "雪"]])
def test_datarow_in_frame_trailing_bytes_are_refused_by_both_codecs(fields):
    # PostgreSQL 18 message formats define exactly N length/value fields after
    # the DataRow count, with no trailing extension area:
    # https://www.postgresql.org/docs/18/protocol-message-formats.html
    complete = data_row(fields)
    assert _pg_parse_data_row(complete) == fields
    malformed = complete + b"x"
    sentinel = b"Z\x00\x00\x00\x05I"
    stream = FragmentedBytes(framed_row(malformed) + sentinel, 7)
    with pytest.raises(ValueError, match="unexpected bytes after DataRow values"):
        _pg_read_discovery_message(stream)
    assert stream.data.endswith(sentinel)
    with pytest.raises(ValueError, match="unexpected bytes after DataRow values"):
        _pg_parse_data_row(malformed)
