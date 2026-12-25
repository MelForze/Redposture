"""Opt-in Kafka framing checks with local, inert byte streams."""

from __future__ import annotations

import asyncio
import os
import struct
import tempfile
import weakref
from collections import deque
from collections.abc import Callable, Iterable
from pathlib import Path
from types import SimpleNamespace
from typing import IO

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run Kafka frame scenarios", allow_module_level=True)

from redposture_core.clients import kafka  # noqa: E402
from redposture_core.discovery_bytes import SpoolBytes  # noqa: E402


class _ByteStream:
    def __init__(self, chunks: Iterable[bytes], on_empty: Callable[[], bytes] = bytes) -> None:
        self.chunks = deque(chunks)
        self.on_empty = on_empty
        self.reads: list[int] = []
        self.timeout: float | None = 9.0
        self.timeout_changes: list[float | None] = []

    def recv(self, size: int) -> bytes:
        self.reads.append(size)
        if not self.chunks:
            return self.on_empty()
        chunk = self.chunks.popleft()
        if len(chunk) > size:
            self.chunks.appendleft(chunk[size:])
        return chunk[:size]

    def gettimeout(self) -> float | None:
        return self.timeout

    def settimeout(self, value: float | None) -> None:
        self.timeout = value
        self.timeout_changes.append(value)


@pytest.mark.parametrize(
    "prefix",
    [
        pytest.param(b"\x14\x03\x03\x00", id="tls-change-cipher-shape"),
        pytest.param(b"\x15\x03\x03\x00", id="tls-alert-shape"),
        pytest.param(b"\x16\x03\x03\x00", id="tls-handshake-shape"),
        pytest.param(b"\x20\x20\x20\x20", id="printable-length"),
    ],
)
def test_large_discovery_frame_length_reaches_the_spool(prefix: bytes, monkeypatch: pytest.MonkeyPatch) -> None:
    stream = _ByteStream((prefix[:2], prefix[2:]))
    budget = kafka.KafkaDiscoveryReadBudget(remaining=1024)
    spooled: list[tuple[object, int, kafka.KafkaDiscoveryReadBudget]] = []
    marker = b"local fixture"

    def capture(actual_stream: object, size: int, actual_budget: kafka.KafkaDiscoveryReadBudget) -> bytes:
        spooled.append((actual_stream, size, actual_budget))
        return marker

    monkeypatch.setattr(kafka, "_recv_spooled_frame", capture)

    assert kafka._recv_kafka_frame(stream, budget=budget, confirmed_kafka=True) == marker
    assert spooled == [(stream, struct.unpack(">i", prefix)[0], budget)]
    assert stream.reads == [4, 2]
    assert stream.timeout_changes == []


@pytest.mark.parametrize("with_budget", [False, True])
def test_detection_still_rejects_printable_frame_lengths(with_budget: bool) -> None:
    stream = _ByteStream((b"\x20\x20\x20\x20",))
    budget = kafka.KafkaDiscoveryReadBudget(remaining=1024) if with_budget else None

    with pytest.raises(ValueError, match="ASCII text"):
        kafka._recv_kafka_frame(stream, budget=budget)

    assert stream.reads == [4, 120]
    assert stream.timeout_changes == [0.2, 9.0]


@pytest.mark.parametrize("prefix", [b"\x14\x03\x03\x00", b"\x15\x03\x03\x00", b"\x16\x03\x03\x00"])
def test_detection_still_recognizes_tls_preludes(prefix: bytes) -> None:
    stream = _ByteStream((prefix,))

    with pytest.raises(kafka._TlsProbeError, match="TLS record prelude"):
        kafka._recv_kafka_frame(stream)

    assert stream.reads == [4]
    assert stream.timeout_changes == []


def test_detection_still_bounds_the_http_prelude_peek() -> None:
    stream = _ByteStream((b"HTTP/1.1 200 OK\r\n\r\n" + b"y" * 200,))

    with pytest.raises(ValueError, match="HTTP response"):
        kafka._recv_kafka_frame(stream)

    assert stream.reads == [4, 120]
    assert stream.chunks
    assert stream.timeout_changes == [0.2, 9.0]


@pytest.mark.parametrize("with_budget", [False, True])
def test_discovery_fetch_uses_confirmed_framing_after_list_offsets(
    with_budget: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests: list[tuple[int, bool]] = []

    def request(_stream: object, *, api_key: int, confirmed_kafka: bool = False, **_kwargs: object) -> bytes:
        requests.append((api_key, confirmed_kafka))
        if api_key == kafka.KAFKA_FETCH:
            raise kafka.KafkaDiscoveryBudgetExceeded("discover_time")
        return b"local offsets fixture"

    monkeypatch.setattr(kafka, "_send_kafka_request", request)
    monkeypatch.setattr(kafka, "_parse_list_offsets_response", lambda _payload, _correlation: (0, None))
    budget = kafka.KafkaDiscoveryReadBudget(remaining=1024) if with_budget else None

    items, correlation, error = kafka._read_partition_messages_on_leader(
        _ByteStream(()), 1, "fixture", 0, 1, budget=budget
    )

    assert requests == [(kafka.KAFKA_LIST_OFFSETS, False), (kafka.KAFKA_FETCH, with_budget)]
    assert list(items) == []
    assert (correlation, error) == (3, "discover_time")


def test_discovery_reads_a_spooled_frame_exactly_through_the_next_header() -> None:
    body = b"p" * 65_535 + b"\x00\n"
    following = b"next frame"
    stream = _ByteStream((struct.pack(">i", len(body)) + body + struct.pack(">i", len(following)) + following,))
    budget = kafka.KafkaDiscoveryReadBudget(remaining=1024)

    framed = kafka._recv_kafka_frame(stream, budget=budget)

    assert isinstance(framed, SpoolBytes)
    assert b"".join(framed.iter_chunks()) == body
    assert max(stream.reads) == 65_536
    assert kafka._recv_kafka_frame(stream, budget=budget) == following
    assert not stream.chunks


@pytest.mark.parametrize("cause", ["eof", "timeout", "deadline"])
def test_discovery_keeps_the_error_and_timeout_after_a_spooled_frame_stops(
    cause: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 5.0

    def stop_reading() -> bytes:
        nonlocal now
        if cause == "eof":
            return b""
        if cause == "deadline":
            now = 11.0
        raise TimeoutError("controlled socket timeout")

    monkeypatch.setattr(kafka, "time", SimpleNamespace(monotonic=lambda: now))
    stream = _ByteStream((struct.pack(">i", 65_537), b"partial payload"), stop_reading)
    budget = kafka.KafkaDiscoveryReadBudget(remaining=1024, deadline=10.0)
    expected, reason = {
        "eof": (ConnectionError, "unexpected EOF"),
        "timeout": (TimeoutError, "controlled socket timeout"),
        "deadline": (kafka.KafkaDiscoveryBudgetExceeded, "discover_time"),
    }[cause]

    with pytest.raises(expected, match=reason):
        kafka._recv_kafka_frame(stream, budget=budget)

    assert max(stream.reads) == 65_536
    assert stream.timeout_changes == [5.0, 9.0]


@pytest.mark.parametrize("cause", ["eof", "timeout", "deadline", "write", "cancelled"])
def test_failed_spooled_frame_releases_its_file_while_the_error_is_still_available(
    cause: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = 5.0

    def stop_reading() -> bytes:
        nonlocal now
        if cause == "eof":
            return b""
        if cause == "deadline":
            now = 11.0
            raise TimeoutError("controlled socket timeout")
        if cause == "cancelled":
            raise asyncio.CancelledError()
        raise TimeoutError("controlled socket timeout")

    stream = _ByteStream((struct.pack(">i", 65_537), b"partial payload"))
    stream.on_empty = stop_reading
    budget = kafka.KafkaDiscoveryReadBudget(remaining=1024)
    opened: list[weakref.ReferenceType[IO[bytes]]] = []

    def open_tracked_spool() -> IO[bytes]:
        spool_file = tempfile.TemporaryFile(dir=tmp_path)
        opened.append(weakref.ref(spool_file))
        return spool_file

    if cause == "deadline":
        monkeypatch.setattr(kafka, "time", SimpleNamespace(monotonic=lambda: now))
        budget.deadline = 10.0
    if cause == "write":

        def fail_write(_spool: SpoolBytes, _chunk: bytes) -> None:
            raise OSError("controlled spool write failure")

        monkeypatch.setattr(SpoolBytes, "write", fail_write)

    monkeypatch.setattr(kafka, "TemporaryFile", open_tracked_spool)
    expected, reason = {
        "eof": (ConnectionError, "unexpected EOF"),
        "timeout": (TimeoutError, "controlled socket timeout"),
        "deadline": (kafka.KafkaDiscoveryBudgetExceeded, "discover_time"),
        "write": (OSError, "controlled spool write failure"),
        "cancelled": (asyncio.CancelledError, None),
    }[cause]
    with pytest.raises(expected, match=reason) as failure:
        kafka._recv_kafka_frame(stream, budget=budget)

    assert failure.traceback
    (tracked,) = opened
    spool_file = tracked()
    try:
        if spool_file is not None and not spool_file.closed:
            pytest.fail("Kafka frame spool file is open while the failure is retained")
    finally:
        if spool_file is not None:
            spool_file.close()


def test_kafka_spool_close_error_keeps_original_frame_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with tempfile.TemporaryFile(dir=tmp_path) as spool_file:

        class CloseError:
            def close(self) -> None:
                spool_file.close()
                raise OSError("controlled spool close failure")

        monkeypatch.setattr(kafka, "TemporaryFile", CloseError)
        stream = _ByteStream((struct.pack(">i", 65_537),))
        budget = kafka.KafkaDiscoveryReadBudget(remaining=1024)

        with pytest.raises(ConnectionError, match="unexpected EOF") as failure:
            kafka._recv_kafka_frame(stream, budget=budget)

        assert spool_file.closed
        assert any("controlled spool close failure" in note for note in failure.value.__notes__)
