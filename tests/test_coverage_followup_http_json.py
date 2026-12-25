"""Opt-in regression coverage for fragmented JSON and offline HTTP framing."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline HTTP/JSON follow-up", allow_module_level=True)

from redposture_core.clients.http_api import _parse_http_response_bytes_detailed  # noqa: E402
from redposture_core.json_stream import DiskJSONKey, JSONScalarStream  # noqa: E402


def test_unattached_completed_disk_key_is_released_when_json_value_is_missing() -> None:
    with tempfile.TemporaryDirectory() as root, pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(tempfile, "tempdir", root)
        parser = JSONScalarStream(lambda *_args: None)
        parser.feed(b'{"' + b"k" * 70_000 + b'":')
        frame_key = parser.stack[-1].key
        assert isinstance(frame_key, DiskJSONKey)
        assert frame_key.path.is_file()
        assert len(list(Path(root).iterdir())) == 1

        with pytest.raises(ValueError, match="incomplete JSON response"):
            parser.finish()

        assert not list(Path(root).iterdir())
        with pytest.raises(ValueError, match="incomplete JSON response"):
            parser.feed(b"null}")
        parser.close()
        assert not list(Path(root).iterdir())


def test_disk_key_already_exposed_to_callback_survives_later_abort() -> None:
    with tempfile.TemporaryDirectory() as root, pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(tempfile, "tempdir", root)
        emitted: list[tuple[tuple[object, ...], str, bool]] = []
        parser = JSONScalarStream(lambda path, text, complete: emitted.append((path, text, complete)))
        parser.feed(b'{"' + b"k" * 70_000 + b'":"' + b"v" * 4096)
        key = emitted[0][0][-1]
        assert isinstance(key, DiskJSONKey)
        key_path = key.path
        assert key_path.is_file()

        with pytest.raises(ValueError, match="incomplete JSON response"):
            parser.finish()

        assert key_path.is_file()
        assert b"".join(chunk.encode() for chunk in key.iter_text_chunks()) == b"k" * 70_000
        key.close()
        assert not list(Path(root).iterdir())


def test_nested_disk_key_in_emitted_path_survives_later_abort(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    emitted = []
    parser = JSONScalarStream(lambda path, text, complete: emitted.append((path, text, complete)))
    parser.feed(b'{"' + b"k" * 70_000 + b'":{"inner":"' + b"v" * 4096)
    key = emitted[0][0][0]
    assert isinstance(key, DiskJSONKey)
    try:
        with pytest.raises(ValueError, match="incomplete JSON response"):
            parser.finish()
        assert key.path.is_file()
        assert "".join(key.iter_text_chunks()) == "k" * 70_000
    finally:
        key.close()
        parser.close()
    assert not list(tmp_path.iterdir())


def test_previous_emitted_key_does_not_transfer_ownership_of_next_key(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    emitted = []
    parser = JSONScalarStream(lambda *args: emitted.append(args))
    parser.feed(b'{"first":"visible","' + b"k" * 70_000 + b'":')
    assert emitted == [(("first",), "visible", True)]
    key = parser.stack[-1].key
    assert isinstance(key, DiskJSONKey)
    try:
        with pytest.raises(ValueError, match="incomplete JSON response"):
            parser.finish()
        assert not key.path.exists()
    finally:
        key.close()
        parser.close()
    assert not list(tmp_path.iterdir())


def test_disk_key_in_container_end_callback_survives_callback_failure(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    emitted = []
    failure = OSError("controlled consumer failure")

    def complete(path, _kind):
        emitted.append(path)
        raise failure

    parser = JSONScalarStream(lambda *_args: None, on_container_end=complete)
    with pytest.raises(OSError) as raised:
        parser.feed(b'{"' + b"k" * 70_000 + b'":{}}')
    assert raised.value is failure
    key = emitted[0][0]
    assert isinstance(key, DiskJSONKey)
    try:
        assert key.path.is_file()
        assert "".join(key.iter_text_chunks()) == "k" * 70_000
    finally:
        key.close()
        parser.close()
    assert not list(tmp_path.iterdir())


def test_equal_disk_keys_keep_independent_ownership_after_partial_second_value(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    emitted = []
    parser = JSONScalarStream(lambda path, text, complete: emitted.append((path, text, complete)))
    raw_key = b"k" * 70_000
    parser.feed(b'{"' + raw_key + b'":"first","' + raw_key + b'":')
    first = emitted[0][0][0]
    second = parser.stack[-1].key
    assert first is not second and first == second
    try:
        with pytest.raises(ValueError, match="incomplete JSON response"):
            parser.finish()
        assert first.path.is_file()
        assert not second.path.exists()
        assert "".join(first.iter_text_chunks()) == "k" * 70_000
    finally:
        first.close()
        second.close()
        parser.close()
    assert not list(tmp_path.iterdir())


def test_disk_key_without_a_primitive_consumer_is_released_after_completion(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    parser = JSONScalarStream(lambda *_args: None)
    parser.feed(b'{"' + b"k" * 70_000 + b'":')
    key = parser.stack[-1].key
    assert isinstance(key, DiskJSONKey)
    try:
        parser.feed(b"null}")
        parser.finish()
        assert not key.path.exists()
    finally:
        key.close()
        parser.close()
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    ("raw", "expected_status", "expected_body", "expected_truncated"),
    [
        (b"HTTP/1.1 206 Partial\r\nContent-Length: 2\r\n\r\n\xcf\x80", 206, b"\xcf\x80", False),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nabcdefgh", 200, b"abcd", True),
    ],
    ids=["short-utf8-body-is-not-framing-truncated", "cap-preserves-status-and-marks-truncated"],
)
def test_http_content_length_and_cap_keep_status_and_truncation(
    raw: bytes, expected_status: int, expected_body: bytes, expected_truncated: bool
) -> None:
    status, headers, body, truncated = _parse_http_response_bytes_detailed(raw, response_cap=4)

    assert status == expected_status
    assert "Content-Length" in headers
    assert body == expected_body
    assert truncated is expected_truncated


@pytest.mark.parametrize("length", [b"-1", b"nope", b"9" * 5000], ids=["negative", "nonnumeric", "oversized-decimal"])
def test_invalid_content_length_is_never_returned_as_a_complete_body(length: bytes) -> None:
    raw = b"HTTP/1.1 200 OK\r\nContent-Length: " + length + b"\r\n\r\nok"

    with pytest.raises((ValueError, OverflowError)):
        _parse_http_response_bytes_detailed(raw, response_cap=32)


def test_incomplete_content_length_preserves_exceptional_status_evidence() -> None:
    raw = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 12\r\n\r\nshort"

    with pytest.raises(ConnectionError, match="5 bytes received, 12 expected"):
        _parse_http_response_bytes_detailed(raw, response_cap=32)
