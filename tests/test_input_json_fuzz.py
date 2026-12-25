"""Opt-in synthetic JSON input properties for the incremental discovery reader."""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Iterator
from contextlib import closing, contextmanager
from itertools import cycle
from pathlib import Path
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run synthetic incremental JSON fuzz", allow_module_level=True)

from hypothesis import assume, example, given  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from redposture_core.discovery_json import DiskJSONDocument  # noqa: E402
from redposture_core.discovery_values import DiskBackedText, iter_json_chunks  # noqa: E402
from redposture_core.json_stream import DiskJSONKey, JSONPath, JSONScalarStream, SingleStringFieldStream  # noqa: E402

_TEXT = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=48)
_KEY = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=16)
_SCALAR = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2**53), max_value=2**53),
    st.floats(allow_nan=False, allow_infinity=False, width=64),
    _TEXT,
)
_JSON_VALUE = st.recursive(
    _SCALAR,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(_KEY, children, max_size=4),
    ),
    max_leaves=10,
)


@contextmanager
def _isolated_temp_root() -> Iterator[Path]:
    with tempfile.TemporaryDirectory() as root, pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(tempfile, "tempdir", root)
        yield Path(root)


def _assert_same_json_type_and_order(actual: Any, expected: Any) -> None:
    assert type(actual) is type(expected)
    if isinstance(expected, dict):
        assert list(actual) == list(expected)
        for key in expected:
            _assert_same_json_type_and_order(actual[key], expected[key])
    elif isinstance(expected, list):
        assert len(actual) == len(expected)
        for left, right in zip(actual, expected, strict=True):
            _assert_same_json_type_and_order(left, right)
    elif isinstance(expected, float):
        assert actual.hex() == expected.hex()
    else:
        assert actual == expected


def _feed(document: DiskJSONDocument, payload: bytes, widths: list[int]) -> None:
    offset = 0
    partitions = cycle(widths)
    while offset < len(payload):
        end = offset + next(partitions)
        document.feed(payload[offset:end])
        offset = end


@given(
    value=_JSON_VALUE,
    widths=st.lists(st.integers(min_value=1, max_value=37), min_size=1, max_size=24),
    ensure_ascii=st.booleans(),
)
@example(value={"first": "π😀", "nested": ['"\\\r\n\t', None, True, 0, -0.0]}, widths=[1], ensure_ascii=False)
@example(value={"π": "😀", "last": [False, {}, [], 1.5e-20]}, widths=[1], ensure_ascii=True)
def test_incremental_document_and_production_encoder_preserve_bounded_json(
    value: Any, widths: list[int], ensure_ascii: bool
) -> None:
    payload = json.dumps(value, ensure_ascii=ensure_ascii, allow_nan=False, separators=(",", ":")).encode()
    assume(len(payload) <= 8 * 1024)
    expected = json.loads(payload)
    with _isolated_temp_root() as root:
        with closing(DiskJSONDocument()) as document:
            _feed(document, payload, widths)
            rebuilt = json.loads("".join(iter_json_chunks(document.finish(), max_chars=17)))
            _assert_same_json_type_and_order(rebuilt, expected)
        assert not list(root.iterdir())


def test_incremental_document_spills_one_large_scalar_and_round_trips() -> None:
    value = "π" + "x" * 65_536
    expected = {"label": "ordinary", "value": value}
    payload = json.dumps(expected, ensure_ascii=False).encode()
    with _isolated_temp_root() as root:
        with closing(DiskJSONDocument()) as document:
            _feed(document, payload, [997])
            actual = document.finish()
            spilled = actual["value"]
            assert isinstance(spilled, DiskBackedText)
            with closing(spilled):
                assert spilled.path.is_file()
                assert spilled.byte_length == len(value.encode())
                rebuilt = json.loads("".join(iter_json_chunks(actual, max_chars=4096)))
                _assert_same_json_type_and_order(rebuilt, expected)
            del actual
        assert not list(root.iterdir())


@given(
    labels=st.lists(_TEXT, min_size=1, max_size=4),
    tail=st.sampled_from(
        [
            b',{"id":99,"name":"unfinished',  # unclosed string
            b',{"id":99,"name":"unfinished\\',  # incomplete escape
            b',{"id":99,"name":"unfinished\xe2\x82',  # truncated UTF-8 code point
            b',{"id":99,"nested":[2,3',  # unfinished structure
            b',{"id":99,}',  # invalid object syntax
            b"] trailing",  # bytes after a closed root array
        ]
    ),
    widths=st.lists(st.integers(min_value=1, max_value=19), min_size=1, max_size=16),
)
@example(labels=["π", "😀"], tail=b',{"id":99,"name":"unfinished\xe2\x82', widths=[1])
@example(labels=[""], tail=b"] trailing", widths=[128])
def test_malformed_root_array_exposes_only_completed_rows_and_cleans_store(
    labels: list[str], tail: bytes, widths: list[int]
) -> None:
    expected = [{"id": index, "label": label} for index, label in enumerate(labels)]
    payload = json.dumps(expected, ensure_ascii=False).encode()[:-1] + tail
    with _isolated_temp_root() as root:
        with closing(DiskJSONDocument()) as document:
            with pytest.raises(ValueError):
                _feed(document, payload, widths)
                document.finish()
            completed = document.completed_array()
            assert completed is not None
            rows = json.loads("".join(iter_json_chunks(completed)))
            _assert_same_json_type_and_order(rows, expected)
            del completed
        assert not list(root.iterdir())


def test_partial_completed_arrays_only_preserves_closed_envelope_prefix() -> None:
    payload = b'{"status":"partial","hits":[{"id":1,"name":"first"},{"id":2,"nested":{"ready":true},"name":"unfinished'
    with _isolated_temp_root() as root:
        with closing(DiskJSONDocument()) as document:
            with pytest.raises(ValueError):
                document.feed(payload)
                document.finish()

            partial = document.partial_value(completed_arrays_only=True)
            expected = {"status": "partial", "hits": [{"id": 1, "name": "first"}]}
            _assert_same_json_type_and_order(json.loads("".join(iter_json_chunks(partial))), expected)
            assert list(partial["hits"]) == expected["hits"]
        _assert_same_json_type_and_order(json.loads("".join(iter_json_chunks(partial))), expected)
        del partial
        assert not list(root.iterdir())


def test_empty_malformed_root_array_is_distinct_from_non_array_and_cleans_store() -> None:
    with _isolated_temp_root() as root:
        with closing(DiskJSONDocument()) as document:
            with pytest.raises(ValueError):
                document.feed(b"[")
                document.finish()
            completed = document.completed_array()
            assert completed is not None
            assert json.loads("".join(iter_json_chunks(completed))) == []
            del completed
        assert not list(root.iterdir())

        with closing(DiskJSONDocument()) as document:
            with pytest.raises(ValueError):
                document.feed(b"{")
                document.finish()
            assert document.completed_array() is None
        assert not list(root.iterdir())


@pytest.mark.parametrize(
    ("tail", "error"),
    [(b"", ValueError), (b"\xe2\x82", UnicodeDecodeError), (b'":', ValueError), (b'":12', ValueError)],
    ids=["open-key", "open-utf8", "unused-completed-key", "open-number"],
)
def test_finish_releases_only_the_unfinished_disk_key(tail: bytes, error: type[ValueError]) -> None:
    emitted: list[tuple[JSONPath, str, bool]] = []
    completed_key = b"a" * 4097
    payload = b'{"' + completed_key + b'":"first","' + b"b" * 70_000 + tail

    def record(path: JSONPath, value: str, complete: bool) -> None:
        emitted.append((path, value, complete))

    with _isolated_temp_root() as root, closing(JSONScalarStream(record)) as parser:
        parser.feed(payload)
        assert len(emitted) == 1
        path, value, complete = emitted[0]
        key = path[0]
        assert isinstance(key, DiskJSONKey)
        with closing(key):
            assert value == "first" and complete
            assert len(list(root.iterdir())) == 2
            with pytest.raises(error):
                parser.finish()
            assert list(root.iterdir()) == [key.path.parent]
            assert "".join(key.iter_text_chunks()).encode() == completed_key
            with pytest.raises(ValueError):
                parser.finish()
            assert len(emitted) == 1
        assert not list(root.iterdir())


@pytest.mark.parametrize(
    ("tail", "error"), [(b"", ValueError), (b"\xe2\x82", UnicodeDecodeError)], ids=["open-field", "open-utf8"]
)
def test_incomplete_selected_json_string_never_signals_completion(tail: bytes, error: type[ValueError]) -> None:
    events: list[str] = []
    parser = SingleStringFieldStream("content", events.append, on_complete=lambda: events.append("<complete>"))
    parser.feed(b'{"content":"prefix' + tail)
    with pytest.raises(error):
        parser.finish()
    assert events == ["prefix"]
    assert parser.decoder.getstate()[0] == b""
    assert parser.text == []
    with pytest.raises(ValueError, match="incomplete JSON response"):
        parser.feed(b'"}')

    valid = SingleStringFieldStream("content", events.append, on_complete=lambda: events.append("<complete>"))
    valid.feed(b'{"content":"\xe2\x82')
    valid.feed(b'\xac"}')
    valid.finish()
    assert events == ["prefix", "€", "<complete>"]


def test_json_feed_error_releases_unused_key_and_disables_continuation() -> None:
    emitted: list[tuple[JSONPath, str, bool]] = []
    completed_key = b"a" * 4097

    def record(path: JSONPath, value: str, complete: bool) -> None:
        emitted.append((path, value, complete))

    with _isolated_temp_root() as root, closing(JSONScalarStream(record)) as parser:
        parser.feed(b'{"' + completed_key + b'":"first","' + b"b" * 4097 + b'"')
        ((path, value, complete),) = emitted
        key = path[0]
        assert isinstance(key, DiskJSONKey)
        with closing(key):
            assert value == "first" and complete
            assert len(list(root.iterdir())) == 2
            with pytest.raises(ValueError, match="invalid JSON object separator") as caught:
                parser.feed(b"!")
            assert list(root.iterdir()) == [key.path.parent]
            assert "".join(key.iter_text_chunks()).encode() == completed_key
            with pytest.raises(ValueError, match="incomplete JSON response"):
                parser.feed(b':"second"}')
            with pytest.raises(ValueError, match="incomplete JSON response"):
                parser.finish()
            assert caught.value.args == ("invalid JSON object separator",)
            assert len(emitted) == 1
        assert not list(root.iterdir())


def test_selected_json_string_feed_error_never_signals_completion() -> None:
    events: list[str] = []
    parser = SingleStringFieldStream("content", events.append, on_complete=lambda: events.append("<complete>"))
    parser.feed(b'{"content":"first')
    with pytest.raises(ValueError, match="invalid JSON escape"):
        parser.feed(b" second\\q")
    assert events == ["first"]
    assert parser.text == []
    with pytest.raises(ValueError, match="incomplete JSON response"):
        parser.feed(b'n"}')
    with pytest.raises(ValueError, match="incomplete JSON response"):
        parser.finish()
    assert events == ["first"]
