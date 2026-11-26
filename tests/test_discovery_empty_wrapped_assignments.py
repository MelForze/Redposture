"""Prepared only; execute after root grants the sequential test lease."""

from __future__ import annotations

import pytest

from redposture_core.discovery_engine import _scan_text_chunks
from redposture_core.discovery_rules import analyze_value
from redposture_core.discovery_values import DiskBackedText


def text(value):
    return "".join(value.iter_text_chunks()) if isinstance(value, DiskBackedText) else value


@pytest.mark.parametrize("quote", ["'", '"'])
@pytest.mark.parametrize("space", ["", "   "])
def test_closed_empty_whole_assignment_is_complete_without_secret(quote, space):
    # Short materialized input may avoid the stream state machine. A long
    # harmless suffix forces that same closed empty wrapper through it.
    for trailer in ["", " /* harmless trailing context */" * 4]:
        body = "SELECT " + quote + "password=" + space + quote + ";" + trailer
        assert not [item for item in analyze_value(body) if item.available]
        for portion in [1, 3, 64, 65536]:
            found, complete = _scan_text_chunks((body[i : i + portion] for i in range(0, len(body), portion)), "$", 64)
            assert not list(found)
            assert complete, getattr(found, "incomplete_reason", None)
    # Matching outer closure must not steal the established value-quote form.
    inner = '"' if quote == "'" else "'"
    body = "SELECT " + quote + "password=" + inner + "qa-priority-control!42" + inner + quote + ";"
    assert {text(item.value) for item in analyze_value(body) if item.available} == {"qa-priority-control!42"}
    found, complete = _scan_text_chunks((body[i : i + 3] for i in range(0, len(body), 3)), "$", 64)
    assert complete
    assert {text(item.value) for item in found} == {"qa-priority-control!42"}


@pytest.mark.parametrize("quote", ["'", '"'])
def test_closed_empty_does_not_block_following_secret_or_alias(quote):
    for tail in [";", " AS value;", " ) ,", ""]:
        body = "SELECT " + quote + "password=" + quote + tail
        if tail:
            body += " token=owned-following-secret!42;" + " /* neutral suffix */" * 4
            expected = {"owned-following-secret!42"}
        else:
            expected = set()
        assert {text(item.value) for item in analyze_value(body) if item.available} == expected
        for portion in [1, 3, 64, 65536]:
            found, complete = _scan_text_chunks((body[i : i + portion] for i in range(0, len(body), portion)), "$", 64)
            assert complete, getattr(found, "incomplete_reason", None)
            assert {text(item.value) for item in found} == expected


@pytest.mark.parametrize("quote", ["'", '"'])
def test_end_of_chunk_does_not_complete_half_of_value_quote(quote):
    # A buffer ending at the apparent empty close is not final EOF. The next
    # characters establish the existing value-quoted assignment form.
    for suffix, complete, expected in [
        ("owned-inner-secret!42" + quote + quote + ";", True, {"owned-inner-secret!42"}),
        ("owned-unfinished-secret!42", False, set()),
    ]:
        prefix = "SELECT " + quote + "password=" + quote
        body = prefix + suffix
        assert {text(item.value) for item in analyze_value(body) if item.available} == expected
        found, actual_complete = _scan_text_chunks(iter([prefix, suffix + " /* forced state */" * 5]), "$", 64)
        assert actual_complete is complete
        assert {text(item.value) for item in found} == expected
