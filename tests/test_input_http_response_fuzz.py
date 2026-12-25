"""Opt-in offline properties for equivalent bounded HTTP response formats."""

from __future__ import annotations

import gzip
import json
import os
from dataclasses import replace
from typing import Literal

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline HTTP response format fuzz", allow_module_level=True)

from hypothesis import example, given  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from redposture_core.clients.http_api import HttpResponse, decode_http_content  # noqa: E402

_TEXT = st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=128)
_COUNT = st.integers(min_value=0, max_value=10_000)
_ENCODING_HEADERS = st.sampled_from(
    (
        ("Content-Encoding", "gzip"),
        ("content-encoding", " GZIP "),
        ("CONTENT-ENCODING", "\tgZiP\t"),
    )
)
_RESPONSE = HttpResponse(
    200,
    b"",
    {"Content-Type": "application/json", "X-Fixture-State": "synthetic"},
    request_url="http://synthetic.invalid/start",
    final_url="http://synthetic.invalid/input",
    redirect_history=("http://synthetic.invalid/start",),
)


@given(
    name=_TEXT,
    count=_COUNT,
    note=_TEXT,
    encoding_header=_ENCODING_HEADERS,
    pretty=st.booleans(),
    escape_unicode=st.booleans(),
)
def test_plain_and_gzip_format_variants_preserve_the_same_synthetic_json(
    name: str,
    count: int,
    note: str,
    encoding_header: tuple[str, str],
    pretty: bool,
    escape_unicode: bool,
) -> None:
    expected = {"name": name, "count": count, "note": note, "labels": ["π", "東京", "😀"]}
    plain_bytes = json.dumps(expected, ensure_ascii=False, separators=(",", ":")).encode()
    formatted_bytes = json.dumps(
        expected,
        ensure_ascii=escape_unicode,
        indent=2 if pretty else None,
        separators=None if pretty else (",", ":"),
    ).encode()
    assert max(len(plain_bytes), len(formatted_bytes)) <= 8 * 1024

    plain = replace(_RESPONSE, body=plain_bytes)
    encoded_name, encoded_value = encoding_header
    body = gzip.compress(formatted_bytes, mtime=0)
    compressed = replace(
        _RESPONSE,
        body=body,
        headers={**_RESPONSE.headers, encoded_name: encoded_value, "CoNtEnT-LeNgTh": str(len(body))},
    )

    assert decode_http_content(plain, max_bytes=8 * 1024) == plain
    decoded = decode_http_content(compressed, max_bytes=8 * 1024)
    assert plain.json() == expected
    assert decoded.json() == expected
    assert decoded == replace(plain, body=formatted_bytes)


@given(name=_TEXT, note=_TEXT, count=_COUNT)
def test_gzip_body_exactly_at_response_limit_is_usable(name: str, note: str, count: int) -> None:
    expected = {"name": name, "note": note, "count": count}
    canonical = json.dumps(expected, ensure_ascii=False, separators=(",", ":")).encode()
    assert len(canonical) <= 8 * 1024
    response = replace(
        _RESPONSE,
        body=gzip.compress(canonical, mtime=0),
        headers={**_RESPONSE.headers, "Content-Encoding": "gzip"},
    )

    decoded = decode_http_content(response, max_bytes=len(canonical))

    assert decoded == replace(_RESPONSE, body=canonical)
    assert decoded.json() == expected


@given(body=st.binary(min_size=1, max_size=8 * 1024))
@example(body=b"x" * (8 * 1024))
def test_gzip_over_limit_is_unusable_and_keeps_response_diagnostics(body: bytes) -> None:
    response = replace(
        _RESPONSE,
        body=gzip.compress(body, mtime=0),
        headers={**_RESPONSE.headers, "Content-Encoding": "gzip"},
    )

    decoded = decode_http_content(response, max_bytes=len(body) - 1)

    assert decoded == replace(response, body=b"", truncated=True, error="decompressed HTTP response exceeds limit")


@given(body=st.binary(max_size=1024), missing_bytes=st.integers(min_value=1, max_value=8))
@example(body=b"", missing_bytes=1)
def test_truncated_gzip_footer_does_not_expose_inflated_body(body: bytes, missing_bytes: int) -> None:
    response = replace(
        _RESPONSE,
        body=gzip.compress(body, mtime=0)[:-missing_bytes],
        headers={**_RESPONSE.headers, "Content-Encoding": "gzip"},
    )

    decoded = decode_http_content(response, max_bytes=8 * 1024)

    assert decoded == replace(response, body=b"", error="invalid gzip HTTP response")


@given(members=st.lists(st.binary(max_size=512), min_size=2, max_size=6))
@example(members=[b"", b""])
@example(members=[b"x" * 4096, b"y", b""])
def test_gzip_members_share_the_decoded_limit(members: list[bytes]) -> None:
    joined = b"".join(members)
    # Uncompressed DEFLATE blocks also put member boundaries across input chunks.
    encoded = b"".join(gzip.compress(member, compresslevel=0, mtime=0) for member in members)
    response = replace(_RESPONSE, body=encoded, headers={**_RESPONSE.headers, "Content-Encoding": "gzip"})

    assert decode_http_content(response, max_bytes=len(joined)) == replace(_RESPONSE, body=joined)
    if joined:
        assert decode_http_content(response, max_bytes=len(joined) - 1) == replace(
            response, body=b"", truncated=True, error="decompressed HTTP response exceeds limit"
        )


@pytest.mark.parametrize("failure", ["truncated-member", "invalid-checksum", "trailing-data"])
def test_invalid_gzip_after_a_valid_member_keeps_the_whole_body_unusable(failure: str) -> None:
    first = gzip.compress(b"first", mtime=0)
    second = gzip.compress(b"second", mtime=0)
    tails = {
        "truncated-member": second[:-1],
        "invalid-checksum": second[:-8] + bytes([second[-8] ^ 1]) + second[-7:],
        "trailing-data": second + b"other data",
    }
    response = replace(
        _RESPONSE, body=first + tails[failure], headers={**_RESPONSE.headers, "Content-Encoding": "gzip"}
    )
    assert decode_http_content(response, max_bytes=1024) == replace(
        response, body=b"", error="invalid gzip HTTP response"
    )


@given(note=_TEXT, interruption=st.sampled_from(("error", "truncated", "both")))
def test_interrupted_response_is_left_unusable_with_all_metadata(
    note: str, interruption: Literal["error", "truncated", "both"]
) -> None:
    payload = json.dumps({"note": note}).encode()
    response = replace(
        _RESPONSE,
        body=gzip.compress(payload, mtime=0),
        headers={**_RESPONSE.headers, "Content-Encoding": "gzip"},
        error="incomplete read" if interruption != "truncated" else None,
        truncated=interruption != "error",
    )

    assert decode_http_content(response, max_bytes=8 * 1024) == response
