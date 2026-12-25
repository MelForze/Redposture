"""Advanced-only coupled JSON/HTTP byte transformations and refusal controls."""

from __future__ import annotations

import gzip
import json
import os
from itertools import cycle
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 for HTTP byte equivalence", allow_module_level=True)

from redposture_core.clients.http_api import (  # noqa: E402
    HttpResponse,
    _parse_http_response_bytes_detailed,
    decode_http_content,
)

_DTO = {
    "name": "metadata-π😀",
    "rows": [{"id": 7, "label": "東京", "ready": True}, {"id": 0, "label": "", "ready": False}],
    "counts": {"zero": 0, "fraction": 1.25, "empty": None},
}
_CANONICAL = json.dumps(_DTO, ensure_ascii=False, separators=(",", ":")).encode()
_LIMIT = 4096


def _reorder(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _reorder(value[key]) for key in reversed(value)}
    if isinstance(value, list):
        return [_reorder(item) for item in value]
    return value


def _length_response(body: bytes, *, encoding: str = "identity") -> bytes:
    return (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Shape: metadata\r\n"
        + f"Content-Length: {len(body)}\r\nContent-Encoding: {encoding}\r\n\r\n".encode()
        + body
    )


def _chunked_response(
    body: bytes, *, widths: tuple[int, ...], encoding: str = "identity", extensions: bool = False
) -> bytes:
    pieces: list[bytes] = []
    offset = 0
    sizes = cycle(widths)
    while offset < len(body):
        part = body[offset : offset + next(sizes)]
        offset += len(part)
        suffix = b" ;note=metadata" if extensions else b""
        pieces.append(f"{len(part):X}".encode() + suffix + b"\r\n" + part + b"\r\n")
    trailer = b"0\r\nX-Trace: complete\r\n\r\n" if extensions else b"0\r\n\r\n"
    return (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Shape: metadata\r\n"
        + f"Transfer-Encoding: chunked\r\nContent-Encoding: {encoding}\r\n\r\n".encode()
        + b"".join(pieces)
        + trailer
    )


def _decode(raw: bytes) -> HttpResponse:
    assert len(raw) <= _LIMIT
    status, headers, body, truncated = _parse_http_response_bytes_detailed(raw, response_cap=_LIMIT)
    assert (status, truncated) == (200, False)
    response = HttpResponse(status, body, headers, truncated=truncated)
    return decode_http_content(response, max_bytes=_LIMIT)


@pytest.mark.parametrize("relation", ["reverse-and-escape", "pretty-bom", "escaped-keys-and-crlf", "utf16-reordered"])
def test_coupled_json_serialization_changes_preserve_typed_dto(relation: str) -> None:
    control = _decode(_length_response(_CANONICAL))
    assert control.json() == _DTO
    if relation == "reverse-and-escape":
        variant = json.dumps(_reorder(_DTO), ensure_ascii=True, indent=1).encode()
    elif relation == "pretty-bom":
        text = "\r\n\t" + json.dumps(_DTO, ensure_ascii=False, indent=2) + "\t\r\n"
        variant = text.encode("utf-8-sig")
    elif relation == "escaped-keys-and-crlf":
        text = json.dumps(_reorder(_DTO), ensure_ascii=True, indent=2).replace("\n", "\r\n")
        text = text.replace('"name"', '"\\u006eame"').replace('"rows"', '"\\u0072ows"')
        variant = text.encode()
    else:
        variant = json.dumps(_reorder(_DTO), ensure_ascii=True, indent=1).encode("utf-16")
    assert variant != _CANONICAL
    transformed = _decode(_length_response(variant))
    assert transformed.body == variant
    assert transformed.json() == control.json() == _DTO
    assert type(transformed.json()["rows"][0]["ready"]) is bool
    assert type(transformed.json()["rows"][0]["id"]) is int
    assert transformed.json()["counts"]["empty"] is None
    assert control.body == _CANONICAL  # independent sibling is not rewritten


@pytest.mark.parametrize("relation", ["split-codepoints", "extensions-trailer", "gzip-recompression", "gzip-members"])
def test_framing_and_compression_relations_preserve_exact_payload(relation: str) -> None:
    control = _decode(_length_response(_CANONICAL))
    if relation == "split-codepoints":
        variants = [
            _chunked_response(_CANONICAL, widths=(1,)),
            _chunked_response(_CANONICAL, widths=(11, 2, 5)),
        ]
    elif relation == "extensions-trailer":
        variants = [
            _chunked_response(_CANONICAL, widths=(3, 17), extensions=True),
            _chunked_response(_CANONICAL, widths=(len(_CANONICAL),)),
        ]
    elif relation == "gzip-recompression":
        variants = [
            _chunked_response(gzip.compress(_CANONICAL, compresslevel=level, mtime=0), widths=(2, 19), encoding="gzip")
            for level in (0, 9)
        ]
    else:
        # Split inside the multibyte π sequence, independently of HTTP chunks.
        split = _CANONICAL.index("π".encode()) + 1
        members = gzip.compress(_CANONICAL[:split], mtime=0) + gzip.compress(_CANONICAL[split:], mtime=0)
        variants = [
            _length_response(gzip.compress(_CANONICAL, mtime=0), encoding="gzip"),
            _chunked_response(members, widths=(1, 23), encoding="gzip", extensions=True),
        ]
    assert variants[0] != variants[1]
    for variant in variants:
        transformed = _decode(variant)
        assert transformed.body == control.body == _CANONICAL
        assert transformed.json() == control.json() == _DTO
        assert transformed.error is None and not transformed.truncated
        assert transformed.headers["X-Shape"] == "metadata"
    assert control.body == _CANONICAL


@pytest.mark.parametrize(
    "mutation",
    ["missing-chunk-end", "invalid-chunk-size", "invalid-chunk-delimiter", "gzip-crc", "gzip-footer", "json-escape"],
)
def test_malformed_mutation_refuses_only_its_document_and_preserves_independent_sibling(
    mutation: str,
) -> None:
    before = _decode(_length_response(_CANONICAL))
    assert before.json() == _DTO
    valid_chunked = _chunked_response(_CANONICAL, widths=(len(_CANONICAL),))
    if mutation == "missing-chunk-end":
        bad = valid_chunked[:-2]
        expected = "incomplete trailers"
    elif mutation == "invalid-chunk-size":
        header, chunks = valid_chunked.split(b"\r\n\r\n", 1)
        size, rest = chunks.split(b"\r\n", 1)
        bad = header + b"\r\n\r\n0x" + size + b"\r\n" + rest
        expected = "invalid chunk size"
    elif mutation == "invalid-chunk-delimiter":
        bad = valid_chunked.replace(_CANONICAL + b"\r\n", _CANONICAL + b"\n\n", 1)
        expected = "invalid chunk delimiter"
    elif mutation in {"gzip-crc", "gzip-footer"}:
        encoded = gzip.compress(_CANONICAL, mtime=0)
        if mutation == "gzip-crc":
            encoded = encoded[:-8] + bytes([encoded[-8] ^ 1]) + encoded[-7:]
        else:
            encoded = encoded[:-1]
        bad = _chunked_response(encoded, widths=(3, 29), encoding="gzip")
        expected = "invalid gzip HTTP response"
    else:
        bad_json = json.dumps(_DTO, ensure_ascii=True).encode().replace(b"\\u03c0", b"\\u03xz", 1)
        assert bad_json != json.dumps(_DTO, ensure_ascii=True).encode()
        bad = _length_response(bad_json)
        expected = "invalid JSON escape"
    if mutation.startswith(("missing-chunk", "invalid-chunk")):
        with pytest.raises(ValueError, match=expected):
            _decode(bad)
    elif mutation.startswith("gzip"):
        rejected = _decode(bad)
        assert rejected.error == expected
        assert rejected.body == b""
        with pytest.raises(json.JSONDecodeError):
            rejected.json()
    else:
        rejected = _decode(bad)
        with pytest.raises(json.JSONDecodeError):
            rejected.json()
    after = _decode(_chunked_response(gzip.compress(_CANONICAL, mtime=0), widths=(5, 1, 13), encoding="gzip"))
    assert before.body == after.body == _CANONICAL
    assert before.json() == after.json() == _DTO
    assert before.error is after.error is None
