"""A corrupted UTF-8 JSON tail must not erase closed secret fields before it."""

from __future__ import annotations

import base64
import gzip
import time
from types import SimpleNamespace

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.elastic.discover import DiscoverOptions
from redposture_core.modules.elastic.endpoint import read_endpoint, scan_endpoint


@pytest.mark.parametrize("ending", ["closed-first", "open-first"])
def test_bad_utf8_json_keeps_only_closed_fields_and_exact_dump_bytes(ending):
    secret = "qa-kept-before-utf8!42"
    wire = (
        b'{"password":"' + secret.encode() + b'","later":"broken\xff'
        if ending == "closed-first"
        else b'{"password":"unfinished-prefix\xff'
    )

    class Pool:
        def request_stream(self, method, _url, *, on_chunk, **_kwargs):
            assert method == "GET"
            for offset in range(0, len(wire), 3):
                on_chunk(wire[offset : offset + 3])
            return HttpResponse(200, b"", {"Content-Type": "application/json"})

    started = time.monotonic()
    read = read_endpoint(SimpleNamespace(), Pool(), "http://qa/_config", "/_config", headers={}, deadline=started + 30)
    try:
        assert read.metadata["body_encoding"] == "base64"
        assert base64.b64decode("".join(read.metadata["body"].iter_text_chunks())) == wire
        report = scan_endpoint(
            read, "/_config", vendor="elasticsearch", options=DiscoverOptions(max_seconds=30), started_at=started
        )
        assert [f.value for f in report.findings] == ([secret] if ending == "closed-first" else [])
        assert report.coverage.to_dict()["status"] != "complete"
    finally:
        read.metadata["body"].close()


def test_binary_content_type_does_not_claim_recovered_json_secrets():
    wire = b'{"password":"qa-binary-is-not-json!42"}\xff'

    class Pool:
        def request_stream(self, _method, _url, *, on_chunk, **_kwargs):
            on_chunk(wire)
            return HttpResponse(200, b"", {"Content-Type": "application/octet-stream"})

    started = time.monotonic()
    read = read_endpoint(SimpleNamespace(), Pool(), "http://qa/_config", "/_config", headers={}, deadline=started + 30)
    try:
        report = scan_endpoint(
            read, "/_config", vendor="elasticsearch", options=DiscoverOptions(max_seconds=30), started_at=started
        )
        assert not report.findings and report.coverage.to_dict()["status"] != "complete"
    finally:
        read.metadata["body"].close()


@pytest.mark.parametrize("ending", ["complete", "missing-trailer", "bad-crc"])
def test_gzip_integrity_failure_keeps_closed_json_fields_and_raw_dump(ending):
    secret = "qa-kept-before-gzip-eof!74"
    wire = gzip.compress(b'{"password":"' + secret.encode() + b'"}')
    if ending == "missing-trailer":
        wire = wire[:-8]
    elif ending == "bad-crc":
        wire = wire[:-8] + bytes([wire[-8] ^ 1]) + wire[-7:]

    class Pool:
        def request_stream(self, _method, _url, *, on_chunk, **_kwargs):
            on_chunk(wire)
            return HttpResponse(200, b"", {"Content-Type": "application/json", "Content-Encoding": "gzip"})

    started = time.monotonic()
    read = read_endpoint(SimpleNamespace(), Pool(), "http://qa/_config", "/_config", headers={}, deadline=started + 30)
    try:
        if ending != "complete":
            assert read.metadata["body_encoding"] == "base64"
            assert base64.b64decode("".join(read.metadata["body"].iter_text_chunks())) == wire
        report = scan_endpoint(
            read, "/_config", vendor="elasticsearch", options=DiscoverOptions(max_seconds=30), started_at=started
        )
        assert [f.value for f in report.findings] == [secret]
        assert report.coverage.to_dict()["status"] == ("complete" if ending == "complete" else "partial")
    finally:
        read.metadata["body"].close()


@pytest.mark.parametrize("content_type", ["application/json", "application/octet-stream"])
def test_corrupt_gzip_does_not_publish_an_unfinished_candidate(content_type):
    wire = gzip.compress(b'{"password":"unfinished-gzip-prefix')[:-8]

    class Pool:
        def request_stream(self, _method, _url, *, on_chunk, **_kwargs):
            on_chunk(wire)
            return HttpResponse(200, b"", {"Content-Type": content_type, "Content-Encoding": "gzip"})

    started = time.monotonic()
    read = read_endpoint(SimpleNamespace(), Pool(), "http://qa/_config", "/_config", headers={}, deadline=started + 30)
    try:
        report = scan_endpoint(
            read, "/_config", vendor="elasticsearch", options=DiscoverOptions(max_seconds=30), started_at=started
        )
        assert not report.findings and report.coverage.to_dict()["status"] == "partial"
    finally:
        read.metadata["body"].close()
