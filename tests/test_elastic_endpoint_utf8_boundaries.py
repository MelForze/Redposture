"""JSON corruption recovery stops at the first bad byte and keeps owned storage bounded."""

from __future__ import annotations

import base64
import gzip
import time
from types import SimpleNamespace

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.elastic import endpoint
from redposture_core.modules.elastic.discover import DiscoverOptions
from redposture_core.scheduler import NestedSchedulerCancelled


@pytest.mark.parametrize(
    "mode", ["same-chunk", "split-utf8", "after-root", "gzip", "problem-json", "filename-not-json", "dump-only"]
)
def test_json_recovery_handles_decoder_boundaries_without_altering_raw_body(monkeypatch, mode):
    secret = "qa-✓-kept-before-corruption!42"
    first = b'{"password":' + __import__("json").dumps(secret, ensure_ascii=False).encode()
    wire = first + b',"later":"broken\xff'
    content_type = "application/json"
    encoding = ""
    if mode == "split-utf8":
        prefix = first + b',"later":"'
        wire = prefix + b"x" * (65535 - len(prefix)) + b"\xe2\xffbroken"
    elif mode == "after-root":
        wire = first + b"}\xff"
    elif mode == "gzip":
        wire = gzip.compress(wire)
        encoding = "gzip"
    elif mode == "problem-json":
        content_type = "Application/problem+json; charset=utf-8"
    elif mode == "filename-not-json":
        content_type = "application/octet-stream; name=config.json"
    if mode == "dump-only":

        def forbidden(**_kwargs):
            raise AssertionError("dump-only attempted a JSON recovery reader")

        monkeypatch.setattr(endpoint, "DiskJSONDocument", forbidden)

    class Pool:
        calls = 0

        def request_stream(self, method, url, *, on_chunk, **_kwargs):
            assert method == "GET" and url == "http://qa/_config"
            self.calls += 1
            for offset in range(0, len(wire), 17):
                on_chunk(wire[offset : offset + 17])
            return HttpResponse(200, b"", {"Content-Type": content_type, "Content-Encoding": encoding})

    pool = Pool()
    started = time.monotonic()
    read = endpoint.read_endpoint(
        SimpleNamespace(),
        pool,
        "http://qa/_config",
        "/_config",
        headers={},
        deadline=started + 30,
        parse_for_discovery=mode != "dump-only",
    )
    try:
        assert read.metadata["body_encoding"] == "base64" and read.metadata["body_complete"] is True
        assert base64.b64decode("".join(read.metadata["body"].iter_text_chunks())) == wire
        assert read.metadata["received_bytes"] == len(wire) and read.metadata["decode_error"]
        assert pool.calls == 1
        if mode == "dump-only":
            assert read.payload is None
        else:
            report = endpoint.scan_endpoint(
                read, "/_config", vendor="elasticsearch", options=DiscoverOptions(max_seconds=30), started_at=started
            )
            assert [f.value for f in report.findings] == ([] if mode == "filename-not-json" else [secret])
            assert report.coverage.to_dict()["status"] != "complete"
            if mode == "filename-not-json":
                assert read.supported is False
    finally:
        read.metadata["body"].close()


def test_json_recovery_cancellation_propagates_and_closes_its_body_and_reader(monkeypatch):
    from redposture_core.discovery_json import DiskJSONDocument

    body_values = []
    documents = []
    cancelled = [False]

    class Body(DiskBackedText):
        def __init__(self):
            super().__init__()
            body_values.append(self)

    class Document(DiskJSONDocument):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            documents.append(self)
            self.closed = False

        def feed(self, chunk):
            super().feed(chunk)
            cancelled[0] = True

        def close(self):
            self.closed = True
            super().close()

    wire = b'{"password":"complete-prefix","later":"' + b"x" * 70000 + b"\xff"

    class Pool:
        def request_stream(self, _method, _url, *, on_chunk, **_kwargs):
            on_chunk(wire)
            return HttpResponse(200, b"", {"Content-Type": "application/json"})

    monkeypatch.setattr(endpoint, "DiskBackedText", Body)
    monkeypatch.setattr(endpoint, "DiskJSONDocument", Document)
    with pytest.raises(NestedSchedulerCancelled):
        endpoint.read_endpoint(
            SimpleNamespace(cancelled=lambda: cancelled[0]),
            Pool(),
            "http://qa/_config",
            "/_config",
            headers={},
            deadline=time.monotonic() + 30,
        )
    assert len(body_values) == 2 and all(value._closed and not value.path.exists() for value in body_values)
    assert documents and all(document.closed for document in documents)
