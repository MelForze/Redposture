"""Completed scalars survive incomplete wire reads without confirming identity."""

from __future__ import annotations

import json
import time
import zlib

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.discovery_mapping import DiskObjectStore
from redposture_core.discovery_values import DiskBackedText, iter_json_chunks
from redposture_core.vmware_reader import read_json_document


class Pool:
    def __init__(self, payload, *, error=None, encoding="identity"):
        self.payload, self.error, self.encoding = payload, error, encoding
        self.options = None

    def request_stream(self, method, url, **options):
        self.options = options
        options["on_response"](200, {"Content-Encoding": self.encoding})
        try:
            for i in range(0, len(self.payload), 8191):
                options["on_chunk"](self.payload[i : i + 8191])
        except Exception as exc:
            return HttpResponse(200, b"", {}, error=type(exc).__name__, truncated=True)
        return HttpResponse(200, b"", {}, error=self.error, truncated=bool(self.error))


def test_large_json_is_disk_backed_and_exact():
    token = "long-value-" + "a" * 200_000
    payload = json.dumps({"password": token, "unicode": "привет😀"}).encode()
    pool = Pool(payload)
    result = read_json_document(
        pool,
        "https://fixture/api",
        headers={"Authorization": "Basic fixture"},
        timeout=1,
        deadline=time.monotonic() + 10,
    )
    assert result.complete and result.error is None
    assert isinstance(result.value["password"], DiskBackedText)
    assert json.loads("".join(iter_json_chunks(result.value))) == {"password": token, "unicode": "привет😀"}
    assert pool.options["follow_redirects_enabled"] is False
    assert pool.options["allow_cross_origin_redirects"] is False


def test_incomplete_json_keeps_closed_value_but_not_interrupted_candidate():
    result = read_json_document(
        Pool(b'{"password":"complete-fixture-secret","token":"unfinished'),
        "https://fixture",
        headers=None,
        timeout=1,
        deadline=None,
    )
    assert not result.complete and result.value["password"] == "complete-fixture-secret"
    assert "token" not in result.value


def test_duplicate_identity_fields_never_become_complete():
    result = read_json_document(
        Pool(b'{"product_version":"4.2.1","product_version":"4.2.2"}'),
        "https://fixture",
        headers=None,
        timeout=1,
        deadline=None,
    )
    assert not result.complete


def test_gzip_json_and_incomplete_gzip():
    compressor = zlib.compressobj(wbits=16 + zlib.MAX_WBITS)
    payload = compressor.compress(b'{"password":"fixture-secret"}') + compressor.flush()
    good = read_json_document(Pool(payload, encoding="gzip"), "https://fixture", headers=None, timeout=1, deadline=None)
    assert good.complete and good.value["password"] == "fixture-secret"
    bad = read_json_document(
        Pool(payload[:-5], encoding="gzip"), "https://fixture", headers=None, timeout=1, deadline=None
    )
    assert not bad.complete and bad.error == "incomplete_gzip"


@pytest.mark.parametrize("length", [20, 100_000])
@pytest.mark.parametrize("error", [OSError, TimeoutError])
def test_closed_scalar_survives_duplicate_lookup_failure(monkeypatch, length, error):
    original = DiskObjectStore._find
    failed = False

    def lookup(self, identifier, key):
        nonlocal failed
        if key == "password" and not failed:
            failed = True
            raise error("injected pre-put failure")
        return original(self, identifier, key)

    monkeypatch.setattr(DiskObjectStore, "_find", lookup)
    secret = "fixture-" + "a" * length
    result = read_json_document(
        Pool(json.dumps({"before": "closed", "password": secret}).encode()),
        "https://fixture/api",
        headers=None,
        timeout=1,
        deadline=None,
    )
    assert not result.complete
    assert result.value["before"] == "closed"
    value = result.value["password"]
    assert "".join(value.iter_text_chunks()) == secret if isinstance(value, DiskBackedText) else value == secret
