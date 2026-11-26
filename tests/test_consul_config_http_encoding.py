"""Returned configuration entries must honor their HTTP content encoding."""

import gzip
import json
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.consul.discover import discover_config_entries
from redposture_core.storage_discovery import DiscoveryCollector

SECRET = "qa-config-encoding-secret!83"


@pytest.mark.parametrize("encoding", ["identity", "gzip", "crc", "br"])
def test_existing_config_entries_encoding(encoding):
    class Pool:
        def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
            selected = urlsplit(url).path == "/v1/config/proxy-defaults"
            raw = (
                json.dumps([{"Kind": "proxy-defaults", "Name": "global", "Config": {"password": SECRET}}]).encode()
                if selected
                else b"[]"
            )
            headers = {"Content-Type": "application/json"}
            if selected:
                headers["Content-Encoding"] = "gzip" if encoding == "crc" else encoding
                if encoding in {"gzip", "crc"}:
                    raw = gzip.compress(raw)
                    if encoding == "crc":
                        raw = raw[:-8] + bytes([raw[-8] ^ 1]) + raw[-7:]
            on_response(200, headers)
            on_chunk(raw)
            return HttpResponse(200, b"", headers)

    ctx = SimpleNamespace(host="qa", port=8500, args=SimpleNamespace(discover_time=30, timeout=5))
    state = SimpleNamespace(http=Pool(), origin_scheme="http", scheme="http", host="qa", port=8500, base_path="")
    collector = DiscoveryCollector("consul", ctx, {"status": "valid_credentials"})
    discover_config_entries(ctx, state, collector, headers={}, key=None)
    report = collector.result()
    source = next(s for s in report["sources"] if s["id"] == "consul.config_entries.proxy-defaults")
    assert [f["value"] for f in report["findings"]] == ([] if encoding == "br" else [SECRET])
    assert source["read"] == int(encoding != "br")
    assert source["complete"] is (encoding in {"identity", "gzip"})


def _run_wire(wire, *, chunk_size=65536):
    class Pool:
        def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
            assert method == "GET" and kwargs["chunk_size"] == 65536
            selected = urlsplit(url).path == "/v1/config/proxy-defaults"
            body = wire if selected else b"[]"
            headers = {"Content-Type": "application/json", **({"Content-Encoding": "gzip"} if selected else {})}
            on_response(200, headers)
            for offset in range(0, len(body), chunk_size):
                on_chunk(body[offset : offset + chunk_size])
            return HttpResponse(200, b"", headers)

    ctx = SimpleNamespace(host="qa", port=8500, args=SimpleNamespace(discover_time=30, timeout=5))
    state = SimpleNamespace(http=Pool(), origin_scheme="http", scheme="http", host="qa", port=8500, base_path="")
    collector = DiscoveryCollector("consul", ctx, {"status": "valid_credentials"})
    discover_config_entries(ctx, state, collector, headers={}, key=None)
    report = collector.result()
    source = next(row for row in report["sources"] if row["id"] == "consul.config_entries.proxy-defaults")
    return report, source


@pytest.mark.parametrize("chunk_size", [1, 7, 65536])
def test_config_gzip_eof_keeps_closed_rows_and_rejects_unfinished_candidate(chunk_size):
    first = json.dumps({"Kind": "proxy-defaults", "Name": "global", "Config": {"password": SECRET}}).encode()
    body = b"[" + first + b',{"Kind":"proxy-defaults","Name":"late","Config":{"password":"unfinished'
    report, source = _run_wire(gzip.compress(body)[:-8], chunk_size=chunk_size)
    assert report["status"] == "partial" and source["read"] == 1 and not source["complete"]
    assert [f["value"] for f in report["findings"]] == [SECRET]


def test_config_large_gzip_is_bounded_and_keeps_exact_value(monkeypatch):
    import hashlib

    from redposture_core.discovery_json import DiskJSONDocument
    from redposture_core.discovery_values import DiskBackedText
    from redposture_core.modules.consul import discover as producer

    value = "qa-config-gzip-" + "Ab7q_" * 220000 + "λ-end!"
    body = json.dumps(
        [{"Kind": "proxy-defaults", "Name": "global", "Config": {"password": value}}], ensure_ascii=False
    ).encode()
    lengths = []

    class CheckedDocument(DiskJSONDocument):
        def feed(self, chunk):
            lengths.append(len(chunk))
            assert len(chunk) <= 65536
            super().feed(chunk)

    monkeypatch.setattr(producer, "DiskJSONDocument", CheckedDocument)
    report, source = _run_wire(gzip.compress(body))
    assert source["read"] == 1 and source["complete"] and report["status"] == "complete"
    actual = report["findings"][0]["value"]
    assert isinstance(actual, DiskBackedText) and actual.digest == hashlib.sha256(value.encode()).hexdigest()
    assert actual.byte_length == len(value.encode()) and max(lengths) <= 65536
    assert report["bytes_read"] == len(body) + 2 * (len(producer.CONFIG_KINDS) - 1)
