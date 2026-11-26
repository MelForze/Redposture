"""Async detection hands genuine capped evidence to one read-only continuation."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.clients.async_http_detect import AsyncHttpFallback
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.clients.tls_cache import shared_client_ssl_context
from redposture_core.detection_io import HttpRead, read_http
from redposture_core.modules.qdrant import actions, stage
from tests.test_qdrant_full_info_reader import URI, _encode, _info, _Pool, _text


class Native:
    timeout = 2
    retries = 0
    max_bytes = 262144
    ssl_context = shared_client_ssl_context(insecure=True)

    def __init__(self, response):
        self.response = response
        self.calls = []

    async def close(self):
        pass

    async def get(self, url, *, headers=None, **_kwargs):
        self.calls.append(url)
        return self.response(url, headers, self.max_bytes)


def test_actual_async_spec_keeps_truncation_evidence_and_adds_one_full_catalogue_get(monkeypatch):
    catalogue = _encode({"status": "ok", "result": {"collections": [{"name": f"qa-{i:05d}"} for i in range(20000)]}})
    assert len(catalogue) > 262144

    class PublicPool(_Pool):
        def _body(self, method, url, kwargs):
            if urlsplit(url).path == "/collections":
                self.calls.append((method, "/collections", dict(kwargs.get("headers") or {})))
                return 200, catalogue
            return super()._body(method, url, kwargs)

    source = PublicPool({"/collections/qa-00000": _encode(_info({"dsn": URI}))})
    http = HttpSessionPool(timeout=2, insecure=True)
    monkeypatch.setattr(http, "request", source.request)
    monkeypatch.setattr(http, "request_stream", source.request_stream)
    args = parse_args(["qdrant", "-t", "http://qa.invalid:6333", "--discover", "--dump", "1", "--no-color"])
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=6333,
        target=None,
        args=args,
        credential=SimpleNamespace(token=None),
        cancelled=lambda: False,
        debug_emit=None,
        lifecycle_state=actions.QdrantLifecycleState(http=http, scheme="http", host="qa.invalid", port=6333),
    )

    def response(url, headers, cap):
        status, body = source._body("GET", url, {"headers": headers})
        return HttpResponse(status, body[:cap], {}, truncated=len(body) > cap, request_url=url, final_url=url)

    native = Native(response)
    try:
        spec = stage.build_qdrant_spec(args)
        assert callable(spec.detect_async)
        detected = asyncio.run(spec.detect_async(ctx, native))
        assert detected.extra["is_qdrant"] is True and detected.status == "unknown_auth"
        assert detected.extra["collections_count"] is None
        receipt = ctx.lifecycle_state.response_receipts["catalogue:anonymous"]
        assert receipt.response.status == 200 and receipt.response.truncated is True
        assert [urlsplit(url).path for url in native.calls] == ["/", "/collections"]
        options = {
            "show_collections": False,
            "collection_name": None,
            "dump_requested": True,
            "dump_limit": 1,
            "ssrf_urls": [],
        }
        result = actions.collect_qdrant_data(ctx, detected, options)
        assert result["collections_count"] == 20000 and result["anonymous_access"] is True
        assert [_text(f["value"]) for f in result["content_discovery"]["findings"]] == [URI]
        assert [(m, p) for m, p, _h in source.calls] == [
            ("GET", "/"),
            ("GET", "/collections"),
            ("GET", "/collections"),
            ("GET", "/collections/qa-00000"),
            ("POST", "/collections/qa-00000/points/scroll"),
        ]
        assert result.get("edit_probe") is None and result.get("logger_probe") is None
    finally:
        ctx.lifecycle_state.close()


@pytest.mark.parametrize("preserve", [False, True])
@pytest.mark.parametrize("status", [200, 403])
def test_shared_default_fallback_stays_and_explicit_opt_in_keeps_original_flag(preserve, status):
    http = HttpSessionPool(timeout=1, insecure=True)
    reply = HttpResponse(status, b'{"result":', {}, truncated=True)
    native = Native(lambda *_: reply)
    step = HttpRead(http, "GET", "http://qa.invalid:6333/collections", {"response_size_cap": 262144})
    try:
        if preserve and status == 200:
            assert asyncio.run(read_http(step, native, preserve_truncated=preserve)) is reply
            assert reply.truncated is True
        else:
            with pytest.raises(AsyncHttpFallback):
                asyncio.run(read_http(step, native, preserve_truncated=preserve))
    finally:
        http.close()
