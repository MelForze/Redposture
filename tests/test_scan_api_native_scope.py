"""Original Swagger scope semantics, without sending or broadening a URL."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from urllib.parse import urljoin

import pytest

from redposture_core import stage_scan
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.scan_api_async import ApiSyncContinuation, inspect_native_api
from redposture_core.inventory_adapters.veeam_identity import _scope_url
from tests.test_scan_api_native import Native, Sync


@pytest.mark.parametrize(
    "declared", ["/%6Dounted/swagger/vendor-contract.json", "/mounted%2Fswagger/vendor-contract.json"]
)
def test_original_encoded_same_mount_swagger_url_keeps_full_identity_and_exact_wire_url(declared):
    base = "https://service.test/mounted"
    spec_url = urljoin(base + "/swagger/index.html", declared)
    assert _scope_url(base, base + "/swagger/index.html", declared) == spec_url
    spec = (Path(__file__).parent / "fixtures/vbr_swagger_identity.json").read_bytes()

    def respond(request):
        if request.url == base + "/api/v1/serverInfo":
            return HttpResponse(401, b"{}", {})
        if request.url == base + "/swagger/index.html":
            return HttpResponse(200, f"<script>SwaggerUIBundle({{url:{json.dumps(declared)}}});</script>".encode(), {})
        if request.url == spec_url:
            return HttpResponse(200, spec, {})
        if request.url.split("?", 1)[0] in {
            base + "/api/v1/backups",
            base + "/api/v1/backupInfrastructure/repositories",
        }:
            return HttpResponse(200, b'{"data":[],"pagination":{"total":0,"count":0}}', {})
        return HttpResponse(404, b"{}", {})

    def inspect(pool):
        return stage_scan._api_probe_once("veeam", pool, base)

    original, native, remaining = Sync(respond), Native(respond), Sync(respond)
    expected = inspect(original)
    assert expected["status"] == "identified"
    actual = asyncio.run(inspect_native_api("veeam", base, inspect, native))
    if isinstance(actual, ApiSyncContinuation):
        actual = actual.finish(remaining)
    assert actual == expected
    assert native.sent + remaining.sent == original.sent
    assert sum(request.url == spec_url for request in native.sent + remaining.sent) == 1


@pytest.mark.parametrize(
    "declared",
    [
        "https://elsewhere.test/mounted/spec.json",
        "//elsewhere.test/mounted/spec.json",
        "/other-mount/spec.json",
        "/mounted/%2e%2e/spec.json",
    ],
)
def test_original_foreign_or_traversing_swagger_declaration_is_never_requested(declared):
    base = "https://service.test/mounted"
    spec_url = urljoin(base + "/swagger/index.html", declared)
    assert _scope_url(base, base + "/swagger/index.html", declared) is None

    def respond(request):
        assert request.url != spec_url
        if request.url == base + "/api/v1/serverInfo":
            return HttpResponse(401, b"{}", {})
        if request.url == base + "/swagger/index.html":
            return HttpResponse(200, f"<script>SwaggerUIBundle({{url:{json.dumps(declared)}}});</script>".encode(), {})
        return HttpResponse(404, b"{}", {})

    def inspect(pool):
        return stage_scan._api_probe_once("veeam", pool, base)

    original, native = Sync(respond), Native(respond)
    expected = inspect(original)
    actual = asyncio.run(inspect_native_api("veeam", base, inspect, native))
    assert not isinstance(actual, ApiSyncContinuation)
    assert actual == expected and actual["status"] == "unverified"
    assert native.sent == original.sent
