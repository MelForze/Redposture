"""Original API decision trees and exact once-only continuation contracts."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from redposture_core import stage_scan
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.scan_api_async import (
    API_MODULES,
    ApiBeforeExchangeFallback,
    ApiRequest,
    ApiSyncContinuation,
    ApiTranscriptDiverged,
    ApiUnsafeRequest,
    inspect_native_api,
)
from redposture_core.http_headers import custom_http_headers
from tests.scan_corpus import api_document


class Sync:
    timeout = 0.5

    def __init__(self, respond):
        self.respond = respond
        self.sent = []

    def request_once(self, method, url, **options):
        request = ApiRequest.from_call(method, url, options)
        self.sent.append(request)
        return self.respond(request)


class Native(Sync):
    def __init__(self, respond, fallback=None):
        super().__init__(respond)
        self.fallback = fallback
        self.closed = 0

    async def request_once(self, method, url, **options):
        request = ApiRequest.from_call(method, url, options)
        if self.fallback and self.fallback(request):
            raise ApiBeforeExchangeFallback("test exchange declined before sending")
        await asyncio.sleep(0)
        self.sent.append(request)
        return self.respond(request)

    async def close(self):
        self.closed += 1


def response_for(module, base, *, kind="product"):
    def respond(request):
        if kind == "product":
            path = urlsplit(request.url).path.removeprefix("/mounted")
            status, doc, headers = api_document(module, request.method, path, request.body or b"", base, True)
            body = doc if isinstance(doc, bytes) else json.dumps(doc).encode()
            return HttpResponse(status, body, headers)
        if kind == "gate":
            return HttpResponse(401, b'{"error":"access denied"}', {})
        if kind == "negative":
            return HttpResponse(200, b'{"version":"1.0.0"}', {})
        if kind == "broken":
            return HttpResponse(200, b'{"version":', {}, truncated=True)
        return HttpResponse(0, b"", {}, error="timed out")

    return respond


@pytest.mark.parametrize("module", sorted(API_MODULES))
@pytest.mark.parametrize("kind", ["product", "gate", "negative", "broken", "unavailable"])
def test_original_inspector_result_and_full_request_trace_are_preserved(module, kind):
    base = "http://service.test:8080/mounted"
    respond = response_for(module, base, kind=kind)
    sync, native = Sync(respond), Native(respond)

    def inspect(pool):
        return stage_scan._api_probe_once(module, pool, base)

    expected = inspect(sync)
    actual = asyncio.run(inspect_native_api(module, base, inspect, native))
    assert not isinstance(actual, ApiSyncContinuation)
    assert actual == expected
    assert native.sent == sync.sent
    if kind == "product":
        assert actual["status"] == "identified"
    else:
        assert actual["status"] != "identified"


def test_repeated_logical_reads_are_not_deduplicated():
    counter = 0

    def respond(_request):
        nonlocal counter
        counter += 1
        return HttpResponse(200, str(counter).encode(), {})

    native = Native(respond)

    def inspect(pool):
        return [
            pool.request_once("GET", "http://service.test/one").body,
            pool.request_once("GET", "http://service.test/one").body,
        ]

    result = asyncio.run(inspect_native_api("veeam", "http://service.test", inspect, native))
    assert result == [b"1", b"2"] and len(native.sent) == 2


def test_nondeterministic_body_declines_before_first_post_and_sync_sends_it_once():
    next_id = 0

    def inspect(pool):
        nonlocal next_id
        next_id += 1
        body = json.dumps({"jsonrpc": "2.0", "method": "apiinfo.version", "params": [], "id": next_id}).encode()
        return pool.request_once("POST", "http://service.test/api_jsonrpc.php", body=body).body

    def respond(request):
        return HttpResponse(200, request.body or b"", {})

    native = Native(respond)
    continuation = asyncio.run(inspect_native_api("zabbix", "http://service.test", inspect, native))
    assert isinstance(continuation, ApiSyncContinuation) and not native.sent
    sync = Sync(respond)
    result = continuation.finish(sync)
    assert json.loads(result)["id"] == 3 and len(sync.sent) == 1


def test_sync_fallback_after_first_readonly_post_never_resends_completed_post():
    base = "http://service.test"
    respond = response_for("zabbix", base)
    native = Native(respond, fallback=lambda r: json.loads(r.body or b"{}").get("method") == "host.get")

    def inspect(pool):
        return stage_scan._api_probe_once("zabbix", pool, base)

    continuation = asyncio.run(inspect_native_api("zabbix", base, inspect, native))
    assert isinstance(continuation, ApiSyncContinuation)
    assert [json.loads(r.body)["method"] for r in native.sent] == ["apiinfo.version"]
    sync = Sync(respond)
    actual = continuation.finish(sync)
    expected_sync = Sync(respond)
    expected = inspect(expected_sync)
    assert actual == expected
    assert native.sent + sync.sent == expected_sync.sent
    assert native.closed == 1


def test_changed_completed_body_is_never_replayed_or_falsely_correlated():
    count = 0

    def inspect(pool):
        nonlocal count
        count += 1
        # First two CPU plans agree, then an already completed request changes.
        ident = 1 if count <= 2 else 2
        payload = json.dumps({"jsonrpc": "2.0", "method": "apiinfo.version", "params": [], "id": ident}).encode()
        return pool.request_once("POST", "http://service.test/api_jsonrpc.php", body=payload)

    native = Native(lambda _: HttpResponse(200, b'{"jsonrpc":"2.0","id":1,"result":"7.0.32"}', {}))
    with pytest.raises(ApiTranscriptDiverged):
        asyncio.run(inspect_native_api("zabbix", "http://service.test", inspect, native))
    assert len(native.sent) == 1


@pytest.mark.parametrize(
    "module,path,body",
    [
        ("zabbix", "/api_jsonrpc.php", b'{"jsonrpc":"2.0","method":"user.login","params":{},"id":1}'),
        ("ksc", "/api/v1.0/Session.StartSession", b"{}"),
        ("fleetdm", "/api/v1/fleet/login", b"{}"),
        (
            "vmware",
            "/sdk",
            b'<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Login xmlns="urn:vim25"/></soap:Body></soap:Envelope>',
        ),
    ],
)
def test_login_and_mutation_methods_are_never_sent(module, path, body):
    native = Native(lambda _: pytest.fail("unauthorized operation sent"))

    def inspect(pool):
        return pool.request_once("POST", "http://service.test" + path, body=body)

    with pytest.raises(ApiUnsafeRequest):
        asyncio.run(inspect_native_api(module, "http://service.test", inspect, native))
    assert not native.sent


def test_headers_cookies_and_custom_auth_priority_match_the_original_pool():
    native = Native(lambda _: HttpResponse(200, b"ok", {}))

    def inspect(pool):
        return pool.request_once(
            "GET",
            "http://service.test/read",
            headers={"Authorization": "Bearer intended", "Cookie": "session=local", "X-Probe": "yes"},
        ).body

    with custom_http_headers([("Authorization", "Bearer configured")]):
        result = asyncio.run(inspect_native_api("veeam", "http://service.test", inspect, native))
    assert result == b"ok" and len(native.sent) == 1
    assert dict(native.sent[0].headers) == {
        "Cookie": "session=local",
        "X-Probe": "yes",
        "Authorization": "Bearer configured",
    }


def test_private_response_spool_is_cleaned_after_sync_continuation():
    large = b"x" * 200_000
    native = Native(lambda r: HttpResponse(200, large, {}), fallback=lambda r: r.url.endswith("/remaining"))

    def inspect(pool):
        first = pool.request_once("GET", "http://service.test/big", response_size_cap=262144)
        last = pool.request_once("GET", "http://service.test/remaining")
        return len(first.body), last.body

    continuation = asyncio.run(inspect_native_api("veeam", "http://service.test", inspect, native))
    assert isinstance(continuation, ApiSyncContinuation)
    archive = continuation.transcript
    assert archive.memory <= 128 * 1024 and archive._directory is not None
    path = archive._path
    assert path is not None and path.exists() and path.stat().st_mode & 0o777 == 0o600
    assert continuation.finish(Sync(lambda _: HttpResponse(200, b"done", {}))) == (len(large), b"done")
    assert not path.exists()


def test_unsupported_new_options_handoff_after_post_retains_the_exact_completed_prefix():
    native = Native(lambda _: HttpResponse(200, b"version", {}))

    def inspect(pool):
        version = pool.request_once(
            "POST",
            "http://service.test/api_jsonrpc.php",
            body=b'{"jsonrpc":"2.0","method":"apiinfo.version","params":[],"id":1}',
        )
        try:
            return version.body, pool.request_once("GET", "http://service.test/form", legacy_option=True).body
        except Exception:
            pytest.fail("unsupported native planning must escape broad inspector handlers")

    continuation = asyncio.run(inspect_native_api("zabbix", "http://service.test", inspect, native))
    assert isinstance(continuation, ApiSyncContinuation) and len(native.sent) == 1
    sent = []

    class OriginalPool:
        def request_once(self, method, url, **options):
            sent.append((method, url, options))
            return HttpResponse(200, b"legacy", {})

    assert continuation.finish(OriginalPool()) == (b"version", b"legacy")
    assert sent == [("GET", "http://service.test/form", {"legacy_option": True})]


@pytest.mark.parametrize("mount", ["", "/mounted"])
@pytest.mark.parametrize("module", ["wazuh", "veeam"])
def test_original_ui_fallback_routes_preserve_identity_and_request_trace(module, mount):
    base = "https://service.test" + mount
    spec = (Path(__file__).parent / "fixtures/vbr_swagger_identity.json").read_bytes()

    def respond(request):
        path = urlsplit(request.url).path.removeprefix(mount)
        if module == "wazuh" and path == "/api/status":
            return HttpResponse(
                200, b'{"version":{"number":"2.19.3"},"plugins":{"wazuh":{"package_version":"4.14.0"}}}', {}
            )
        if module == "veeam":
            if path == "/api/v1/serverInfo":
                return HttpResponse(401, b'{"error":"access denied"}', {})
            if path == "/swagger/index.html":
                return HttpResponse(200, b'<script src="./swagger-initializer.js"></script>', {})
            if path == "/swagger/swagger-initializer.js":
                return HttpResponse(200, b'SwaggerUIBundle({url:"./vendor-contract.json"});', {})
            if path == "/swagger/vendor-contract.json":
                return HttpResponse(200, spec, {})
            if path in {"/api/v1/backups", "/api/v1/backupInfrastructure/repositories"}:
                # A published spec alone is not product identity. Preserve
                # the original adapter's independent live-catalog proof.
                return HttpResponse(200, b'{"data":[],"pagination":{"total":0,"count":0}}', {})
        return HttpResponse(404, b"{}", {})

    def inspect(pool):
        return stage_scan._api_probe_once(module, pool, base)

    sync, native = Sync(respond), Native(respond)
    expected = inspect(sync)
    actual = asyncio.run(inspect_native_api(module, base, inspect, native))
    remaining = Sync(respond)
    if module == "veeam":
        assert isinstance(actual, ApiSyncContinuation)
        assert "bounded sync reader" in actual.reason
        assert not any("/swagger/vendor-contract.json" in request.url for request in native.sent)
        actual = actual.finish(remaining)
        assert remaining.sent[0].url.endswith("/swagger/vendor-contract.json")
        assert remaining.sent[0].response_size_cap == 8 * 1024 * 1024
    else:
        assert not isinstance(actual, ApiSyncContinuation)
    assert actual == expected and actual["status"] == "identified"
    trace = native.sent + remaining.sent
    assert trace == sync.sent
    assert all(request.url.startswith(base + "/") for request in trace)
    assert any("/api/status" in r.url if module == "wazuh" else "/swagger/vendor-contract.json" in r.url for r in trace)


@pytest.mark.parametrize("cap", [512 * 1024 - 1, 512 * 1024, 512 * 1024 + 1])
def test_native_response_capacity_boundary_changes_only_reader_admission(cap):
    native = Native(lambda _: HttpResponse(200, b"complete", {}))

    def inspect(pool):
        return pool.request_once("GET", "http://service.test/api/status", response_size_cap=cap).body

    result = asyncio.run(inspect_native_api("wazuh", "http://service.test", inspect, native))
    if cap > 512 * 1024:
        assert isinstance(result, ApiSyncContinuation) and not native.sent
        sync = Sync(lambda _: HttpResponse(200, b"complete", {}))
        assert result.finish(sync) == b"complete"
        assert len(sync.sent) == 1 and sync.sent[0].response_size_cap == cap
    else:
        assert result == b"complete" and len(native.sent) == 1
        assert native.sent[0].response_size_cap == cap


def test_large_reader_sync_suffix_keeps_full_body_original_cap_and_completed_post_exactly_once():
    prefix = b"completed-readonly-post"
    full_body = b"BEGIN-" + bytes(range(256)) * 8192 + b"-END"
    native = Native(
        lambda request: (
            HttpResponse(200, prefix, {})
            if request.method == "POST"
            else pytest.fail("large response sent on native slots")
        )
    )

    def inspect(pool):
        first = pool.request_once(
            "POST",
            "http://service.test/api_jsonrpc.php",
            body=b'{"jsonrpc":"2.0","method":"apiinfo.version","params":[],"id":1}',
        )
        large = pool.request_once("GET", "http://service.test/swagger/contract.json", response_size_cap=8 * 1024 * 1024)
        return first.body, large.body

    continuation = asyncio.run(inspect_native_api("zabbix", "http://service.test", inspect, native))
    assert isinstance(continuation, ApiSyncContinuation)
    assert len(native.sent) == 1 and native.sent[0].method == "POST" and native.closed == 1
    sync = Sync(lambda _: HttpResponse(200, full_body, {}))
    result = continuation.finish(sync)
    assert result == (prefix, full_body)
    assert len(sync.sent) == 1 and sync.sent[0].method == "GET"
    assert sync.sent[0].response_size_cap == 8 * 1024 * 1024
    assert not continuation.transcript.entries


def test_readonly_login_form_is_permitted_and_cookie_is_only_explicitly_carried():
    base = "http://service.test/mounted"
    native = Native(lambda _: HttpResponse(200, b"login-form", {"Set-Cookie": "owned=not-automatic"}))

    def inspect(pool):
        first = pool.request_once("GET", base + "/app/login")
        second = pool.request_once("GET", base + "/login/", headers={"Cookie": "explicit=only"})
        return first.body, second.body

    assert asyncio.run(inspect_native_api("veeam", base, inspect, native)) == (b"login-form", b"login-form")
    assert dict(native.sent[0].headers) == {}
    assert dict(native.sent[1].headers) == {"Cookie": "explicit=only"}


def test_explicit_multischeme_scope_preserves_repeated_reads_and_sync_continuation():
    bases = ("http://service.test/mounted", "https://service.test/mounted")
    native = Native(lambda r: HttpResponse(200, r.url.encode(), {}), fallback=lambda r: r.url.endswith("/last"))

    def inspect(pool):
        result = []
        for base in bases:
            result.append(pool.request_once("GET", base + "/read").body)
            result.append(pool.request_once("GET", base + "/read").body)
        result.append(pool.request_once("GET", bases[-1] + "/last").body)
        return result

    continuation = asyncio.run(inspect_native_api("veeam", bases[0], inspect, native, allowed_bases=bases))
    assert isinstance(continuation, ApiSyncContinuation)
    sync = Sync(lambda r: HttpResponse(200, r.url.encode(), {}))
    actual = continuation.finish(sync)
    expected_sync = Sync(lambda r: HttpResponse(200, r.url.encode(), {}))
    assert actual == inspect(expected_sync)
    assert native.sent + sync.sent == expected_sync.sent
    assert len(native.sent) == 4 and len(sync.sent) == 1


@pytest.mark.parametrize(
    "url", ["https://service.test/mounted/one", "http://elsewhere.test/mounted/one", "http://service.test/other/one"]
)
def test_unspecified_scheme_origin_or_mount_is_never_contacted(url):
    native = Native(lambda _: pytest.fail("out-of-scope request sent"))

    def inspect(pool):
        return pool.request_once("GET", url)

    with pytest.raises(ApiUnsafeRequest):
        asyncio.run(inspect_native_api("veeam", "http://service.test/mounted", inspect, native))
    assert not native.sent and native.closed == 1


@pytest.mark.parametrize("cancel_first", [False, True])
def test_sync_continuation_is_one_shot_even_after_archive_cleanup(cancel_first):
    native = Native(lambda _: HttpResponse(200, b"ok", {}), fallback=lambda _: True)

    def inspect(pool):
        return pool.request_once("GET", "http://service.test/one").body

    continuation = asyncio.run(inspect_native_api("veeam", "http://service.test", inspect, native))
    assert isinstance(continuation, ApiSyncContinuation)
    sync = Sync(lambda _: HttpResponse(200, b"once", {}))
    if cancel_first:
        continuation.close()
    else:
        assert continuation.finish(sync) == b"once"
    before = len(sync.sent)
    with pytest.raises(RuntimeError, match="consumed or cancelled"):
        continuation.finish(sync)
    assert len(sync.sent) == before


@pytest.mark.parametrize("ending", ["logout", "%6Cogout", "%256Cogout", "endsession", "%65ndsession"])
def test_read_only_policy_rejects_encoded_session_teardown_without_expanding_scope(ending):
    from redposture_core.clients.scan_api_async import ApiRequest, read_only_request

    base = "https://service.test/mounted"
    request = ApiRequest.from_call("GET", base + "/" + ending, {})
    assert read_only_request("veeam", base, request) is False
