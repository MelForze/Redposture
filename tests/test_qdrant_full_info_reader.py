"""Approved oversized-only retry reader contract, controlled HTTP models.

No future helper API is assumed. These model fixtures drive current actual
detect/auth/data/validator callers; they are not native or transport proof.
Promotion/execution and the catalogue architecture require a separate lease.
Small memory-backed fixture construction is not an RSS benchmark.
"""

from __future__ import annotations

import gzip
import hashlib
import json
from dataclasses import replace
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.http_api import HttpResponse
from redposture_core.discovery_json import DiskJSONDocument
from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.qdrant import actions
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.storage_discovery import DiscoveryCollector

URI = "postgres://qa:reader-proof-73@db.invalid/qa"
KEY = "qa-static-reader-key"
ROOT = {"title": "Qdrant - Vector Search Engine", "version": "1.15.5"}


def _info(metadata=None):
    return {
        "status": "ok",
        "result": {
            "status": "green",
            "segments_count": 0,
            "optimizer_status": "ok",
            "payload_schema": {},
            "config": {
                "params": {"vectors": {"size": 4, "distance": "Cosine"}},
                "hnsw_config": {},
                "optimizer_config": {},
                **({"metadata": metadata} if metadata is not None else {}),
            },
        },
    }


def _encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode()


class _Pool:
    """One body per current GET; streaming makes the full same body available."""

    default_retries = 0

    def __init__(self, bodies, *, fail_second=False, catalogue=None):
        self.bodies = bodies
        self.catalogue = catalogue
        self.fail_second = fail_second
        self.calls = []

    def _body(self, method, url, kwargs):
        path = urlsplit(url).path
        self.calls.append((method, path, dict(kwargs.get("headers") or {})))
        if path == "/":
            return 200, _encode(ROOT)
        if path == "/collections":
            if not (kwargs.get("headers") or {}).get("api-key"):
                return 401, _encode({"status": {"error": "API key required"}})
            return 200, self.catalogue
        if method == "GET":
            if self.fail_second and path == "/collections/qa-second":
                raise NestedSchedulerCancelled("qa cancelled during second info response")
            return 200, self.bodies[path]
        if path.endswith("/points/scroll"):
            return 200, _encode({"result": {"points": [], "next_page_offset": None}, "status": "ok"})
        return 403, _encode({"status": {"error": "Forbidden"}})

    def request(self, method, url, **kwargs):
        status, body = self._body(method, url, kwargs)
        cap = kwargs.get("response_size_cap", 10 * 1024 * 1024)
        return HttpResponse(status=status, body=body[:cap], headers={}, truncated=len(body) > cap)

    def request_stream(self, method, url, *, on_chunk, on_response=None, **kwargs):
        status, body = self._body(method, url, kwargs)
        if on_response:
            on_response(status, {"Content-Type": "application/json"})
        for offset in range(0, len(body), 16_384):
            on_chunk(body[offset : offset + 16_384])
        return HttpResponse(status=status, body=b"", headers={})


def _context(pool, *, discover=True):
    state = actions.QdrantLifecycleState(
        http=pool,
        scheme="http",
        host="qa.invalid",
        port=6333,
        action_headers={"api-key": KEY},
        action_source="api_key",
    )
    return SimpleNamespace(
        host="qa.invalid",
        port=6333,
        args=SimpleNamespace(timeout=2, retries=0, discover=discover, discover_time=30),
        credential=SimpleNamespace(token=KEY),
        lifecycle_state=state,
        cancelled=lambda: False,
        debug_emit=None,
    )


def _prior(names):
    return AuditRecord.from_mapping(
        {
            "collections": names,
            "collections_count": len(names),
            "provided_credentials_ok": True,
            "credential_state": "valid",
            "auth_required": True,
            "anonymous_access": False,
            "status": "open_auth",
            "version": "1.15.5",
        },
        module="qdrant",
    )


def _options(selected="qa-selected"):
    return {
        "show_collections": False,
        "collection_name": selected,
        "dump_requested": True,
        "dump_limit": None,
        "ssrf_urls": [],
    }


def _source(record, kind="collection_info"):
    return next(s for s in record["content_discovery"]["sources"] if s["id"] == "qdrant." + kind)


def _text(value):
    return "".join(value.iter_text_chunks()) if isinstance(value, DiskBackedText) else value


def test_full_info_crosses_existing_cap_via_one_oversized_only_get_and_preserves_full_carrier():
    # Reach the inherited cap, without pretending that this allocation measures RSS.
    body = _encode(_info({"dsn": URI, "note": "q" * (10 * 1024 * 1024 + 512)}))
    pool = _Pool({"/collections/qa-selected": body})
    ctx = _context(pool)
    result = actions.collect_qdrant_data(ctx, _prior(["qa-selected"]), _options())
    findings = result["content_discovery"]["findings"]
    finding = next(f for f in findings if _text(f["value"]) == URI)
    assert finding["object_path"] == "$.collection.qa-selected.info.config.metadata.dsn"
    assert finding["locations"][0]["object"] == "/collections/qa-selected"
    assert _source(result)["read"] == 1 and _source(result)["complete"] is True
    assert sum(m == "GET" and p == "/collections/qa-selected" for m, p, _h in pool.calls) == 2
    assert all(h.get("api-key") == KEY for _m, _p, h in pool.calls)
    assert result["provided_credentials_ok"] is True
    raw = result["collection_dump_items"][0]["info_raw"]
    digest = hashlib.sha256()
    chunks = raw.iter_text_chunks() if isinstance(raw, DiskBackedText) else (raw,)
    for chunk in chunks:
        digest.update(chunk.encode())
    assert digest.hexdigest() == hashlib.sha256(body).hexdigest()


@pytest.mark.parametrize("tail", [b',"tail":!', b',"tail":"bad\xff', b',"tail":[{"password":"open'])
def test_closed_info_finding_survives_invalid_tail_without_repairing_open_candidate(tail):
    body = _encode(_info({"dsn": URI}))[:-1] + tail
    pool = _Pool({"/collections/qa-selected": body})
    result = actions.collect_qdrant_data(_context(pool), _prior(["qa-selected"]), _options())
    findings = result["content_discovery"]["findings"]
    assert [_text(f["value"]) for f in findings] == [URI]
    assert _source(result)["read"] == 0 and _source(result)["complete"] is False
    assert result["content_discovery"]["status"] == "partial"
    assert sum(m == "GET" for m, _p, _h in pool.calls) == 1  # parser failure is not transport fallback


@pytest.mark.parametrize("valid", [True, False])
def test_disk_mapping_info_has_same_required_schema_as_small_mapping(valid):
    payload = _info({"dsn": URI})
    if not valid:
        payload["result"]["segments_count"] = True  # bool must not become an integer count
    doc = DiskJSONDocument()
    try:
        doc.feed(_encode(payload))
        disk = doc.finish()
        ctx = _context(_Pool({}))
        collector = DiscoveryCollector("qdrant", ctx, _prior([]).to_dict())
        error = actions._qdrant_scan_cached_collection_info(collector, "qa-selected", disk)
        if valid:
            assert error is None
            assert [_text(f["value"]) for f in collector.result()["findings"]] == [URI]
        else:
            assert error == "invalid_collection_info"
            assert collector.result()["findings"] == []
    finally:
        doc.close()


def test_second_info_cancellation_retains_first_collection_through_actual_data_return():
    pool = _Pool({"/collections/qa-first": _encode(_info({"dsn": URI}))}, fail_second=True)
    result = actions.collect_qdrant_data(_context(pool), _prior(["qa-first", "qa-second"]), _options(None))
    public = AuditRecord.from_mapping(result, module="qdrant").to_dict()
    assert public["cancelled"] is True
    assert public["provided_credentials_ok"] is True
    assert "second info" in public["error"]
    assert [_text(f["value"]) for f in public["content_discovery"]["findings"]] == [URI]
    assert _source(public)["read"] == 1 and _source(public)["complete"] is False
    assert [(m, p) for m, p, _h in pool.calls] == [
        ("GET", "/collections/qa-first"),
        ("POST", "/collections/qa-first/points/scroll"),
        ("GET", "/collections/qa-second"),
    ]


def test_discover_protected_catalogue_uses_one_full_retry_without_disabling_async():
    # Architecture-dependent candidate: activate only after initial-catalogue design approval.
    names = [f"qa-{n:05d}" for n in range(20_000)]
    body = _encode({"status": "ok", "result": {"collections": [{"name": n} for n in names]}})
    assert len(body) > 256 * 1024
    pool = _Pool({}, catalogue=body)
    ctx = _context(pool)
    detected = actions.detect_qdrant(ctx, _options("qa-00000"))
    authed = actions.authenticate_qdrant(ctx, AuditRecord.from_mapping(detected, module="qdrant"), {})
    assert authed["provided_credentials_ok"] is True
    assert authed["anonymous_access"] is False
    assert authed["collections_count"] == len(names)
    assert list(authed["collections"]) == names  # test oracle only, not production or measurement
    calls = [(m, p, h.get("api-key")) for m, p, h in pool.calls if p == "/collections"]
    assert calls == [("GET", "/collections", None), ("GET", "/collections", KEY), ("GET", "/collections", KEY)]


def test_small_info_keeps_one_get_and_does_not_enter_readonly_continuation():
    pool = _Pool({"/collections/qa-selected": _encode(_info({"dsn": URI}))})
    ctx = _context(pool)
    result = actions.collect_qdrant_data(ctx, _prior(["qa-selected"]), _options())
    assert [_text(f["value"]) for f in result["content_discovery"]["findings"]] == [URI]
    assert sum(m == "GET" for m, _p, _h in pool.calls) == 1
    assert ctx.lifecycle_state.readonly_discovery is False


def test_discovery_never_rebinds_future_api_key_requests_to_foreign_redirect_origin():
    class ForeignPool(_Pool):
        def request(self, method, url, **kwargs):
            response = super().request(method, url, **kwargs)
            return replace(response, request_url=url, final_url="https://foreign.invalid/collections/qa-selected")

    pool = ForeignPool({"/collections/qa-selected": _encode(_info({"dsn": URI}))})
    ctx = _context(pool)
    actions._configure_qdrant_discovery(ctx)
    actions._activate_qdrant_transport(ctx.lifecycle_state)
    status, _payload, error = actions._qdrant_get_collection_info(
        "qa.invalid", 6333, 2, "qa-selected", headers={"api-key": KEY}
    )
    assert status == 0 and "cross-origin" in error
    assert (ctx.lifecycle_state.scheme, ctx.lifecycle_state.host, ctx.lifecycle_state.port) == (
        "http",
        "qa.invalid",
        6333,
    )
    assert len(pool.calls) == 1 and not ctx.lifecycle_state.response_receipts


@pytest.mark.parametrize(
    "field,value",
    [("reader_nonce", "another-invocation"), ("scheme", "https"), ("host", "another.invalid"), ("port", 16333)],
)
def test_receipt_rejects_changed_actor_origin_or_invocation_before_full_get(field, value):
    from redposture_core.modules.qdrant import response_reader

    pool = _Pool({})
    ctx = _context(pool)
    state = ctx.lifecycle_state
    actions._configure_qdrant_discovery(ctx)
    response_reader.remember(
        state,
        "GET",
        "/collections/qa-selected",
        "http://qa.invalid:6333/collections/qa-selected",
        {"api-key": KEY},
        HttpResponse(200, b"", {}, truncated=True),
    )
    setattr(state, field, value)
    with pytest.raises(ValueError, match="actor/origin/lifecycle"):
        response_reader.take(state, "/collections/qa-selected", {"api-key": KEY})
    assert not pool.calls


def test_bare_limit_error_from_an_overridden_getter_does_not_create_a_stream_request(monkeypatch):
    pool = _Pool({})
    ctx = _context(pool)
    actions._configure_qdrant_discovery(ctx)
    actions._activate_qdrant_transport(ctx.lifecycle_state)
    monkeypatch.setattr(actions, "_http_json_request", lambda *_a, **_k: (0, None, "HTTP response exceeds limit"))
    assert actions._qdrant_get_collection_info("qa.invalid", 6333, 2, "qa-selected", headers={"api-key": KEY}) == (
        0,
        None,
        "HTTP response exceeds limit",
    )
    assert not pool.calls


@pytest.mark.parametrize("damage", ["none", "crc", "missing_trailer"])
def test_gzip_one_chunk_retains_closed_info_before_bad_or_missing_trailer(damage):
    class GzipPool(_Pool):
        def request(self, method, url, **kwargs):
            response = super().request(method, url, **kwargs)
            return replace(response, headers={"Content-Encoding": "gzip"})

    body = gzip.compress(_encode(_info({"dsn": URI, "note": "neutral " * 1_000})))
    assert len(body) < 65_536  # the JSON and trailer arrive in the same wire chunk
    if damage == "crc":
        body = body[:-8] + bytes([body[-8] ^ 1]) + body[-7:]
    elif damage == "missing_trailer":
        body = body[:-8]
    pool = GzipPool({"/collections/qa-selected": body})
    result = actions.collect_qdrant_data(_context(pool), _prior(["qa-selected"]), _options())
    assert [_text(f["value"]) for f in result["content_discovery"]["findings"]] == [URI]
    assert _source(result)["read"] == int(damage == "none")
    assert _source(result)["complete"] is (damage == "none")
    assert result["content_discovery"]["status"] == ("complete" if damage == "none" else "partial")
    assert sum(m == "GET" for m, _p, _h in pool.calls) == 1


def test_long_optimizer_error_is_valid_text_without_weakening_schema():
    payload = _info({"dsn": URI})
    payload["result"]["optimizer_status"] = {"error": "neutral " * 10_000}
    pool = _Pool({"/collections/qa-selected": _encode(payload)})
    result = actions.collect_qdrant_data(_context(pool), _prior(["qa-selected"]), _options())
    assert [_text(f["value"]) for f in result["content_discovery"]["findings"]] == [URI]
    assert _source(result)["read"] == 1 and _source(result)["complete"] is True


def test_incomplete_full_catalogue_keeps_closed_names_without_granting_credentials_or_active_actions():
    names = [f"qa-{n:05d}" for n in range(20_000)]
    catalogue = _encode({"status": "ok", "result": {"collections": [{"name": n} for n in names]}})[:-1] + b',"tail":!'
    pool = _Pool({"/collections/qa-00000": _encode(_info({"dsn": URI}))}, catalogue=catalogue)
    ctx = _context(pool)
    options = {**_options(None), "dump_limit": 1}
    detected = actions.detect_qdrant(ctx, options)
    authed = actions.authenticate_qdrant(ctx, AuditRecord.from_mapping(detected), options)
    assert authed["provided_credentials_ok"] is None and authed["collections_count"] is None
    assert authed["credential_state"] == "unverified" and list(authed["collections"]) == names
    result = actions.collect_qdrant_data(ctx, authed, options)
    assert [_text(f["value"]) for f in result["content_discovery"]["findings"]] == [URI]
    assert result["content_discovery"]["status"] == "partial"
    assert result.get("edit_probe") is None and result.get("logger_probe") is None
    assert not any(m == "PATCH" or p == "/logger" for m, p, _h in pool.calls)


def test_selected_collection_does_not_retry_an_oversized_catalogue_or_invent_verification():
    catalogue = _encode({"status": "ok", "result": {"collections": [{"name": f"qa-{n:05d}"} for n in range(20_000)]}})
    pool = _Pool({"/collections/qa-selected": _encode(_info({"dsn": URI}))}, catalogue=catalogue)
    ctx = _context(pool)
    options = _options()
    detected = actions.detect_qdrant(ctx, options)
    authed = actions.authenticate_qdrant(ctx, AuditRecord.from_mapping(detected), options)
    assert authed["provided_credentials_ok"] is None and authed["credential_state"] == "unverified"
    assert authed["collections_count"] is None
    result = actions.collect_qdrant_data(ctx, authed, options)
    assert [_text(f["value"]) for f in result["content_discovery"]["findings"]] == [URI]
    assert sum(p == "/collections" for _m, p, _h in pool.calls) == 2
    assert [(m, p) for m, p, _h in pool.calls if p != "/collections" and p != "/"] == [
        ("GET", "/collections/qa-selected"),
        ("POST", "/collections/qa-selected/points/scroll"),
    ]


@pytest.mark.parametrize("status", [401, 403, 429, 500])
def test_non_success_full_response_is_never_scanned_or_used_as_a_grant(status):
    from redposture_core.modules.qdrant import response_reader

    class ChangedPool(_Pool):
        def request_stream(self, method, url, *, on_chunk, on_response=None, **kwargs):
            self.calls.append((method, urlsplit(url).path, kwargs["headers"]))
            assert on_response is not None
            on_response(status, {})
            on_chunk(_encode(_info({"dsn": URI})))
            return HttpResponse(status, b"", {})

    pool = ChangedPool({})
    ctx = _context(pool)
    state = ctx.lifecycle_state
    actions._configure_qdrant_discovery(ctx)
    response_reader.remember(
        state,
        "GET",
        "/collections/qa-selected",
        "http://qa.invalid:6333/collections/qa-selected",
        {"api-key": KEY},
        HttpResponse(200, b"", {}, truncated=True),
    )
    receipt = response_reader.take(state, "/collections/qa-selected", {"api-key": KEY})
    assert receipt is not None
    scanned = []
    actual, result, error = response_reader.decode_response(
        state, receipt, {"api-key": KEY}, 2, on_complete_info=lambda value: scanned.append(value)
    )
    assert actual == status and result.value is None and result.complete is False
    assert error and not scanned and result.bytes_read == 0 and len(pool.calls) == 1


@pytest.mark.parametrize("fault", ["disk", "deadline"])
def test_closed_info_survives_disk_or_deadline_fault_during_later_tail(monkeypatch, fault):
    from redposture_core.modules.qdrant import response_reader

    clock = [100.0]
    monkeypatch.setattr(response_reader.time, "monotonic", lambda: clock[0])
    original_feed = DiskJSONDocument.feed

    def feed(document, chunk):
        if fault == "disk" and chunk == b' neutral"}':
            raise OSError("owned document storage fault")
        return original_feed(document, chunk)

    monkeypatch.setattr(DiskJSONDocument, "feed", feed)

    class FaultPool(_Pool):
        def request(self, method, url, **kwargs):
            if method == "GET":
                self.calls.append((method, urlsplit(url).path, kwargs["headers"]))
                return HttpResponse(200, b'{"status":"ok"', {}, truncated=True)
            return super().request(method, url, **kwargs)

        def request_stream(self, method, url, *, on_chunk, on_response=None, **kwargs):
            self.calls.append((method, urlsplit(url).path, kwargs["headers"]))
            assert on_response is not None
            on_response(200, {})
            on_chunk(_encode(_info({"dsn": URI}))[:-1] + b',"pending":"open')
            if fault == "deadline":
                clock[0] = 131.0
            on_chunk(b' neutral"}')
            return HttpResponse(200, b"", {})

    pool = FaultPool({})
    ctx = _context(pool)
    ctx.lifecycle_state.readonly_discovery = True
    result = actions.collect_qdrant_data(ctx, _prior(["qa-selected"]), _options())
    report = result["content_discovery"]
    assert [_text(finding["value"]) for finding in report["findings"]] == [URI]
    assert report["status"] == "partial" and _source(result)["read"] == 0 and _source(result)["complete"] is False
    assert any(
        ("storage fault" if fault == "disk" else "discover_time") in reason for reason in report["partial_reasons"]
    )
    if fault == "deadline":
        assert all(method == "GET" for method, _path, _headers in pool.calls)


def test_discovery_deadline_is_not_reset_by_auth_or_repeated_configuration(monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(actions.time, "monotonic", lambda: clock[0])
    catalogue = _encode({"status": "ok", "result": {"collections": [{"name": "qa-selected"}]}})
    ctx = _context(_Pool({}, catalogue=catalogue))
    options = _options()
    detected = actions.detect_qdrant(ctx, options)
    assert ctx.lifecycle_state.discover_started_at == 100.0 and ctx.lifecycle_state.discover_deadline == 130.0
    clock[0] = 110.0
    actions.authenticate_qdrant(ctx, AuditRecord.from_mapping(detected), options)
    assert ctx.lifecycle_state.discover_deadline == 130.0
    clock[0] = 120.0
    ctx.args.discover_time = 900
    actions._configure_qdrant_discovery(ctx)
    assert ctx.lifecycle_state.discover_deadline == 130.0


def test_valid_utf8_secret_crosses_the_retained_body_portion_without_replacement():
    value = "postgres://qa:päss@db.invalid/qa"
    empty = _encode(_info({"padding": "", "dsn": value}))
    padding = "x" * (65_535 - empty.index("ä".encode()))
    body = _encode(_info({"padding": padding, "dsn": value}))
    assert body[65_535:65_537] == "ä".encode()
    pool = _Pool({"/collections/qa-selected": body})
    ctx = _context(pool)
    ctx.lifecycle_state.readonly_discovery = True
    result = actions.collect_qdrant_data(ctx, _prior(["qa-selected"]), _options())
    findings = result["content_discovery"]["findings"]
    assert [_text(finding["value"]) for finding in findings] == [value]
    assert result["content_discovery"]["status"] == "complete"
    assert _source(result)["read"] == 1 and _source(result)["complete"] is True
    assert sum(method == "GET" for method, _path, _headers in pool.calls) == 1
