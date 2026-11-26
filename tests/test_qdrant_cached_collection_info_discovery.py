"""Scan only the collection-info response already read by the selected actor."""

from __future__ import annotations

import json
from types import SimpleNamespace
from urllib.parse import quote, urlsplit

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.qdrant import actions
from redposture_core.scheduler import NestedSchedulerCancelled

_META_SECRET = "qdrant-metadata-only!42"
_POINT_SECRET = "qdrant-point-only!73"


def _info(metadata=None):
    # Required CollectionInfo and stable config fields from v1.8/v1.15 schemas.
    config = {
        "params": {
            "vectors": {"size": 4, "distance": "Cosine"},
            "shard_number": 1,
            "replication_factor": 1,
            "write_consistency_factor": 1,
            "on_disk_payload": False,
        },
        "hnsw_config": {"m": 16, "ef_construct": 100, "full_scan_threshold": 10000, "max_indexing_threads": 0},
        "optimizer_config": {
            "deleted_threshold": 0.2,
            "vacuum_min_vector_number": 1000,
            "default_segment_number": 0,
            "max_segment_size": None,
            "memmap_threshold": None,
            "indexing_threshold": 20000,
            "flush_interval_sec": 5,
            "max_optimization_threads": None,
        },
        "wal_config": {"wal_capacity_mb": 32, "wal_segments_ahead": 0},
    }
    if metadata is not None:
        config["metadata"] = metadata  # Optional modern extension, never required for older schemas.
    return {
        "result": {
            "status": "green",
            "optimizer_status": "ok",
            "segments_count": 0,
            "config": config,
            "payload_schema": {},
            "points_count": 0,
            "indexed_vectors_count": 0,
        },
        "status": "ok",
    }


def _run(
    monkeypatch,
    info,
    *,
    status=200,
    selected="qa-selected",
    discover=True,
    dump=True,
    version="1.20.0",
    scroll_cancel=False,
    early_cancel=False,
    scroll_cancel_after_prefix=False,
    two_pages=False,
    invalid_point_page=False,
    catalogue_only=False,
    request_log=None,
):
    requests = request_log if request_log is not None else []
    wire_sizes = []

    class Pool:
        def request(self, method, url, **kwargs):
            request = {"method": method, "path": urlsplit(url).path, **kwargs}
            requests.append(request)
            if method == "GET":
                assert request["path"] == "/collections/" + quote(selected, safe="")
                response_status, payload = status, info
            elif request["path"].endswith("/points/scroll"):
                assert method == "POST"
                if scroll_cancel or (scroll_cancel_after_prefix and "offset" in json.loads(kwargs["body"])):
                    raise NestedSchedulerCancelled("qa point scroll cancelled after completed collection info")
                response_status, payload = (
                    200,
                    {
                        "result": {
                            "points": [{"id": 3, "payload": {"password": _POINT_SECRET}}],
                            "next_page_offset": "qa-next"
                            if scroll_cancel_after_prefix or (two_pages and "offset" not in json.loads(kwargs["body"]))
                            else None,
                        },
                        "status": "ok",
                    },
                )
                if invalid_point_page:
                    payload = {
                        "result": {
                            "points": [None] if invalid_point_page == "invalid_rows" else "not-a-point-list",
                            "next_page_offset": None,
                        }
                    }
            elif method == "PATCH":
                assert request["path"] == "/collections/" + quote(selected, safe="")
                assert json.loads(kwargs["body"]) == {}
                response_status, payload = 403, {"status": {"error": "Forbidden"}}
            else:
                assert method == "POST" and request["path"] == "/logger"
                response_status, payload = 403, {"status": {"error": "Forbidden"}}
            body = json.dumps(payload).encode()
            if method == "GET" or request["path"].endswith("/points/scroll"):
                wire_sizes.append(len(body))
            return HttpResponse(status=response_status, headers={}, body=body)

    state = actions.QdrantLifecycleState(
        http=Pool(),
        scheme="http",
        host="qa.invalid",
        port=6333,
        action_headers={"api-key": "qa-owned-reader-key"},
        action_source="api_key",
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=6333,
        args=SimpleNamespace(timeout=1, discover=discover, discover_time=30),
        credential=SimpleNamespace(token="qa-owned-reader-key"),
        lifecycle_state=state,
        cancelled=lambda: early_cancel,
    )
    prior = AuditRecord.from_mapping(
        {
            "collections": [selected] if catalogue_only else ["qa-unselected", selected],
            "collections_count": 2,
            "provided_credentials_ok": True,
            "auth_required": True,
            "status": "open_auth",
            "version": version,
        },
        module="qdrant",
    )
    options = {
        "collection_name": None if catalogue_only else selected,
        "dump_requested": dump,
        "dump_limit": None,
        "ssrf_urls": [],
    }
    result = actions.collect_qdrant_data(ctx, prior, options)
    public = json.loads(json.dumps(AuditRecord.from_mapping(result, module="qdrant").to_dict()))
    return public, requests, wire_sizes, (ctx, prior, options)


def _source(public):
    return next(r for r in public["content_discovery"]["sources"] if r["id"] == "qdrant.collection_info")


def test_returned_config_metadata_and_points_both_reach_actual_collector_without_extra_requests(monkeypatch):
    info = _info({"password": _META_SECRET})
    public, requests, wire_sizes, invocation = _run(monkeypatch, info)
    findings = public["content_discovery"]["findings"]
    assert {r["value"] for r in findings} == {_META_SECRET, _POINT_SECRET}
    metadata = next(r for r in findings if r["value"] == _META_SECRET)
    assert metadata["object_path"] == "$.collection.qa-selected.info.config.metadata.password"
    assert metadata["locations"][0]["collection"] == "qa-selected"
    assert metadata["locations"][0]["object"] == "/collections/qa-selected"
    assert _source(public)["read"] == 1 and _source(public)["complete"] is True
    assert public["content_discovery"]["bytes_read"] == sum(wire_sizes)
    assert [(r["method"], r["path"]) for r in requests] == [
        ("GET", "/collections/qa-selected"),
        ("POST", "/collections/qa-selected/points/scroll"),
        ("PATCH", "/collections/qa-selected"),
        ("POST", "/logger"),
    ]
    assert all(r["headers"]["api-key"] == "qa-owned-reader-key" for r in requests)
    assert public["provided_credentials_ok"] is True
    assert json.loads(public["collection_dump_items"][0]["info_raw"]) == info
    before = len(requests)
    actions.collect_qdrant_data(*invocation)
    assert len(requests) == before  # existing deep-record reuse neither refetches nor rescans


def test_selected_collection_locator_preserves_exact_name_and_encoded_own_endpoint(monkeypatch):
    name = "qa selected/one"
    public, requests, _, _ = _run(
        monkeypatch,
        _info({"password": _META_SECRET}),
        selected=name,
    )
    metadata = next(r for r in public["content_discovery"]["findings"] if r["value"] == _META_SECRET)
    assert metadata["locations"][0]["collection"] == name
    assert metadata["locations"][0]["object"] == "/collections/" + quote(name, safe="")
    assert all("qa-unselected" not in r["path"] for r in requests)


@pytest.mark.parametrize("status", [401, 403, 404, 429, 500])
def test_error_info_bodies_never_become_configuration_findings_and_points_survive(monkeypatch, status):
    public, _, _, _ = _run(monkeypatch, {"result": {"password": _META_SECRET}}, status=status)
    assert {r["value"] for r in public["content_discovery"]["findings"]} == {_POINT_SECRET}
    row = _source(public)
    assert row["requested"] == 1 and row["read"] == 0 and row["complete"] is False
    assert row["denied"] == int(status in {401, 403})
    points = next(r for r in public["content_discovery"]["sources"] if r["id"] == "qdrant.point_payloads")
    assert points["read"] == 1 and points["complete"] is True


@pytest.mark.parametrize(
    "info",
    [
        None,
        [],
        "not-json",
        {},
        {"result": None},
        {"result": []},
        {"result": {}},
        {"result": {"config": {}}},
        {"result": {"config": {"params": {}}}},
        {"result": {**_info()["result"], "segments_count": True}},
        {"result": {**_info()["result"], "segments_count": -1}},
        {"result": {**_info()["result"], "payload_schema": []}},
        {"status": {"error": "failed"}, "result": _info({"password": _META_SECRET})["result"]},
    ],
)
def test_missing_or_malformed_info_is_partial_without_swallowing_point_findings(monkeypatch, info):
    public, _, _, _ = _run(monkeypatch, info)
    row = _source(public)
    assert row["read"] == 0 and row["complete"] is False and row["denied"] == 0
    assert public["payload_discovery_partial"] is True
    assert any("invalid_collection_info" in r for r in public["content_discovery"]["partial_reasons"])
    assert {r["value"] for r in public["content_discovery"]["findings"]} == {_POINT_SECRET}


@pytest.mark.parametrize("metadata", [None, {}, {"description": "a visible empty collection"}])
def test_visible_empty_metadata_within_valid_collection_is_complete_read_not_unavailable(monkeypatch, metadata):
    public, _, _, _ = _run(monkeypatch, _info(metadata))
    row = _source(public)
    assert row["requested"] == row["read"] == 1
    assert row["complete"] is True and row["denied"] == 0
    assert public["content_discovery"]["status"] == "complete"
    assert {r["value"] for r in public["content_discovery"]["findings"]} == {_POINT_SECRET}


def test_old_collection_schema_without_custom_metadata_needs_no_new_api_or_capability_claim(monkeypatch):
    public, requests, _, _ = _run(
        monkeypatch,
        _info(),
        version="1.15.5",
    )
    assert _source(public)["complete"] is True
    assert {r["value"] for r in public["content_discovery"]["findings"]} == {_POINT_SECRET}
    assert sum(r["method"] == "GET" for r in requests) == 1
    assert "can_read_custom_metadata" not in public and "can_write" not in public


def test_ordinary_dump_without_discover_keeps_original_payload_without_scanning(monkeypatch):
    info = _info({"password": _META_SECRET})
    public, requests, _, _ = _run(monkeypatch, info, discover=False)
    assert "content_discovery" not in public
    assert json.loads(public["collection_dump_items"][0]["info_raw"]) == info
    assert [(r["method"], r["path"]) for r in requests] == [
        ("GET", "/collections/qa-selected"),
        ("PATCH", "/collections/qa-selected"),
        ("POST", "/logger"),
    ]


def test_unrequested_info_source_never_invents_a_read(monkeypatch):
    public, requests, _, _ = _run(monkeypatch, {"result": {"password": _META_SECRET}}, dump=False)
    assert "content_discovery" not in public
    assert not any(r["method"] == "GET" for r in requests)


def test_configuration_scan_preserves_existing_read_and_optional_probe_trace(monkeypatch):
    # This same assertion also runs against the frozen baseline. PATCH/logger
    # predate this feature; the new scanner must add no request or replay.
    public, requests, wire_sizes, _ = _run(monkeypatch, _info({}))
    assert [(r["method"], r["path"]) for r in requests] == [
        ("GET", "/collections/qa-selected"),
        ("POST", "/collections/qa-selected/points/scroll"),
        ("PATCH", "/collections/qa-selected"),
        ("POST", "/logger"),
    ]
    assert all(r["headers"]["api-key"] == "qa-owned-reader-key" for r in requests)
    assert json.loads(requests[1]["body"]) == {"limit": 100, "with_payload": True, "with_vector": False}
    assert json.loads(requests[2]["body"]) == {}
    assert json.loads(requests[3]["body"])["on_disk"]["enabled"] == "redposture-probe-invalid-type"
    assert public["content_discovery"]["bytes_read"] == sum(wire_sizes)


def test_outer_collection_cancellation_retains_completed_info_without_later_probes(monkeypatch):
    public, requests, _, _ = _run(monkeypatch, _info({"password": _META_SECRET}), scroll_cancel=True)
    discovery = public["content_discovery"]
    assert {row["value"] for row in discovery["findings"]} == {_META_SECRET}
    assert discovery["status"] == "partial" and public["cancelled"] is True
    assert _source(public)["read"] == 1 and _source(public)["complete"] is True
    points = next(row for row in discovery["sources"] if row["id"] == "qdrant.point_payloads")
    assert points["requested"] == 1 and points["read"] == 0 and points["complete"] is False
    assert "qa point scroll cancelled after completed collection info" in public["error"]
    assert public["provided_credentials_ok"] is True
    assert public["payload_discovery_partial"] is True
    assert "edit_probe" not in public and "logger_probe" not in public
    assert [(r["method"], r["path"]) for r in requests] == [
        ("GET", "/collections/qa-selected"),
        ("POST", "/collections/qa-selected/points/scroll"),
    ]


def test_early_cancellation_without_completed_info_still_propagates_and_issues_no_request(monkeypatch):
    requests = []
    with pytest.raises(NestedSchedulerCancelled):
        _run(monkeypatch, _info({"password": _META_SECRET}), early_cancel=True, request_log=requests)
    assert requests == []


def test_cancellation_after_invalid_info_does_not_invent_completed_data_frontier(monkeypatch):
    requests = []
    with pytest.raises(NestedSchedulerCancelled):
        _run(monkeypatch, {"result": {}}, scroll_cancel=True, request_log=requests)
    assert [(r["method"], r["path"]) for r in requests] == [
        ("GET", "/collections/qa-selected"),
        ("POST", "/collections/qa-selected/points/scroll"),
    ]


@pytest.mark.parametrize("info_status", [200, 403])
def test_outer_cancellation_retains_point_prefix_when_info_was_not_readable(monkeypatch, info_status):
    public, requests, _, _ = _run(
        monkeypatch,
        {"result": {}},
        status=info_status,
        scroll_cancel_after_prefix=True,
    )
    discovery = public["content_discovery"]
    assert {row["value"] for row in discovery["findings"]} == {_POINT_SECRET}
    point = discovery["findings"][0]
    assert point["object_path"].startswith("$.collection.qa-selected.page.1")
    assert point["source"] == "authenticated"
    assert discovery["status"] == "partial" and public["cancelled"] is True
    info = _source(public)
    assert info["read"] == 0 and info["complete"] is False and info["denied"] == int(info_status == 403)
    points = next(row for row in discovery["sources"] if row["id"] == "qdrant.point_payloads")
    assert points["read"] == 1 and points["complete"] is False
    assert public["provided_credentials_ok"] is True
    assert [(r["method"], r["path"]) for r in requests] == [
        ("GET", "/collections/qa-selected"),
        ("POST", "/collections/qa-selected/points/scroll"),
        ("POST", "/collections/qa-selected/points/scroll"),
    ]
    assert all(r["headers"]["api-key"] == "qa-owned-reader-key" for r in requests)
    assert "edit_probe" not in public and "logger_probe" not in public


def test_normal_two_page_scroll_preserves_per_collection_read_unit(monkeypatch):
    public, requests, _, _ = _run(monkeypatch, _info({}), two_pages=True)
    points = next(row for row in public["content_discovery"]["sources"] if row["id"] == "qdrant.point_payloads")
    assert points["read"] == 1 and points["complete"] is True
    assert len([r for r in requests if r["path"].endswith("/points/scroll")]) == 2
    assert [r["method"] for r in requests] == ["GET", "POST", "POST", "PATCH", "POST"]
    assert json.loads(requests[2]["body"])["offset"] == "qa-next"


@pytest.mark.parametrize("shape", ["not_a_list", "invalid_rows"])
def test_invalid_first_point_page_has_no_completed_content_read(monkeypatch, shape):
    public, _, _, _ = _run(monkeypatch, {"result": {}}, invalid_point_page=shape)
    points = next(row for row in public["content_discovery"]["sources"] if row["id"] == "qdrant.point_payloads")
    assert points["read"] == 0 and points["complete"] is False
    assert public["content_discovery"]["findings"] == []
    assert public["content_discovery"]["status"] == "partial"


def test_catalogue_only_is_not_a_completed_content_frontier_for_cancellation(monkeypatch):
    requests = []
    with pytest.raises(NestedSchedulerCancelled):
        _run(monkeypatch, {"result": {}}, scroll_cancel=True, catalogue_only=True, request_log=requests)
    assert [(r["method"], r["path"]) for r in requests] == [
        ("GET", "/collections/qa-selected"),
        ("POST", "/collections/qa-selected/points/scroll"),
    ]
