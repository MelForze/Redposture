"""An independently identified UI still needs its anonymous API's own model."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core import web_panels
from redposture_core.clients.http_api import HttpResponse

PRODUCTS = ("kibana", "opensearch_dashboards", "redis_insight")


def model(product: str, layout: str) -> Any:
    good: dict[str, Any] = {"id": "default", "name": "Default"}
    if product == "opensearch_dashboards":
        good = {"id": "own-dashboard", "type": "dashboard", "attributes": {}}
    if product == "redis_insight":
        good = {"id": "own-db", "name": "Redis QA", "host": "db.invalid", "port": 6379}
    rows = (
        []
        if layout == "empty"
        else [good, None]
        if layout == "mixed"
        else [None]
        if layout == "invalid-row"
        else [{"id": True}]
        if layout == "invalid-id"
        else [good]
    )
    if layout == "html":
        return "<html><title>Login</title><form>Sign in</form></html>"
    if layout == "empty-object":
        return {}
    if layout == "error-object":
        return {"statusCode": 403, "message": "API access forbidden"}
    return (
        {"page": 1, "per_page": 1, "total": len(rows), "saved_objects": rows}
        if product == "opensearch_dashboards"
        else rows
    )


def probe(monkeypatch, product, response):
    module = "redis" if product == "redis_insight" else "elastic"
    requests = []
    debug = []
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=5601,
        target=SimpleNamespace(scheme="http", path="", explicit_port=5601),
        args=SimpleNamespace(timeout=1, retries=0, insecure=False, _proxy_config=None),
        lifecycle_state=None,
        debug_emit=debug.append,
    )

    def known(*_a, **_k):
        if False:
            yield
        return product, "fixture-version", ["independently-identified-product"]

    monkeypatch.setattr(web_panels, "fingerprint_requests", known)
    monkeypatch.setattr(web_panels, "HttpSessionPool", lambda **_k: SimpleNamespace(close=lambda: None))

    def get(_pool, base, path, **_kwargs):
        requests.append(path)
        assert path == web_panels._ANONYMOUS_PROBES[product]
        return response

    monkeypatch.setattr(web_panels, "_get", get)
    record = web_panels.detect_panel(module, ctx)
    assert requests == [web_panels._ANONYMOUS_PROBES[product]]
    assert record is not None and record["is_ui"] is True and record["detection_status"] == "confirmed"
    assert record["ui_product"] == product and record.get("provided_credentials_ok") is not True
    return record, debug


def reply(value: Any, status: int = 200, **kw: Any) -> HttpResponse:
    return HttpResponse(status, value.encode() if isinstance(value, str) else json.dumps(value).encode(), {}, **kw)


@pytest.mark.parametrize("product", PRODUCTS)
@pytest.mark.parametrize("layout", ["empty", "nonempty", "mixed"])
def test_anonymous_api_keeps_empty_or_completed_prefix_read_proof(monkeypatch, product, layout):
    record, debug = probe(monkeypatch, product, reply(model(product, layout)))
    assert record["auth_required"] is record["ui"]["auth_required"] is False
    assert record["status"] == "open_no_auth"
    if layout == "mixed":
        assert record["ui"].get("auth_probe_error") and debug
    else:
        assert not record["ui"].get("auth_probe_error") and not debug


@pytest.mark.parametrize("product", PRODUCTS)
@pytest.mark.parametrize("layout", ["html", "empty-object", "error-object", "invalid-row", "invalid-id"])
def test_unrelated_200_payload_cannot_prove_anonymous_api_access(monkeypatch, product, layout):
    record, debug = probe(monkeypatch, product, reply(model(product, layout)))
    assert record["auth_required"] is record["ui"]["auth_required"] is None
    assert record["status"] == "unknown_auth"
    reason = record["ui"].get("auth_probe_error")
    assert reason and "200" in reason and len(debug) == 1 and reason in debug[0]
    assert "provided_username" not in record and not record.get("attempted_credentials")


@pytest.mark.parametrize("product", PRODUCTS)
@pytest.mark.parametrize("status", [401, 403, 503])
def test_api_http_denial_and_unavailability_keep_their_scopes(monkeypatch, product, status):
    reason = "full-provider-cause-" * 30 + "CAUSE-END"
    record, debug = probe(monkeypatch, product, reply({"message": reason}, status))
    assert record["auth_required"] is record["ui"]["auth_required"] is (None if status == 503 else True)
    if status == 503:
        detail = record["ui"].get("auth_probe_error", "")
        assert str(status) in detail and reason in detail and len(debug) == 1 and detail in debug[0]
    assert not record.get("attempted_credentials")


@pytest.mark.parametrize("product", PRODUCTS)
@pytest.mark.parametrize("fault", ["error", "truncated"])
def test_incomplete_otherwise_valid_api_is_not_a_read_proof(monkeypatch, product, fault):
    response = reply(
        model(product, "nonempty"),
        error="full interrupted cause" if fault == "error" else None,
        truncated=fault == "truncated",
    )
    record, debug = probe(monkeypatch, product, response)
    assert record["auth_required"] is record["ui"]["auth_required"] is None
    assert record["ui"]["auth_probe_error"] and debug
