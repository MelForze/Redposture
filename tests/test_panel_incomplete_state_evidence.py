"""Known UI identity does not make an incomplete anonymous response proof."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core import web_panels
from redposture_core.clients.http_api import HttpResponse

_DETAIL = "HTTP response interrupted: " + "full-state-detail-" * 35 + "diagnostic-tail"
_PRODUCTS = [(module, product) for module, products in web_panels.MODULE_PRODUCTS.items() for product in products]


@pytest.mark.parametrize("module,product", _PRODUCTS)
@pytest.mark.parametrize("status", [200, 401, 403])
@pytest.mark.parametrize("fault", ["error", "truncated"])
def test_incomplete_anonymous_ui_response_cannot_establish_auth_policy(monkeypatch, module, product, status, fault):
    events = []
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=9443,
        target=SimpleNamespace(scheme="https", path="/", explicit_port=9443),
        args=SimpleNamespace(timeout=1, secure=False, _proxy_config=None),
        lifecycle_state=None,
        debug_emit=events.append,
    )
    monkeypatch.setattr(web_panels, "_candidate", lambda *_a, **_k: True)
    monkeypatch.setattr(web_panels, "HttpSessionPool", lambda **_k: SimpleNamespace(close=lambda: None))

    def known_fingerprint(*_args, **_kwargs):
        if False:
            yield
        return product, "qa-version", ["independent-known-product"]

    monkeypatch.setattr(web_panels, "fingerprint_requests", known_fingerprint)
    response = HttpResponse(
        status=status,
        headers={},
        body=b"[]",
        final_url="https://qa.invalid:9443/browser/",
        error=_DETAIL if fault == "error" else None,
        truncated=fault == "truncated",
    )
    monkeypatch.setattr(web_panels, "_get", lambda *_a, **_k: response)
    record = web_panels.detect_panel(module, ctx)
    assert record is not None and record["detection_status"] == "confirmed"
    assert record["auth_required"] is None and record["ui"]["auth_required"] is None
    assert record["status"] == "unknown_auth"
    reason = record["ui"].get("auth_probe_error", "")
    assert str(status) in reason
    assert _DETAIL in reason if fault == "error" else "truncated" in reason.lower()
    assert len(events) == 1 and reason in events[0] and product in events[0]


@pytest.mark.parametrize("status", [0, 200, 401, 403, 429, 502, 503])
@pytest.mark.parametrize("fault", ["error", "truncated"])
def test_incomplete_ui_resource_is_unavailable_with_full_reason(status, fault):
    response = HttpResponse(
        status=status,
        headers={},
        body=b"{}",
        error=_DETAIL if fault == "error" else None,
        truncated=fault == "truncated",
    )
    result = web_panels._response_status(response)
    assert result["status"] == "unavailable"
    reason = result.get("error", "")
    assert str(status) in reason
    assert _DETAIL in reason if fault == "error" else "truncated" in reason.lower()


@pytest.mark.parametrize("status", [0, 200, 401, 403, 404, 429, 502, 503])
def test_complete_ui_resource_status_keeps_its_existing_scope(status):
    response = HttpResponse(status=status, headers={}, body=b"{}")
    assert web_panels._response_status(response) == {
        "status": "access_denied" if status in {401, 403} else "unavailable"
    }


def _postgrest_probe(monkeypatch, table, *, initial=None):
    events = []
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=3000,
        target=SimpleNamespace(scheme="http", path="/", explicit_port=3000),
        args=SimpleNamespace(timeout=1, secure=False, _proxy_config=None),
        lifecycle_state=None,
        debug_emit=events.append,
    )
    monkeypatch.setattr(web_panels, "_candidate", lambda *_a, **_k: True)
    monkeypatch.setattr(web_panels, "HttpSessionPool", lambda **_k: SimpleNamespace(close=lambda: None))

    def known_fingerprint(*_args, **_kwargs):
        if False:
            yield
        return "postgrest", "qa-version", ["independent-known-product"]

    monkeypatch.setattr(web_panels, "fingerprint_requests", known_fingerprint)

    def get(_pool, _base, path, **kwargs):
        if path == "/records?limit=1":
            return table
        if kwargs.get("headers", {}).get("Accept") == "application/openapi+json":
            return HttpResponse(status=200, headers={}, body=b'{"paths":{"/records":{"get":{}}}}')
        return initial if initial is not None else HttpResponse(status=200, headers={}, body=b"{}")

    monkeypatch.setattr(web_panels, "_get", get)
    return web_panels.detect_panel("postgres", ctx), events


@pytest.mark.parametrize("status", [200, 401, 403])
@pytest.mark.parametrize("fault", ["error", "truncated"])
def test_postgrest_selected_table_requires_its_own_complete_response(monkeypatch, status, fault):
    table = HttpResponse(
        status=status,
        headers={},
        body=b"[]",
        error=_DETAIL if fault == "error" else None,
        truncated=fault == "truncated",
    )
    record, events = _postgrest_probe(monkeypatch, table)
    assert record["auth_required"] is None and record["ui"]["anonymous_read"] is None
    reason = record["ui"]["auth_probe_error"]
    assert _DETAIL in reason if fault == "error" else "truncated" in reason.lower()
    assert len(events) == 1 and "/records" in events[0] and reason in events[0]


@pytest.mark.parametrize("status,expected", [(200, False), (401, True), (403, True)])
def test_postgrest_complete_selected_table_preserves_known_boundary(monkeypatch, status, expected):
    table = HttpResponse(status=status, headers={}, body=b"[]")
    record, events = _postgrest_probe(monkeypatch, table)
    assert record["auth_required"] is expected
    assert record["ui"]["anonymous_read"] is (status == 200)
    assert "auth_probe_error" not in record["ui"] and not events


def test_completed_selected_table_survives_unavailable_initial_root_probe(monkeypatch):
    table = HttpResponse(status=200, headers={}, body=b"[]")
    root = HttpResponse(status=503, headers={}, body=b"", error=_DETAIL)
    record, events = _postgrest_probe(monkeypatch, table, initial=root)
    assert record["auth_required"] is False and record["ui"]["anonymous_read"] is True
    assert "auth_probe_error" not in record["ui"] and not events
