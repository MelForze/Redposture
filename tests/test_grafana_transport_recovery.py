"""An unavailable transport/API is not a conclusive product mismatch."""

from __future__ import annotations

import urllib.error
from types import SimpleNamespace

import pytest

from redposture_core.clients.http_api import HttpResponse, http_target_context
from redposture_core.modules.grafana import actions
from tests.test_http_effective_origin import SequencePool


@pytest.fixture
def state():
    previous = vars(actions._THREAD_LOCAL_HTTP).copy()
    value = actions.GrafanaLifecycleState(scheme="https", host="qa.invalid", port=3443)
    actions._activate_grafana_transport(value)
    yield value
    value.close()
    vars(actions._THREAD_LOCAL_HTTP).clear()
    vars(actions._THREAD_LOCAL_HTTP).update(previous)


@pytest.mark.parametrize("later", ["Remote end closed connection without response", "connection refused"])
def test_fallback_keeps_timeout_eligible_for_existing_recovery(state, later):
    state.http = SequencePool(
        [HttpResponse(0, b"", {}, error="TLS handshake timed out"), HttpResponse(0, b"", {}, error=later)]
    )
    with http_target_context(SimpleNamespace(scheme="https", path="")):
        with pytest.raises(TimeoutError):
            actions._http_request("qa.invalid", 3443, "/api/health", 0.5)
    assert len(state.http.calls) == 2


def test_fallback_does_not_hide_eof_behind_wrong_protocol(state):
    state.scheme = "http"
    state.http = SequencePool(
        [
            HttpResponse(0, b"", {}, error="unexpected EOF"),
            HttpResponse(0, b"", {}, error="[SSL: WRONG_VERSION_NUMBER] wrong version number"),
        ]
    )
    with http_target_context(SimpleNamespace(scheme=None, path="")):
        with pytest.raises(urllib.error.URLError, match="unexpected EOF"):
            actions._http_request("qa.invalid", 3443, "/api/health", 0.5)


@pytest.mark.parametrize("status", [401, 403, 429, 500, 502, 503])
def test_unavailable_identity_apis_remain_inconclusive(monkeypatch, status):
    monkeypatch.setattr(actions, "_http_request", lambda *a, **k: (status, "unavailable", {}))
    ctx = SimpleNamespace(
        host="qa.invalid", port=3000, lifecycle_state=None, args=SimpleNamespace(timeout=0.5, retries=0)
    )
    result = actions.detect_grafana(ctx, {"show_datasources": False, "check_urls": []})
    assert result["is_grafana"] is False and result["auth_required"] is None
    assert result["status"] == "fail" and result["operational_failure"] is True
    assert str(status) in result["error"]


def test_completed_negative_apis_stay_negative(monkeypatch):
    monkeypatch.setattr(actions, "_http_request", lambda *a, **k: (404, "not found", {}))
    ctx = SimpleNamespace(
        host="qa.invalid", port=3000, lifecycle_state=None, args=SimpleNamespace(timeout=0.5, retries=0)
    )
    assert actions.detect_grafana(ctx, {"show_datasources": False, "check_urls": []})["status"] == "not_grafana"


def test_positive_fallback_wins_and_debug_keeps_each_transport(state):
    state.http = SequencePool(
        [
            HttpResponse(0, b"", {}, error="TLS handshake timed out"),
            HttpResponse(200, b'{"database":"ok","version":"11.0.0","commit":"qa"}', {}),
        ]
    )
    events = []
    state.debug_emit = events.append
    with http_target_context(SimpleNamespace(scheme="https", path="")):
        response = actions._http_request("qa.invalid", 3443, "/api/health", 0.5)
    assert actions._is_grafana_health_api_response(response[0], response[1])
    assert len(events) == 2 and "timed out" in events[0] and '"status": 200' in events[1]
    assert len(state.http_attempts) == 2
    assert all("body" not in attempt and "headers" not in attempt for attempt in state.http_attempts)


def test_recent_transport_metadata_is_bounded_and_cleared(state):
    for i in range(20):
        actions._remember_http_attempt(state, HttpResponse(404, b"body", {}), f"http://qa/{i}", "GET", 1024)
    assert len(state.http_attempts) == 8
    state.close()
    assert not state.http_attempts
