"""One independent wrong-secret control per target and UI user."""

import base64
from types import SimpleNamespace

import pytest

from redposture_core import web_panels
from redposture_core.clients.http_api import HttpResponse


@pytest.mark.parametrize("product,key", [("kibana", "username"), ("opensearch_dashboards", "user_name")])
@pytest.mark.parametrize("control", ["rejected", "password_ignored", "unavailable", "truncated", "rate_limited"])
def test_candidate_identity_requires_wrong_secret_rejection(monkeypatch, product, key, control):
    calls = []
    events = []
    cause = "control unavailable " + "upstream-" * 60

    def get(_pool, _base, path, *, headers=None):
        calls.append((path, headers))
        if path == "/api/status":
            return HttpResponse(200, b'{"version":{"number":"8.15.0"}}', {})
        auth = (headers or {}).get("Authorization")
        if not auth:
            return HttpResponse(401, b"", {})
        user, password = base64.b64decode(auth.removeprefix("Basic ")).decode().split(":", 1)
        if password == "accepted" or control == "password_ignored":
            return HttpResponse(200, ('{"' + key + '":"' + user + '"}').encode(), {})
        return HttpResponse(
            429 if control == "rate_limited" else 503 if control == "unavailable" else 401,
            cause.encode(),
            {},
            truncated=control == "truncated",
        )

    monkeypatch.setattr(web_panels, "HttpSessionPool", lambda **_: SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(web_panels, "_get", get)
    context = SimpleNamespace(
        args=SimpleNamespace(timeout=1),
        credential=SimpleNamespace(username="qa", password="accepted"),
        lifecycle_state=SimpleNamespace(),
        debug_emit=events.append,
    )
    record = {"ui_product": product, "ui": {"endpoint": "http://qa.invalid"}}
    result = web_panels.authenticate_panel(context, record)
    expected = True if control == "rejected" else None
    assert result["provided_credentials_ok"] is expected
    assert result["credential_state"] == (
        "valid" if expected else "rate_limited" if control == "rate_limited" else "unverified"
    )
    identity_requests = [row for row in calls if row[0] != "/api/status"]
    assert len(identity_requests) == 3
    random_header = identity_requests[2][1]["Authorization"]
    assert random_header != identity_requests[0][1]["Authorization"]
    assert base64.b64decode(random_header.removeprefix("Basic ")).decode().startswith("qa:")
    if control in {"unavailable", "truncated"}:
        assert cause in result["ui"]["credential_proof"]
        assert len(events) == 1 and cause in events[0]
    if control == "rejected":
        assert events == []


def test_wrong_secret_control_is_scoped_to_target_product_and_username(monkeypatch):
    wrong_calls = []

    def get(_pool, base, path, *, headers=None):
        if path == "/api/status":
            return HttpResponse(200, b"{}", {})
        auth = (headers or {}).get("Authorization")
        if not auth:
            return HttpResponse(401, b"", {})
        user, password = base64.b64decode(auth.removeprefix("Basic ")).decode().split(":", 1)
        if password not in {"first", "second"}:
            wrong_calls.append((base, user))
            return HttpResponse(401, b"", {})
        return HttpResponse(200, ('{"username":"' + user + '"}').encode(), {})

    monkeypatch.setattr(web_panels, "HttpSessionPool", lambda **_: SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(web_panels, "_get", get)
    state = SimpleNamespace()
    for base, user, password, owned_state in [
        ("http://one.invalid", "qa", "first", state),
        ("http://one.invalid", "qa", "second", state),
        ("http://one.invalid", "other", "first", state),
        ("http://two.invalid", "qa", "first", state),
        ("http://one.invalid", "qa", "first", SimpleNamespace()),
    ]:
        context = SimpleNamespace(
            args=SimpleNamespace(timeout=1),
            credential=SimpleNamespace(username=user, password=password),
            lifecycle_state=owned_state,
        )
        result = web_panels.authenticate_panel(context, {"ui_product": "kibana", "ui": {"endpoint": base}})
        assert result["provided_credentials_ok"] is True
    assert wrong_calls == [
        ("http://one.invalid", "qa"),
        ("http://one.invalid", "other"),
        ("http://two.invalid", "qa"),
        ("http://one.invalid", "qa"),
    ]


@pytest.mark.parametrize("product", ["kibana", "opensearch_dashboards"])
@pytest.mark.parametrize(
    "status,fault,expected",
    [
        (401, "complete", False),
        (401, "truncated", None),
        (401, "error", None),
        (503, "complete", None),
        (429, "complete", None),
        (429, "truncated", None),
    ],
)
def test_candidate_verifier_fault_keeps_full_debug_reason(monkeypatch, product, status, fault, expected):
    detail = "identity verifier interrupted " + "full-diagnostic-" * 50
    events = []
    calls = []
    response = HttpResponse(
        status,
        detail.encode(),
        {"www-authenticate": "Basic"},
        truncated=fault == "truncated",
        error=detail if fault == "error" else None,
    )

    def get(*args, **kwargs):
        calls.append((args, kwargs))
        return response

    monkeypatch.setattr(web_panels, "HttpSessionPool", lambda **_: SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(web_panels, "_get", get)
    context = SimpleNamespace(
        args=SimpleNamespace(timeout=1),
        credential=SimpleNamespace(username="qa", password="candidate"),
        lifecycle_state=SimpleNamespace(),
        debug_emit=events.append,
    )
    result = web_panels.authenticate_panel(context, {"ui_product": product, "ui": {"endpoint": "http://qa.invalid"}})
    assert result["provided_credentials_ok"] is expected
    assert len(calls) == 1
    if status == 429:
        assert result["credential_state"] == "rate_limited"
    if expected is None:
        assert detail in result["ui"]["credential_proof"]
        assert len(events) == 1 and detail in events[0]
