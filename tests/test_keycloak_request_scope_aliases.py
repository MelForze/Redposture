"""exact child scopes through actual native auth_record decisions."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.keycloak import actions


def reply(status, data, *, error=None):
    return HttpResponse(status, json.dumps(data).encode(), {}, error=error)


@pytest.mark.parametrize("endpoint", ["userinfo", "realms"])
@pytest.mark.parametrize(
    "control_status,control_access,credential_ok,token_access",
    [(401, False, True, "allowed"), (200, True, None, "unknown"), (503, None, None, "unknown")],
    ids=["protected-control", "public-control", "unavailable-control"],
)
def test_candidate_and_anonymous_scope_aliases_keep_their_actual_endpoint_context(
    monkeypatch, endpoint, control_status, control_access, credential_ok, token_access
):
    calls = []
    model = {"sub": "known-subject"} if endpoint == "userinfo" else [{"realm": "qa"}]

    def get(_client, url, token):
        calls.append((url, token))
        selected = url.endswith("/userinfo") if endpoint == "userinfo" else url.endswith("/admin/realms")
        if selected:
            return (
                reply(200, model)
                if token == "candidate"
                else reply(
                    control_status, model if control_status == 200 else {"error": "control-unavailable-full-tail"}
                )
            )
        if url.endswith("/console/whoami"):
            return reply(401, {"error": "HTTP 401 Unauthorized"})
        return reply(401, {"error": "HTTP 401 Unauthorized"})

    monkeypatch.setattr(actions, "_client", lambda _ctx: object())
    monkeypatch.setattr(actions, "_get", get)
    ctx = SimpleNamespace(args=SimpleNamespace(_keycloak_token=None), credential=SimpleNamespace(token="candidate"))
    result = actions.auth_record(
        ctx, {"api_endpoint": "http://qa.invalid", "detected_realm": "master", "auth_required": True}
    )
    target = result["request_scopes"][endpoint]
    anonymous = result["anonymous_userinfo_scope" if endpoint == "userinfo" else "anonymous_realms_scope"]
    assert target["access"] is True and target["status"] == 200 and target["phase"] == "auth"
    assert anonymous["access"] is control_access
    assert anonymous["status"] == control_status and anonymous["phase"] == "auth_control"
    assert result["provided_credentials_ok"] is credential_ok
    assert result["token_access"] == token_access
    assert result["request_scopes"]["serverinfo"]["access"] is False
    assert result["request_scopes"]["serverinfo"]["status"] == 401
    other = "realms" if endpoint == "userinfo" else "userinfo"
    assert result["request_scopes"][other]["access"] is False
    assert result["request_scopes"][other]["status"] == 401
    assert ("anonymous_realms_scope" if endpoint == "userinfo" else "anonymous_userinfo_scope") not in result
    assert len(calls) == 5 and sum(token is None for _url, token in calls) == 1
    if control_status == 503:
        assert "control-unavailable-full-tail" in anonymous["error"]


def test_explicit_native_token_rejection_does_not_invent_anonymous_controls(monkeypatch):
    calls = []

    def get(_client, url, token):
        calls.append((url, token))
        return HttpResponse(401, b"", {"WWW-Authenticate": 'Bearer realm="master", error="invalid_token"'})

    monkeypatch.setattr(actions, "_client", lambda _ctx: object())
    monkeypatch.setattr(actions, "_get", get)
    ctx = SimpleNamespace(args=SimpleNamespace(_keycloak_token=None), credential=SimpleNamespace(token="candidate"))
    result = actions.auth_record(
        ctx, {"api_endpoint": "http://qa.invalid", "detected_realm": "master", "auth_required": True}
    )
    assert result["provided_credentials_ok"] is False and result["token_access"] == "denied"
    for scope in result["request_scopes"].values():
        assert scope["access"] is False and scope["status"] == 401 and scope["phase"] == "auth"
    assert "anonymous_userinfo_scope" not in result and "anonymous_realms_scope" not in result
    assert len(calls) == 4 and all(token == "candidate" for _url, token in calls)


def test_unavailable_candidate_api_preserves_unknown_scopes_and_raw_status(monkeypatch):
    calls = []

    def get(_client, url, token):
        calls.append((url, token))
        return reply(503, {"error": "candidate-unavailable-full-tail"})

    monkeypatch.setattr(actions, "_client", lambda _ctx: object())
    monkeypatch.setattr(actions, "_get", get)
    ctx = SimpleNamespace(args=SimpleNamespace(_keycloak_token=None), credential=SimpleNamespace(token="candidate"))
    result = actions.auth_record(
        ctx, {"api_endpoint": "http://qa.invalid", "detected_realm": "master", "auth_required": True}
    )
    assert result["provided_credentials_ok"] is None and result["token_access"] == "unknown"
    for scope in result["request_scopes"].values():
        assert scope["access"] is None and scope["status"] == 503 and scope["phase"] == "auth"
        assert "candidate-unavailable-full-tail" in scope["error"]
    assert "anonymous_userinfo_scope" not in result and "anonymous_realms_scope" not in result
    assert len(calls) == 4


def test_no_candidate_means_no_new_request_or_fabricated_control(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("No candidate must not request a verifier")

    monkeypatch.setattr(actions, "_get", forbidden)
    ctx = SimpleNamespace(args=SimpleNamespace(_keycloak_token=None), credential=SimpleNamespace(token=None))
    prior = {"api_endpoint": "http://qa.invalid", "detected_realm": "master", "auth_required": True}
    result = actions.auth_record(ctx, prior)
    assert result == prior
    assert "anonymous_realms_scope" not in result and "anonymous_userinfo_scope" not in result
    assert "token_access" not in result
