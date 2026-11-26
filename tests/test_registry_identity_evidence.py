"""A public identity-shaped response and untyped JWT subject are not proof."""

from __future__ import annotations

import base64
import json

import pytest

from redposture_core.modules.registry import actions


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("anonymous", [200, 401, 403, 404, 429, 502, 503, "reset"])
def test_harbor_identity_requires_a_protected_identity_control(monkeypatch, legacy, anonymous):
    calls = []
    identity = {"username": "reader", "user_id": 7}
    path = "/api/users/current" if legacy else "/api/v2.0/users/current"

    def request(_host, _port, method, current, timeout, *, headers=None):
        calls.append((method, current, dict(headers or {})))
        if legacy and current == "/api/v2.0/users/current":
            return 404, b"", {}, None
        assert current == path
        if headers == actions._auth_headers("reader", "secret", None):
            return 200, json.dumps(identity).encode(), {}, None
        if headers:
            return 401, b"", {}, None
        if anonymous == "reset":
            return 0, b"", {}, "controlled anonymous read failed with a full reason " + "x" * 250
        return anonymous, json.dumps(identity).encode(), {}, None

    monkeypatch.setattr(actions, "_http_request", request)
    verified, reason = actions._verify_registry_credential(
        "harbor", "qa.invalid", 443, 1, "reader", "secret", None, anonymous_probe=None
    )
    assert verified is (True if anonymous in (401, 403) else None)
    assert reason is None if verified else bool(reason)
    prefix = ["/api/v2.0/users/current"] if legacy else []
    assert [call[1] for call in calls] == prefix + [path, path] + ([path] if verified else [])
    assert calls[len(prefix)][2] == actions._auth_headers("reader", "secret", None)
    assert calls[len(prefix) + 1][2] == {}
    if anonymous == "reset":
        assert "x" * 250 in reason


@pytest.mark.parametrize("subject", [True, False, 1, 0, [], ["reader"], {}, {"name": "reader"}, None])
def test_registry_jwt_subject_requires_a_nonempty_string(subject):
    raw = base64.urlsafe_b64encode(json.dumps({"sub": subject}).encode()).decode().rstrip("=")
    assert actions._registry_jwt_subject("header." + raw + ".signature") is None


@pytest.mark.parametrize("subject", ["reader", "gitlab+deploy-token-17"])
def test_registry_jwt_string_subject_is_preserved(subject):
    raw = base64.urlsafe_b64encode(json.dumps({"sub": subject}).encode()).decode().rstrip("=")
    assert actions._registry_jwt_subject("header." + raw + ".signature") == subject


@pytest.mark.parametrize("name", [True, 1, ["reader"], {"name": "reader"}])
def test_harbor_token_does_not_accept_an_untyped_identity_name(monkeypatch, name):
    def request(*_args, headers=None):
        return (
            (200, json.dumps({"username": name, "user_id": 7}).encode(), {}, None) if headers else (401, b"", {}, None)
        )

    monkeypatch.setattr(actions, "_http_request", request)
    verified, reason = actions._verify_registry_credential(
        "harbor", "qa.invalid", 443, 1, None, None, "opaque-token", anonymous_probe=None
    )
    assert verified is None and "identity" in reason


@pytest.mark.parametrize("user", [{}, {"userId": None}, {"userId": ""}])
def test_nexus_user_listing_does_not_confirm_an_absent_identity(monkeypatch, user):
    def request(*_args, headers=None):
        return (200, json.dumps([user]).encode(), {}, None) if headers else (401, b"", {}, None)

    monkeypatch.setattr(actions, "_http_request", request)
    verified, reason = actions._verify_registry_credential(
        "nexus", "qa.invalid", 8081, 1, None, None, "opaque-token", anonymous_probe=None
    )
    assert verified is None and "identity" in reason
