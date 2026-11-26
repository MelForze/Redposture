"""Incomplete authenticated Portainer responses cannot decide credentials.

Controlled response models only: no sockets, service changes or execution.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from redposture_core import web_panels
from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.portainer import actions, render
from redposture_core.modules.portainer.types import PortainerLifecycleState
from redposture_core.stage_runtime import AuditCredentialRun

_ERROR = "connection framing failed: " + "full-transport-detail-" * 40 + "transport-tail"


def _response(status, payload, fault=None):
    return HttpResponse(
        status=status,
        body=json.dumps(payload).encode(),
        headers={},
        error=_ERROR if fault == "error" else None,
        truncated=fault == "truncated",
    )


def _panel():
    return {
        "host": "qa",
        "port": 9443,
        "module": "portainer",
        "service": "portainer",
        "surface": "ui",
        "ui_product": "portainer",
        "status": "auth_required",
        "auth_required": True,
        "ui": {"endpoint": "https://qa:9443/tenant", "inventory": {}},
    }


def _context(token=None):
    return SimpleNamespace(
        host="qa",
        port=9443,
        args=SimpleNamespace(timeout=1, secure=False, _proxy_config=None),
        credential=AuditCredentialRun(
            username="admin" if token is None else None, password="secret" if token is None else None, token=token
        ),
        lifecycle_state=PortainerLifecycleState(),
    )


@pytest.fixture(autouse=True)
def controlled_pool(monkeypatch):
    monkeypatch.setattr(web_panels, "HttpSessionPool", lambda **_kwargs: SimpleNamespace(close=lambda: None))


def _assert_incomplete(result, ctx, status, fault):
    assert result["provided_credentials_ok"] is None and result["credential_state"] == "unverified"
    assert result["status"] == "unverified"
    reason = result["ui"]["credential_proof"]
    assert str(status) in reason
    assert _ERROR in reason if fault == "error" else "truncated" in reason.lower()
    assert not ctx.lifecycle_state.sessions and not ctx.lifecycle_state.blocked
    assert all(not key.startswith("session_") for key in result["ui"])
    assert reason in json.loads(json.dumps(result))["ui"]["credential_proof"]
    lines = render.render_record(result)
    assert any("unverified" in line.lower() for line in lines)
    assert not any(" [-] " in line or " [+] " in line or "\x1b[" in line for line in lines)


@pytest.mark.parametrize("fault", ["error", "truncated"])
@pytest.mark.parametrize("status", [401, 403, 422, 200])
def test_incomplete_pair_login_cannot_reject_or_accept(monkeypatch, status, fault):
    calls = []
    monkeypatch.setattr(
        web_panels,
        "_post",
        lambda *_a, **_k: _response(status, {"jwt": "issued", "message": "Invalid credentials"}, fault),
    )
    monkeypatch.setattr(
        web_panels, "_get", lambda *_a, **_k: calls.append("identity") or _response(200, {"Id": 1, "Username": "admin"})
    )
    ctx = _context()
    result = actions.auth_record(ctx, _panel())
    _assert_incomplete(result, ctx, status, fault)
    assert not calls, "never use a token from an incomplete login response"


@pytest.mark.parametrize("fault", ["error", "truncated"])
@pytest.mark.parametrize("status", [401, 403])
@pytest.mark.parametrize("token", ["ptr_secret", "eyJ.test.jwt"])
def test_incomplete_token_denial_is_not_a_rejected_secret(monkeypatch, token, status, fault):
    calls = []
    monkeypatch.setattr(
        web_panels,
        "_get",
        lambda *_a, **_k: calls.append(_k["headers"]) or _response(status, {"message": "Unauthorized"}, fault),
    )
    ctx = _context(token)
    result = actions.auth_record(ctx, _panel())
    _assert_incomplete(result, ctx, status, fault)
    assert len(calls) == 1


@pytest.mark.parametrize("fault", ["error", "truncated"])
@pytest.mark.parametrize("auth", ["pair", "token"])
def test_incomplete_identity_keeps_full_reason_without_session(monkeypatch, auth, fault):
    calls = []
    monkeypatch.setattr(web_panels, "_post", lambda *_a, **_k: _response(200, {"jwt": "issued"}))
    monkeypatch.setattr(
        web_panels,
        "_get",
        lambda *_a, **_k: calls.append(_k["headers"]) or _response(200, {"Id": 1, "Username": "admin"}, fault),
    )
    ctx = _context("ptr_secret" if auth == "token" else None)
    result = actions.auth_record(ctx, _panel())
    _assert_incomplete(result, ctx, 200, fault)
    assert len(calls) == 1


@pytest.mark.parametrize("auth", ["pair", "token"])
@pytest.mark.parametrize("valid", [False, True])
def test_completed_native_rejection_and_identity_remain_authoritative(monkeypatch, auth, valid):
    monkeypatch.setattr(
        web_panels,
        "_post",
        lambda *_a, **_k: _response(
            200 if valid else 401, {"jwt": "issued"} if valid else {"message": "Invalid credentials"}
        ),
    )
    monkeypatch.setattr(
        web_panels,
        "_get",
        lambda *_a, **kw: (
            _response(200, {"Id": 1, "Username": "admin"})
            if valid and kw.get("headers")
            else _response(401, {"message": "Unauthorized"})
        ),
    )
    ctx = _context("ptr_secret" if auth == "token" else None)
    result = actions.auth_record(ctx, _panel())
    assert result["provided_credentials_ok"] is valid
    assert result["credential_state"] == ("valid" if valid else "invalid")
    assert bool(ctx.lifecycle_state.sessions) is valid
