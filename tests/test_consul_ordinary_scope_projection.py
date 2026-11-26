"""actual configured Consul detect/auth hooks and public root.

Only the raw read transport is controlled. No host hook, matrix, identity probe,
parser or public record is replaced. No data/RCE hook or command is invoked.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import replace
from typing import Any

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.modules.consul import actions, stage
from redposture_core.stage_runtime import AuditCredentialRun, AuditHookContext

PATHS = {"kv": "/v1/kv/?keys&recurse", "services": "/v1/catalog/services", "agents": "/v1/agent/members"}
BODIES: dict[str, Any] = {"kv": ["qa/secret"], "services": {"qa-service": []}, "agents": [{"Name": "qa-agent"}]}


def _ordinary_case(monkeypatch):
    calls = []
    models = {"owned": "allowed", "missing": "denied", "unavailable": "unavailable"}

    def raw(_host, _port, method, path, _timeout, **kwargs):
        assert method == "GET", "No write, check registration, execution or cleanup mutation belongs to this corpus"
        headers = kwargs.get("headers") or {}
        token = next((v for k, v in headers.items() if k.lower() == "x-consul-token"), None)
        calls.append((path, token))
        if path == "/v1/status/leader":
            return 200, b'"127.0.0.1:8300"', {"X-Consul-Index": "1"}, None, False, False
        if path == "/v1/status/peers":
            return 200, b'["127.0.0.1:8300"]', {"X-Consul-Index": "1"}, None, False, False
        if path == "/v1/agent/self":
            # Current ordinary caller uses this read to preserve a valid
            # typed version/config context; no script-check booleans supplied.
            return 200, b'{"Config":{"Version":"1.17.3"}}', {}, None, False, False
        if path == "/v1/acl/token/self":
            assert token in models
            if models[token] == "allowed":
                body = {"AccessorID": "owned-accessor", "SecretID": token, "Local": False}
                return 200, json.dumps(body).encode(), {}, None, False, False
            if models[token] == "denied":
                return 403, b"token does not exist: ACL not found", {}, None, False, False
            return 503, b"identity upstream unavailable", {}, None, False, False
        name = next((n for n, p in PATHS.items() if p == path), None)
        assert name is not None, path
        if token is None:
            # Independent completed empty, explicit denial and unavailable
            # anonymous observations, rather than a prebuilt scopes dict.
            status, payload = {
                "kv": (200, []),
                "services": (403, "Forbidden"),
                "agents": (503, "anonymous unavailable"),
            }[name]
        elif models[token] == "allowed":
            status, payload = 200, BODIES[name]
        elif models[token] == "denied":
            status, payload = 403, "token does not exist: ACL not found"
        else:
            status, payload = 503, "authenticated upstream unavailable"
        return status, json.dumps(payload).encode(), {}, None, False, False

    monkeypatch.setattr(actions, "_request_with_tls_fallback", raw)
    args = parse_args(["consul", "-t", "http://qa.invalid:8500", "--token", "owned", "--retries", "0"])
    spec = stage.build_consul_spec(args)
    assert spec.detect is not None and spec.auth is not None
    assert spec.lifecycle_state_factory is not None and spec.lifecycle_state_close is not None
    ctx = AuditHookContext(
        args=args,
        logger=None,
        host="qa.invalid",
        port=8500,
        credential=AuditCredentialRun(source="anonymous"),
        phase="detect",
        run_deep_checks=False,
    )
    state = spec.lifecycle_state_factory(ctx)
    ctx = replace(ctx, lifecycle_state=state)
    return spec, ctx, calls


def _public(record):
    return json.loads(json.dumps(record.to_dict()))


def _assert_anonymous(public):
    expected = {"kv": (200, True, 0), "services": (403, False, None), "agents": (503, None, None)}
    for name, (status, access, count) in expected.items():
        scope = public["anonymous_scopes"][name]
        assert scope["status"] == status and scope["ok"] is access and scope["count"] == count
        assert scope["insecure_effective"] is False and scope["tls_auto_insecure"] is False


def _assert_authenticated(public, token):
    expected = {"owned": (200, True), "missing": (403, False), "unavailable": (503, None)}
    status, access = expected[token]
    assert public["token"] == token
    assert public["auth_identity"]["status"] == status and public["auth_identity"]["ok"] is access
    assert public["auth_valid"] is access and public["auth_identity_ok"] is access
    assert public["auth_identity"]["accessor_id"] == ("owned-accessor" if access is True else None)
    assert public["auth_identity"]["local"] is (False if access is True else None)
    if access is None:
        assert "identity upstream unavailable" in public["auth_identity"]["error"]
        assert public["auth_identity_error"] == public["auth_identity"]["error"]
    for scope in public["auth_scopes"].values():
        assert scope["status"] == status and scope["ok"] is access
        assert scope["count"] == (1 if access is True else None)
        assert scope["insecure_effective"] is False and scope["tls_auto_insecure"] is False
        if access is None:
            assert "authenticated upstream unavailable" in scope["error"]
    _assert_anonymous(public)


@pytest.mark.parametrize("token", ["owned", "missing", "unavailable"], ids=["positive", "native-denial", "unavailable"])
def test_ordinary_consul_spec_projects_actual_scope_and_identity_producers(monkeypatch, token):
    spec, ctx, calls = _ordinary_case(monkeypatch)
    try:
        detected = spec.detect(ctx)
        before = _public(detected)
        assert before["is_consul"] is True
        _assert_anonymous(before)
        assert before["auth_identity"] is None and before["auth_scopes"] == {}
        candidate = replace(ctx, credential=AuditCredentialRun(token=token, source="provided"), phase="auth")
        public = _public(spec.auth(candidate, detected))
        _assert_authenticated(public, token)
        assert _public(detected) == before
        assert Counter(calls) == Counter(
            [("/v1/status/leader", None), ("/v1/status/peers", None), ("/v1/agent/self", None)]
            + [(path, None) for path in PATHS.values()]
            + [(path, token) for path in PATHS.values()]
            + [("/v1/agent/self", token), ("/v1/acl/token/self", token)]
        )
    finally:
        spec.lifecycle_state_close(ctx.lifecycle_state)


def test_ordinary_consul_same_lifecycle_actor_switch_cannot_reuse_previous_root_scopes(monkeypatch):
    spec, ctx, calls = _ordinary_case(monkeypatch)
    try:
        detected = spec.detect(ctx)
        prior = detected
        frozen = []
        for token in ("owned", "missing", "unavailable", "owned"):
            candidate = replace(ctx, credential=AuditCredentialRun(token=token, source="provided"), phase="auth")
            prior = spec.auth(candidate, prior)
            public = _public(prior)
            _assert_authenticated(public, token)
            frozen.append((prior, public))
        assert all(_public(record) == saved for record, saved in frozen)
        assert Counter(token for path, token in calls if path == "/v1/acl/token/self") == Counter(
            {"owned": 2, "missing": 1, "unavailable": 1}
        )
        assert len([1 for path, token in calls if token is None and path in PATHS.values()]) == 3
    finally:
        spec.lifecycle_state_close(ctx.lifecycle_state)
