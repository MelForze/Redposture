"""Actual requested-resource phase/partial aliases, not global API permissions."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace as NS
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse


@pytest.mark.parametrize("phase", ["detect", "auth"])
@pytest.mark.parametrize(
    "status,fault,expected",
    [
        (200, "complete", True),
        (401, "complete", False),
        (403, "complete", False),
        (503, "complete", None),
        (200, "truncated", None),
        (403, "error", None),
    ],
)
def test_keycloak_serverinfo_literal_children_keep_their_actual_phase(
    monkeypatch: Any, phase: str, status: int, fault: str, expected: bool | None
) -> None:
    from redposture_core.modules.keycloak import actions

    base = "http://qa.invalid:8080"
    issuer = base + "/realms/qa"
    calls = []

    def reply(code, data, **kwargs):
        return HttpResponse(code, json.dumps(data).encode(), {}, **kwargs)

    def get(_client, url, *tokens):
        calls.append((url, tokens))
        if url.endswith("/admin/serverinfo"):
            return reply(
                status,
                {"systemInfo": {"version": "26.6.3"}},
                truncated=fault == "truncated",
                error="read reset full cause" if fault == "error" else None,
            )
        if phase == "auth":
            assert any(url.endswith(path) for path in ("/admin/realms", "/userinfo", "/console/whoami")), url
            return reply(401, {"error": "Unauthorized"})
        if url.endswith("/.well-known/openid-configuration"):
            return reply(
                200,
                {
                    "issuer": issuer,
                    "jwks_uri": issuer + "/protocol/openid-connect/certs",
                    "token_endpoint": issuer + "/protocol/openid-connect/token",
                    "authorization_endpoint": issuer + "/protocol/openid-connect/auth",
                },
            )
        if url.endswith("/certs"):
            return reply(200, {"keys": []})
        return reply(
            200,
            {
                "realm": "qa",
                "public_key": "a" * 40,
                "token-service": issuer + "/protocol/openid-connect",
                "account-service": issuer + "/account",
            },
        )

    monkeypatch.setattr(actions, "_client", lambda _ctx: object())
    monkeypatch.setattr(actions, "_get", get)
    ctx = NS(
        host="qa.invalid",
        port=8080,
        target=NS(path="", scheme="http"),
        args=NS(realm=["qa"], _keycloak_token=None),
        credential=NS(token="candidate"),
    )
    record = (
        actions.detect_record(ctx)
        if phase == "detect"
        else actions.auth_record(ctx, {"api_endpoint": base, "detected_realm": "qa", "auth_required": True})
    )
    public = json.loads(json.dumps(record))
    scope = public["request_scopes"]["serverinfo"]
    assert scope["access"] is expected and scope["status"] == status
    assert scope["phase"] == phase
    assert sum(url.endswith("/admin/serverinfo") for url, _tokens in calls) == 1
    if phase == "auth":
        assert len(calls) == 4
        assert public["request_scopes"]["realms"]["access"] is False
        assert public["request_scopes"]["userinfo"]["access"] is False
    if fault == "error":
        assert "read reset full cause" in scope["error"]


@pytest.mark.parametrize(
    "requested,complete,error",
    [(False, False, None), (True, True, None), (True, False, "partial: next page failed"), (True, False, "Forbidden")],
)
def test_kube_configmap_partial_is_own_requested_traversal_not_secret_access(
    monkeypatch: Any, requested: bool, complete: bool, error: str | None
) -> None:
    from redposture_core.modules.kubeapi import actions
    from tests.test_stage_kubeapi import _kube_args

    calls = []

    def list_resource(_host, _port, _timeout, *, resource="secrets", **_kwargs):
        calls.append(resource)
        if resource == "secrets":
            return actions.KubeResourceResult([], None, True, True)
        assert resource == "configmaps" and requested
        return actions.KubeResourceResult([], error, complete, complete, error == "Forbidden")

    monkeypatch.setattr(actions, "_list_secrets", list_resource)
    state = actions.KubeApiLifecycleState()
    ctx = NS(
        host="qa.invalid",
        port=6443,
        args=_kube_args(discover=requested, discover_max_bytes=100, discover_time=30),
        lifecycle_state=state,
        discovery_started_at=time.monotonic(),
    )
    options = {
        "show_namespaces": False,
        "show_pods": False,
        "show_secrets": True,
        "namespace_filters": [],
        "exec_pod": None,
        "exec_command": None,
    }
    try:
        record = actions.collect_kubeapi_data(ctx, {"status": "auth_valid", "is_kubeapi": True}, options)
        public = json.loads(json.dumps(record))
        assert public["configmaps_partial"] is (requested and not complete)
        assert public["configmaps_error"] == (error if requested else None)
        assert public["can_list_secrets"] is True and public["secrets_partial"] is False
        assert public["secrets"] == [] and public["configmaps"] == []
        assert calls == (["secrets", "configmaps"] if requested else ["secrets"])
    finally:
        state.close()
