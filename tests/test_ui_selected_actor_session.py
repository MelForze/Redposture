"""Exhaustive UI sweeps must read through the selected actor's session."""

import base64
import json
from dataclasses import replace
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from redposture_core import web_panels
from redposture_core.audit_models import AuditRecord
from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.elastic import actions, stage
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun


@pytest.mark.parametrize("second_valid", [False, True])
def test_exhaustive_ui_data_uses_first_accepted_actor(monkeypatch, second_valid):
    calls = []

    class Pool:
        def __init__(self, **_kwargs):
            self.closed = False

        def request(self, method, url, **kwargs):
            headers = kwargs.get("headers", {})
            authorization = headers.get("Authorization", "")
            actor = None
            password = None
            if authorization:
                actor, password = base64.b64decode(authorization.removeprefix("Basic ")).decode().split(":", 1)
            path = urlsplit(url).path
            calls.append((method, url, actor, password))
            valid = password == "accepted" and (actor == "first" or second_valid)
            if path == "/api/security/v1/me":
                return HttpResponse(
                    200 if valid else 401,
                    json.dumps({"username": actor} if valid else {}).encode(),
                    {} if valid else {"www-authenticate": "Basic"},
                )
            if path == "/api/status":
                return HttpResponse(200, b'{"version":{"number":"8.15.0"}}', {})
            assert method == "POST" and path == "/api/console/proxy"
            return HttpResponse(200, json.dumps({"reader": actor}).encode(), {})

        def close(self):
            self.closed = True

        request_once = request

    monkeypatch.setattr(web_panels, "HttpSessionPool", Pool)
    args = SimpleNamespace(timeout=1, debug=False, defcreds=True, cluster=True)
    runner = AuditCommandRunner(args=args, spec=stage.build_elastic_spec(args), emit_line=lambda _: None)
    state = actions.ElasticLifecycleState()
    detected = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 5601,
            "status": "auth_required",
            "surface": "ui",
            "is_ui": True,
            "ui_product": "kibana",
            "credential_verification_status": "available",
            "ui": {"endpoint": "http://qa.invalid:5601", "auth_required": True},
        },
        module="elastic",
        service="elastic",
    )
    credentials = tuple(
        AuditCredentialRun(username=user, password="accepted", source="provided") for user in ("first", "second")
    )
    result = runner._run_deep_lifecycle("qa.invalid", 5601, None, detected, credentials, None, state)
    payload = result.to_dict()
    assert payload["provided_username"] == "first"
    assert payload["provided_credentials_ok"] is True
    assert payload["ui"]["inventory"]["cluster"]["records"] == {"reader": "first"}, (calls, vars(state))
    assert [call[2] for call in calls if urlsplit(call[1]).path == "/api/console/proxy"] == ["first"]
    assert len(payload["attempted_credentials"]) == 2 + len(web_panels.default_pairs("kibana"))
    assert payload["attempted_credentials"][1]["status"] == (
        "valid_credentials" if second_valid else "invalid_credentials"
    )
    assert "session_authorization" not in payload["ui"]
    assert getattr(state, "_ui_actor_sessions", None)
    runner._close_panel_http(state)
    assert not getattr(state, "_ui_actor_sessions", None)


@pytest.mark.parametrize("product", ["portainer", "minio_console"])
@pytest.mark.parametrize("second_valid", [False, True])
@pytest.mark.parametrize("other_endpoint", [False, True])
def test_ui_selected_actor_keeps_own_cookie_or_token(monkeypatch, product, second_valid, other_endpoint):
    from redposture_core.modules.docker.stage import build_docker_spec
    from redposture_core.modules.minio.stage import build_minio_spec

    reads = []

    class Pool:
        def __init__(self, **_kwargs):
            pass

        def request(self, method, url, **kwargs):
            path = urlsplit(url).path
            headers = kwargs.get("headers", {})
            if method == "POST":
                body = json.loads(kwargs["body"])
                actor = body.get("Username", body.get("accessKey"))
                if actor == "second" and not second_valid:
                    return HttpResponse(401, b"{}", {})
                if product == "portainer":
                    return HttpResponse(200, json.dumps({"jwt": "jwt-" + actor}).encode(), {})
                return HttpResponse(200, b"{}", {"set-cookie": "qa=" + actor + "; Path=/"})
            if path == "/api/users/me":
                actor = headers["Authorization"].removeprefix("Bearer jwt-")
                return HttpResponse(200, json.dumps({"Id": 1, "Username": actor}).encode(), {})
            if path == "/api/v1/session":
                actor = headers["Cookie"].removeprefix("qa=")
                return HttpResponse(200, json.dumps({"accessKey": actor}).encode(), {})
            reads.append((url, dict(headers)))
            return HttpResponse(200, b"[]" if product == "portainer" else b'{"buckets":[]}', {})

        request_once = request

        def close(self):
            pass

    monkeypatch.setattr(web_panels, "HttpSessionPool", Pool)
    args = SimpleNamespace(
        timeout=1, debug=False, endpoints=product == "portainer", show_buckets=product == "minio_console"
    )
    spec = build_docker_spec(args) if product == "portainer" else build_minio_spec(args)
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _: None)
    state = SimpleNamespace()
    detected = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 80,
            "status": "auth_required",
            "surface": "ui",
            "is_ui": True,
            "ui_product": product,
            "credential_verification_status": "available",
            "ui": {"endpoint": "http://qa.invalid"},
        },
        module=spec.module,
        service=spec.module,
    )
    accepted = None
    first = AuditCredentialRun(username="first", password="accepted", source="provided")
    for credential in (first, AuditCredentialRun(username="second", password="accepted", source="provided")):
        ctx = runner._ctx(
            "qa.invalid",
            80,
            None,
            credential,
            phase="auth",
            run_deep_checks=False,
            debug_emit=None,
            lifecycle_state=state,
        )
        record = runner._auth(ctx, detected)
        if credential == first:
            accepted = record
    assert accepted is not None and accepted.status == "valid_credentials"
    if other_endpoint:
        accepted = replace(
            accepted, extra={**accepted.extra, "ui": {**accepted.extra["ui"], "endpoint": "http://other.invalid"}}
        )
    ctx = runner._ctx(
        "qa.invalid", 80, None, first, phase="data", run_deep_checks=True, debug_emit=None, lifecycle_state=state
    )
    payload = runner._data(ctx, accepted).to_dict()
    expected = {"Authorization": "Bearer jwt-first"} if product == "portainer" else {"Cookie": "qa=first"}
    if other_endpoint:
        expected = {}
    assert reads and all(headers == expected for _url, headers in reads)
    assert not any(name.startswith("session_") for name in payload["ui"])
    runner._close_panel_http(state)
    assert not getattr(state, "_ui_actor_sessions", None)
    # A worker finishing after terminal lifecycle cleanup must not restore
    # any bearer/cookie ownership into the closed state's private cache.
    late_ctx = runner._ctx(
        "qa.invalid",
        80,
        None,
        first,
        phase="auth",
        run_deep_checks=False,
        debug_emit=None,
        lifecycle_state=state,
    )
    runner._auth(late_ctx, detected)
    assert not getattr(state, "_ui_actor_sessions", None)
