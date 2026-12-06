"""Safety and evidence regressions for Nexus permission introspection."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.modules.registry import actions as registry_actions


def _vendor_spec() -> dict:
    return {
        "openapi": "3.0.1",
        "info": {"title": "Nexus Repository Manager REST API", "version": "3.98.1-01"},
        "servers": [{"url": "/service/rest"}],
        "paths": {
            "/internal/ui/security/access-check": {
                "post": {
                    "operationId": "createInternalUiSecurityAccessCheck",
                    "summary": "Check if a user or role has access to an API endpoint",
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ApiAccessCheckXo"}}},
                    },
                    "responses": {
                        "200": {
                            "content": {
                                "application/json": {"schema": {"$ref": "#/components/schemas/ApiAccessResultXo"}}
                            }
                        }
                    },
                }
            }
        },
        "components": {
            "schemas": {
                "ApiAccessCheckXo": {
                    "required": ["endpoint", "method"],
                    "type": "object",
                    "properties": {
                        "endpoint": {"type": "string", "minLength": 1},
                        "method": {"type": "string", "minLength": 1},
                        "userId": {
                            "type": "string",
                            "description": "The user ID to check access for. If omitted, checks access for the current user.",
                        },
                        "roleId": {
                            "type": "string",
                            "description": "The role ID to check access for. Mutually exclusive with userId.",
                        },
                    },
                },
                "ApiAccessResultXo": {
                    "required": ["hasAccess"],
                    "type": "object",
                    "properties": {
                        "hasAccess": {"type": "boolean"},
                        "requiredPermission": {"type": "string"},
                    },
                },
            }
        },
    }


def _nexus(monkeypatch, *, spec=None, access_responses=None, target=None):
    calls = []
    response_queue = list(access_responses or [])
    spec_body = json.dumps(spec if spec is not None else _vendor_spec()).encode()

    def request_once(_pool, method, url, **options):
        calls.append((method, url, options))
        if url.endswith("/service/rest/swagger.json"):
            return HttpResponse(200, spec_body, {"content-type": "application/json"}, request_url=url, final_url=url)
        item = response_queue.pop(0) if response_queue else _permission_response(url, options.get("body"))
        return item

    monkeypatch.setattr(HttpSessionPool, "request_once", request_once)
    ctx = SimpleNamespace(
        host="nexus.example",
        port=8081,
        target=target
        or SimpleNamespace(host="nexus.example", scheme="http", path="/service/rest", query="", fragment=""),
        args=SimpleNamespace(enum_cve=True, timeout=90),
        credential=SimpleNamespace(username="selected-user", password="selected-pass", token=None),
        lifecycle_state=registry_actions.RegistryLifecycleState(
            http=HttpSessionPool(timeout=1),
            scheme="http",
            host="nexus.example",
            port=8081,
            base_path="",
        ),
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_nexus": True,
            "is_registry": True,
            "_cve_credentials_verified": True,
        },
        module="nexus",
        service="nexus",
    )
    return ctx, record, calls


def _permission_response(url, request_body):
    request = json.loads(request_body)
    permission = (
        "nexus:licensing:create,read"
        if request["endpoint"] == "/service/rest/v1/system/license"
        else "nexus:script:*:run"
    )
    return HttpResponse(
        200,
        json.dumps({"hasAccess": True, "requiredPermission": permission}).encode(),
        {"content-type": "application/json"},
        request_url=url,
        final_url=url,
    )


def test_permission_reader_queries_current_identity_with_only_read_only_checker_posts(monkeypatch):
    from redposture_core.cve_readonly_nexus_permissions import collect_nexus_permission_cves

    ctx, record, calls = _nexus(monkeypatch)
    result = collect_nexus_permission_cves(ctx, record)
    observations = result["cve_condition_observations"]
    assert observations["nexus.nx_licensing_create_permission"]["value"] is True
    assert observations["nexus.script_run_permission"]["value"] is True
    assert len(calls) == 3
    assert calls[0][0] == "GET" and calls[0][1].endswith("/service/rest/swagger.json")
    assert calls[1][0:2] == ("POST", "http://nexus.example:8081/service/rest/internal/ui/security/access-check")
    assert calls[2][0:2] == ("POST", "http://nexus.example:8081/service/rest/internal/ui/security/access-check")
    assert json.loads(calls[1][2]["body"]) == {
        "endpoint": "/service/rest/v1/system/license",
        "method": "POST",
    }
    assert json.loads(calls[2][2]["body"]) == {
        "endpoint": "/service/rest/v1/script/redposture-permission-probe-never-run/run",
        "method": "POST",
    }
    assert all("/v1/system/license" not in call[1] for call in calls)
    assert all("/run" not in call[1] for call in calls)
    assert all("userId" not in json.loads(call[2]["body"]) for call in calls[1:])
    assert all("roleId" not in json.loads(call[2]["body"]) for call in calls[1:])
    assert all(call[2]["timeout"] <= 20 for call in calls)
    assert calls[0][2]["response_size_cap"] == 2 * 1024 * 1024
    assert "selected-pass" not in str(result)


def test_permission_reader_accepts_verified_empty_basic_password(monkeypatch):
    from redposture_core.cve_readonly_nexus_permissions import collect_nexus_permission_cves

    ctx, record, calls = _nexus(monkeypatch)
    ctx.credential.password = ""
    result = collect_nexus_permission_cves(ctx, record)
    assert len(result.get("cve_condition_observations", {})) == 2
    assert calls[0][2]["headers"]["Authorization"].startswith("Basic ")


def test_permission_reader_rejects_response_urls_outside_requested_origin(monkeypatch):
    from redposture_core.cve_readonly_nexus_permissions import collect_nexus_permission_cves

    foreign = "https://attacker.example/service/rest/internal/ui/security/access-check"
    responses = [
        HttpResponse(
            200,
            b'{"hasAccess":true,"requiredPermission":"nexus:licensing:create,read"}',
            {"content-type": "application/json"},
            request_url=foreign,
            final_url=foreign,
        ),
        HttpResponse(
            200,
            b'{"hasAccess":true,"requiredPermission":"nexus:script:*:run"}',
            {"content-type": "application/json"},
            request_url=foreign,
            final_url=foreign,
        ),
    ]
    ctx, record, _ = _nexus(monkeypatch, access_responses=responses)
    assert collect_nexus_permission_cves(ctx, record) == {}


def test_permission_reader_preserves_completed_license_fact_if_script_check_times_out(monkeypatch):
    from redposture_core.cve_readonly_nexus_permissions import collect_nexus_permission_cves

    def failing_script_check(pool, method, url, **options):
        body = options.get("body")
        if method == "POST" and body and b"redposture-permission-probe-never-run" in body:
            raise TimeoutError("synthetic timeout")
        if method == "GET":
            calls.append((method, url, options))
            return HttpResponse(200, spec_body, {"content-type": "application/json"}, request_url=url, final_url=url)
        calls.append((method, url, options))
        return _permission_response(url, body)

    calls = []
    spec_body = json.dumps(_vendor_spec()).encode()
    monkeypatch.setattr(HttpSessionPool, "request_once", failing_script_check)
    ctx, record, _ = _nexus(monkeypatch)
    # _nexus installs its ordinary fake; re-install the exception fixture after it.
    monkeypatch.setattr(HttpSessionPool, "request_once", failing_script_check)
    result = collect_nexus_permission_cves(ctx, record)
    observations = result.get("cve_condition_observations", {})
    assert observations["nexus.nx_licensing_create_permission"]["value"] is True
    assert "nexus.script_run_permission" not in observations


def test_permission_reader_respects_reverse_proxy_prefix_but_queries_selected_nexus_routes(monkeypatch):
    from redposture_core.cve_readonly_nexus_permissions import collect_nexus_permission_cves

    target = SimpleNamespace(host="nexus.example", scheme="https", path="/proxy/service/rest", query="", fragment="")
    ctx, record, calls = _nexus(monkeypatch, target=target)
    ctx.lifecycle_state.scheme = "https"
    result = collect_nexus_permission_cves(ctx, record)
    assert len(result.get("cve_condition_observations", {})) == 2
    assert all(call[1].startswith("https://nexus.example:8081/proxy/service/rest/") for call in calls)
    assert json.loads(calls[1][2]["body"])["endpoint"] == "/service/rest/v1/system/license"


@pytest.mark.parametrize(
    ("which", "permission", "has_access", "expected"),
    [
        (0, "nexus:licensing:create,read", True, True),
        (0, "nexus:licensing:create,read", False, False),
        (0, "nexus:licensing:read", True, None),
        (1, "nexus:script:*:run", True, True),
        (1, "nexus:script:other-script:run", True, None),
        (1, "nexus:script:*:run", False, False),
    ],
)
def test_permission_reader_accepts_only_exact_permission_and_typed_decision(
    monkeypatch, which, permission, has_access, expected
):
    from redposture_core.cve_readonly_nexus_permissions import collect_nexus_permission_cves

    responses = [
        HttpResponse(
            200,
            json.dumps({"hasAccess": has_access, "requiredPermission": permission}).encode(),
            {"content-type": "application/json"},
            request_url="http://nexus.example:8081/service/rest/internal/ui/security/access-check",
            final_url="http://nexus.example:8081/service/rest/internal/ui/security/access-check",
        ),
        HttpResponse(
            200,
            b'{"hasAccess":true,"requiredPermission":"nexus:script:*:run"}',
            {"content-type": "application/json"},
            request_url="http://nexus.example:8081/service/rest/internal/ui/security/access-check",
            final_url="http://nexus.example:8081/service/rest/internal/ui/security/access-check",
        ),
    ]
    responses[which] = HttpResponse(
        200,
        json.dumps({"hasAccess": has_access, "requiredPermission": permission}).encode(),
        {"content-type": "application/json"},
        request_url="http://nexus.example:8081/service/rest/internal/ui/security/access-check",
        final_url="http://nexus.example:8081/service/rest/internal/ui/security/access-check",
    )
    ctx, record, _ = _nexus(monkeypatch, access_responses=responses)
    result = collect_nexus_permission_cves(ctx, record)
    key = ("nexus.nx_licensing_create_permission", "nexus.script_run_permission")[which]
    fact = result.get("cve_condition_observations", {}).get(key)
    assert (fact or {}).get("value") is expected


@pytest.mark.parametrize(
    ("status", "body", "headers", "error", "truncated", "redirected"),
    [
        (403, b"{}", {}, None, False, False),
        (200, b"not-json", {}, None, False, False),
        (200, b'{"hasAccess":1,"requiredPermission":"nexus:licensing:create,read"}', {}, None, False, False),
        (200, b'{"hasAccess":true}', {}, None, False, False),
        (200, b'{"hasAccess":true,"requiredPermission":"nexus:licensing:create,read"}', {}, None, True, False),
        (200, b'{"hasAccess":true,"requiredPermission":"nexus:licensing:create,read"}', {}, None, False, True),
        (0, b"", {}, "timeout", False, False),
    ],
)
def test_permission_reader_keeps_denied_malformed_truncated_redirect_and_timeout_unknown(
    monkeypatch, status, body, headers, error, truncated, redirected
):
    from redposture_core.cve_readonly_nexus_permissions import collect_nexus_permission_cves

    def response(url):
        return HttpResponse(
            status,
            body,
            headers,
            error=error,
            truncated=truncated,
            redirect_history=("http://nexus.example:8081/login",) if redirected else (),
            request_url=url,
            final_url=url + ("/login" if redirected else ""),
        )

    url = "http://nexus.example:8081/service/rest/internal/ui/security/access-check"
    ctx, record, _ = _nexus(monkeypatch, access_responses=[response(url), response(url)])
    assert collect_nexus_permission_cves(ctx, record) == {}


@pytest.mark.parametrize(
    "mutate",
    [
        lambda spec: spec["paths"].pop("/internal/ui/security/access-check"),
        lambda spec: spec["paths"]["/internal/ui/security/access-check"]["post"]["requestBody"].update(required=False),
        lambda spec: spec["components"]["schemas"]["ApiAccessCheckXo"]["required"].remove("endpoint"),
        lambda spec: spec["components"]["schemas"]["ApiAccessResultXo"]["properties"]["hasAccess"].update(
            type="string"
        ),
        lambda spec: spec["servers"][0].update(url="/other/rest"),
    ],
)
def test_permission_reader_requires_exact_advertised_vendor_contract(monkeypatch, mutate):
    from redposture_core.cve_readonly_nexus_permissions import collect_nexus_permission_cves

    spec = _vendor_spec()
    mutate(spec)
    ctx, record, calls = _nexus(monkeypatch, spec=spec)
    assert collect_nexus_permission_cves(ctx, record) == {}
    assert len(calls) == 1


@pytest.mark.parametrize("field,value", [("enum_cve", False), ("timeout", 0)])
def test_permission_reader_requires_enum_and_positive_deadline(monkeypatch, field, value):
    from redposture_core.cve_readonly_nexus_permissions import collect_nexus_permission_cves

    ctx, record, calls = _nexus(monkeypatch)
    setattr(ctx.args, field, value)
    assert collect_nexus_permission_cves(ctx, record) == {}
    assert calls == []


@pytest.mark.parametrize("wrong", ["wrong-target", "bad-credentials", "anonymous", "token", "custom-auth"])
def test_permission_reader_requires_confirmed_target_and_explicit_verified_basic_actor(monkeypatch, wrong):
    from redposture_core.cve_readonly_nexus_permissions import collect_nexus_permission_cves

    ctx, record, calls = _nexus(monkeypatch)
    if wrong == "wrong-target":
        ctx.target = SimpleNamespace(host="other.example", scheme="http", path="", query="", fragment="")
    elif wrong == "bad-credentials":
        record.extra["_cve_credentials_verified"] = False
        record.extra["provided_credentials_ok"] = False
    elif wrong == "anonymous":
        ctx.credential = SimpleNamespace(username=None, password=None, token=None)
        record.extra["_cve_credentials_verified"] = False
        record.extra["provided_credentials_ok"] = False
    elif wrong == "token":
        ctx.credential = SimpleNamespace(username=None, password=None, token="bearer")
    elif wrong == "custom-auth":
        ctx.credential = SimpleNamespace(
            username=None, password=None, token=None, headers={"Authorization": "Bearer x"}
        )
    assert collect_nexus_permission_cves(ctx, record) == {}
    assert calls == []


def test_permission_reader_rejects_wrong_lifecycle_scope_and_custom_header_auth(monkeypatch):
    from redposture_core.cve_readonly_nexus_permissions import collect_nexus_permission_cves

    ctx, record, calls = _nexus(monkeypatch)
    ctx.lifecycle_state.host = "other.example"
    assert collect_nexus_permission_cves(ctx, record) == {}
    assert calls == []


@pytest.mark.parametrize(
    "bad_target",
    [
        SimpleNamespace(host="nexus.example", scheme="http", path="/service/rest", query="next=x", fragment=""),
        SimpleNamespace(host="nexus.example", scheme="http", path="/service/rest", query="", fragment="tab"),
        SimpleNamespace(host="nexus.example", scheme="http", path="/service/rest/../other", query="", fragment=""),
    ],
)
def test_permission_reader_rejects_query_fragment_and_traversal_target_scope(monkeypatch, bad_target):
    from redposture_core.cve_readonly_nexus_permissions import collect_nexus_permission_cves

    ctx, record, calls = _nexus(monkeypatch, target=bad_target)
    assert collect_nexus_permission_cves(ctx, record) == {}
    assert calls == []


def test_permission_reader_rejects_operator_supplied_custom_auth_headers(monkeypatch):
    from redposture_core.cve_readonly_nexus_permissions import collect_nexus_permission_cves
    from redposture_core.http_headers import custom_http_headers

    ctx, record, calls = _nexus(monkeypatch)
    with custom_http_headers([("Authorization", "Bearer unrelated")]):
        assert collect_nexus_permission_cves(ctx, record) == {}
    assert calls == []
