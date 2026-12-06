"""Regressions for the bounded GitLab/Nexus CVE evidence continuation."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.cve_readonly_gitlab_nexus import collect_gitlab_additional_cves, collect_nexus_additional_cves
from redposture_core.modules.registry import actions as registry_actions


def _nexus(
    monkeypatch,
    *,
    status=200,
    body=b'["NexusAuthenticatingRealm","NuGetApiKey"]',
    headers=None,
    error=None,
):
    calls = []

    class Pool(HttpSessionPool):
        def request_once(self, method, url, **options):
            calls.append((method, url, options))
            return HttpResponse(
                status,
                body,
                headers or {},
                error=error,
                truncated=(headers or {}).get("x-redposture-truncated") == "true",
                request_url=url,
                final_url=url,
            )

    ctx = SimpleNamespace(
        host="nexus.example",
        port=8081,
        target=None,
        args=SimpleNamespace(enum_cve=True, timeout=1),
        credential=SimpleNamespace(username="reader", password="secret", token=None),
        lifecycle_state=registry_actions.RegistryLifecycleState(
            http=Pool(timeout=1), scheme="http", host="nexus.example", port=8081
        ),
    )
    record = AuditRecord.from_mapping(
        {"host": ctx.host, "port": ctx.port, "is_nexus": True, "is_registry": True, "_cve_credentials_verified": True},
        module="nexus",
        service="nexus",
    )
    return ctx, record, calls


def test_nexus_additional_reader_reports_exact_active_format_key_realms(monkeypatch):
    ctx, record, calls = _nexus(monkeypatch)
    result = collect_nexus_additional_cves(ctx, record)
    fact = result["cve_condition_observations"]["nexus.format_api_key_realm_enabled"]
    assert fact == {
        "value": True,
        "source": "GET /service/rest/v1/security/realms/active",
        "module": "nexus",
        "host": "nexus.example",
        "port": 8081,
        "scope": "selected_nexus_instance_active_realms",
    }
    assert calls[0][0] == "GET"
    assert "/service/rest/v1/security/realms/active" in calls[0][1]
    assert len(calls) == 1
    assert all(item[0] == "GET" for item in calls)
    assert "secret" not in str(result)


def test_nexus_additional_reader_can_prove_absent_realm_only_from_complete_typed_list(monkeypatch):
    ctx, record, _ = _nexus(monkeypatch, body=b'["NexusAuthenticatingRealm","LdapRealm"]')
    result = collect_nexus_additional_cves(ctx, record)
    assert result["cve_condition_observations"]["nexus.format_api_key_realm_enabled"]["value"] is False


@pytest.mark.parametrize(
    ("status", "body", "headers", "error"),
    [
        (403, b"[]", {}, None),
        (200, b"not-json", {}, None),
        (200, b'["NuGetApiKey"]', {"x-redposture-truncated": "true"}, None),
        (0, b"", {}, "timeout"),
    ],
)
def test_nexus_additional_reader_keeps_incomplete_results_unknown(monkeypatch, status, body, headers, error):
    ctx, record, _ = _nexus(monkeypatch, status=status, body=body, headers=headers, error=error)
    assert collect_nexus_additional_cves(ctx, record) == {}


def test_nexus_additional_reader_requires_selected_identity_and_target(monkeypatch):
    ctx, record, calls = _nexus(monkeypatch)
    record.extra["_cve_credentials_verified"] = False
    assert collect_nexus_additional_cves(ctx, record) == {}
    assert calls == []


def test_nexus_additional_reader_rejects_wrong_target_before_io(monkeypatch):
    ctx, record, calls = _nexus(monkeypatch)
    ctx.host = "other.example"
    assert collect_nexus_additional_cves(ctx, record) == {}
    assert calls == []


def test_nexus_additional_reader_without_lifecycle_pool_stays_unknown(monkeypatch):
    ctx, record, calls = _nexus(monkeypatch)
    ctx.lifecycle_state.http.close()
    ctx.lifecycle_state.http = None
    assert collect_nexus_additional_cves(ctx, record) == {}
    assert calls == []


def test_nexus_script_disabled_fact_stays_unknown_without_setting_specific_source(monkeypatch):
    ctx, record, calls = _nexus(monkeypatch)
    result = collect_nexus_additional_cves(ctx, record)
    assert "nexus.script_execution_disabled" not in result.get("cve_condition_observations", {})
    assert len(calls) == 1


def test_gitlab_reader_does_not_expand_beyond_explicit_project_selector(monkeypatch):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    state = gitlab_actions.GitLabLifecycleState(http=None, scheme="https", host="gitlab.example", port=443)
    ctx = SimpleNamespace(
        host="gitlab.example",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=1, project=[]),
        credential=SimpleNamespace(username=None, password=None, token="verified"),
        lifecycle_state=state,
        target=None,
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    assert collect_gitlab_additional_cves(ctx, record) == {}


def test_gitlab_reader_reports_only_active_project_integration_and_exact_target(monkeypatch):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    calls = []

    def request_once(_pool, method, url, **options):
        calls.append((method, url, options))
        if "/users/sign_in" in url:
            body = b'<form action="/users/sign_in"><input name="user[login]"><input name="user[password]"></form>'
        elif "/integrations" in url:
            body = b'[{"slug":"jira","active":true,"url":"secret"},{"slug":"github","active":false}]'
        else:
            body = b'{"package_registry_access_level":"disabled","repository_access_level":"enabled"}'
        return HttpResponse(200, body, {}, request_url=url, final_url=url)

    monkeypatch.setattr(HttpSessionPool, "request_once", request_once)
    state = gitlab_actions.GitLabLifecycleState(
        http=HttpSessionPool(timeout=1), scheme="https", host="gitlab.example", port=443
    )
    monkeypatch.setattr(gitlab_actions, "_gitlab_custom_auth_context", lambda _token=None: None)
    ctx = SimpleNamespace(
        host="gitlab.example",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=1, project=["group/project"]),
        credential=SimpleNamespace(username=None, password=None, token="selected-token"),
        lifecycle_state=state,
        target=None,
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    result = collect_gitlab_additional_cves(ctx, record)
    fact = result["cve_condition_observations"]["gitlab.jira_integration_configured"]
    assert fact["value"] is True and fact["scope"] == "selected_project"
    assert "gitlab.github_integration_configured" not in result["cve_condition_observations"]
    assert calls[0][0] == "GET" and "/users/sign_in" in calls[0][1]
    assert "/api/v4/projects/group%2Fproject/integrations" in calls[1][1]
    assert len(calls) == 3 and "/api/v4/projects/group%2Fproject" in calls[2][1]
    assert calls[1][2]["headers"]["PRIVATE-TOKEN"] == "selected-token"
    assert "secret" not in str(result)
    assert result["cve_condition_observations"]["gitlab.maven_registry_enabled"]["value"] is False
    assert result["cve_condition_observations"]["gitlab.npm_registry_enabled"]["value"] is False
    assert result["cve_condition_observations"]["gitlab.repository_download_feature_available"]["value"] is True


def test_gitlab_project_fields_still_read_when_integration_endpoint_denies(monkeypatch):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    calls = []

    def request_once(_pool, method, url, **options):
        calls.append((method, url, options))
        if "/users/sign_in" in url:
            return HttpResponse(
                200,
                b'<form><input name="user[login]"><input name="user[password]"></form>',
                {},
                request_url=url,
                final_url=url,
            )
        if "/integrations" in url:
            return HttpResponse(403, b"denied", {}, request_url=url, final_url=url)
        return HttpResponse(
            200,
            b'{"package_registry_access_level":"disabled","repository_access_level":"disabled"}',
            {},
            request_url=url,
            final_url=url,
        )

    monkeypatch.setattr(HttpSessionPool, "request_once", request_once)
    monkeypatch.setattr(gitlab_actions, "_gitlab_custom_auth_context", lambda _token=None: None)
    state = gitlab_actions.GitLabLifecycleState(
        http=HttpSessionPool(timeout=1), scheme="https", host="gitlab.example", port=443
    )
    ctx = SimpleNamespace(
        host="gitlab.example",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=1, project=["group/project"]),
        credential=SimpleNamespace(username=None, password=None, token="selected-token"),
        lifecycle_state=state,
        target=None,
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    facts = collect_gitlab_additional_cves(ctx, record)["cve_condition_observations"]
    assert facts["gitlab.maven_registry_enabled"]["value"] is False
    assert facts["gitlab.npm_registry_enabled"]["value"] is False
    assert facts["gitlab.repository_download_feature_available"]["value"] is False
    assert len(calls) == 3 and "/api/v4/projects/group%2Fproject" in calls[2][1]


def test_gitlab_reader_never_combines_different_project_scopes(monkeypatch):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    calls = []

    def request_once(_pool, method, url, **options):
        calls.append((method, url, options))
        return HttpResponse(
            200,
            b'<form action="/users/sign_in"><input name="user[login]"><input name="user[password]"></form>',
            {},
            request_url=url,
            final_url=url,
        )

    monkeypatch.setattr(HttpSessionPool, "request_once", request_once)
    state = gitlab_actions.GitLabLifecycleState(
        http=HttpSessionPool(timeout=1), scheme="https", host="gitlab.example", port=443
    )
    monkeypatch.setattr(gitlab_actions, "_gitlab_custom_auth_context", lambda _token=None: None)
    ctx = SimpleNamespace(
        host="gitlab.example",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=1, project=["group/a", "group/b"]),
        credential=SimpleNamespace(username=None, password=None, token="selected-token"),
        lifecycle_state=state,
        target=None,
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    assert collect_gitlab_additional_cves(ctx, record) == {}
    assert len(calls) == 1 and "/users/sign_in" in calls[0][1]


def test_gitlab_reader_reports_only_rendered_auth0_and_bitbucket_providers(monkeypatch):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    calls = []
    page = (
        b'<form action="/users/sign_in"><input name="user[login]"><input name="user[password]"></form>'
        b'<form method="post" action="/users/auth/auth0"><button>Auth0</button></form>'
        b'<a href="/users/auth/bitbucket">Bitbucket</a>'
    )

    def request_once(_pool, method, url, **options):
        calls.append((method, url, options))
        return HttpResponse(200, page, {}, request_url=url, final_url=url)

    monkeypatch.setattr(HttpSessionPool, "request_once", request_once)
    monkeypatch.setattr(gitlab_actions, "_gitlab_custom_auth_context", lambda _token=None: None)
    state = gitlab_actions.GitLabLifecycleState(
        http=HttpSessionPool(timeout=1), scheme="https", host="gitlab.example", port=443
    )
    ctx = SimpleNamespace(
        host="gitlab.example",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=1, project=[]),
        credential=SimpleNamespace(username=None, password=None, token="selected-token"),
        lifecycle_state=state,
        target=None,
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    facts = collect_gitlab_additional_cves(ctx, record)["cve_condition_observations"]
    assert facts["gitlab.auth0_integration_configured"]["value"] is True
    assert facts["gitlab.bitbucket_oauth_configured"]["value"] is True
    assert len(calls) == 1 and calls[0][0] == "GET" and "/users/sign_in" in calls[0][1]
    assert calls[0][2]["headers"] == {"Accept": "text/html"}


@pytest.mark.parametrize(
    "response",
    [
        HttpResponse(403, b"denied", {}),
        HttpResponse(200, b"malformed login page", {}),
        HttpResponse(
            200,
            b'<form><input name="user[login]"><input name="user[password]"></form><a href="/users/auth/auth0">',
            {},
            truncated=True,
        ),
        HttpResponse(
            200,
            b'<form action="/users/sign_in"><input name="user[login]"><input name="user[password]"></form><a href="/users/auth/auth0">',
            {},
            request_url="https://gitlab.example/users/sign_in",
            final_url="https://gitlab.example/elsewhere",
            redirect_history=("https://gitlab.example/elsewhere",),
        ),
        HttpResponse(
            200,
            b'<form action="/users/sign_in"><input name="user[login]"><input name="user[password]"></form><a href="https://other.invalid/users/auth/auth0">',
            {},
            request_url="https://gitlab.example/users/sign_in",
            final_url="https://gitlab.example/users/sign_in",
        ),
        HttpResponse(
            200,
            b'<form action="/users/sign_in"><input name="user[login]"><input name="user[password]"></form><!-- <a href="/users/auth/auth0"> -->',
            {},
            request_url="https://gitlab.example/users/sign_in",
            final_url="https://gitlab.example/users/sign_in",
        ),
        HttpResponse(
            200,
            b'<form action="/users/sign_in"><input name="user[login]"><input name="user[password]"></form><script>var x="<a href=/users/auth/auth0>";</script>',
            {},
            request_url="https://gitlab.example/users/sign_in",
            final_url="https://gitlab.example/users/sign_in",
        ),
        HttpResponse(
            200,
            b'<form action="/users/sign_in"><input name="user[login]"><input name="user[password]"></form><div data-href="/users/auth/auth0"></div>',
            {},
            request_url="https://gitlab.example/users/sign_in",
            final_url="https://gitlab.example/users/sign_in",
        ),
    ],
)
def test_gitlab_provider_evidence_requires_complete_canonical_signin_page(monkeypatch, response):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    monkeypatch.setattr(HttpSessionPool, "request_once", lambda _pool, _method, _url, **_options: response)
    monkeypatch.setattr(gitlab_actions, "_gitlab_custom_auth_context", lambda _token=None: None)
    state = gitlab_actions.GitLabLifecycleState(
        http=HttpSessionPool(timeout=1), scheme="https", host="gitlab.example", port=443
    )
    ctx = SimpleNamespace(
        host="gitlab.example",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=1, project=[]),
        credential=SimpleNamespace(username=None, password=None, token="selected-token"),
        lifecycle_state=state,
        target=None,
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    assert collect_gitlab_additional_cves(ctx, record) == {}


def test_gitlab_reader_confirms_attachment_only_for_selected_public_deep_group_project(monkeypatch):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    calls = []

    def request_once(_pool, method, url, **options):
        calls.append((method, url, options))
        if "/users/sign_in" in url:
            body = b'<form action="/users/sign_in"><input name="user[login]"><input name="user[password]"></form>'
        elif "/integrations" in url:
            body = b"[]"
        elif "/issues?" in url:
            body = b'[{"description":"See /uploads/0123456789abcdef0123456789abcdef/report.txt"}]'
        else:
            body = b'{"id":42,"path_with_namespace":"a/b/c/d/e/repo","visibility":"public","namespace":{"full_path":"a/b/c/d/e"},"package_registry_access_level":"enabled","repository_access_level":"private"}'
        response_headers = (
            {
                "Content-Disposition": 'attachment; filename="report.txt"',
                "Content-Type": "application/octet-stream",
                "Content-Length": "11",
            }
            if method == "HEAD"
            else {}
        )
        return HttpResponse(200, body, response_headers, request_url=url, final_url=url)

    monkeypatch.setattr(HttpSessionPool, "request_once", request_once)
    monkeypatch.setattr(gitlab_actions, "_gitlab_custom_auth_context", lambda _token=None: None)
    state = gitlab_actions.GitLabLifecycleState(
        http=HttpSessionPool(timeout=1), scheme="https", host="gitlab.example", port=443
    )
    ctx = SimpleNamespace(
        host="gitlab.example",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=1, project=["a/b/c/d/e/repo"]),
        credential=SimpleNamespace(username=None, password=None, token="selected-token"),
        lifecycle_state=state,
        target=None,
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    record.extra["version"] = "16.0.0"
    result = collect_gitlab_additional_cves(ctx, record)
    fact = result["cve_condition_observations"]["gitlab.public_nested_attachment_present"]
    assert fact["value"] is True and fact["scope"] == "selected_public_project_nested_five_groups"
    assert len(calls) == 5 and "/api/v4/projects/a%2Fb%2Fc%2Fd%2Fe%2Frepo/issues?" in calls[3][1]
    assert (
        calls[4][0] == "HEAD" and "/a/b/c/d/e/repo/uploads/0123456789abcdef0123456789abcdef/report.txt" in calls[4][1]
    )
    assert calls[4][2]["headers"] == {"Accept": "*/*"}
    assert "0123456789abcdef0123456789abcdef" not in str(result) and "report.txt" not in str(result)


@pytest.mark.parametrize(
    ("head_status", "head_final", "history", "head_headers", "expected"),
    [
        (404, None, (), {}, False),
        (302, "https://gitlab.example/login", ("https://gitlab.example/login",), {}, False),
        (200, "https://cdn.example/upload", ("https://cdn.example/upload",), {}, False),
        (200, None, (), {"Content-Type": "text/html", "Content-Length": "200"}, False),
        (
            200,
            None,
            (),
            {
                "Content-Disposition": 'attachment; filename="report.txt"',
                "Content-Type": "application/octet-stream",
                "Content-Length": "11",
            },
            True,
        ),
    ],
)
def test_gitlab_attachment_requires_anonymous_exact_project_head_without_redirect(
    monkeypatch, head_status, head_final, history, head_headers, expected
):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    calls = []

    def request_once(_pool, method, url, **options):
        calls.append((method, url, options))
        if method == "HEAD":
            return HttpResponse(
                head_status,
                b"",
                head_headers,
                request_url=url,
                final_url=head_final or url,
                redirect_history=history,
            )
        if "/users/sign_in" in url:
            body = b'<form action="/users/sign_in"><input name="user[login]"><input name="user[password]"></form>'
        elif "/integrations" in url:
            body = b"[]"
        elif "/issues?" in url:
            body = b'[{"description":"/uploads/0123456789abcdef0123456789abcdef/report.txt"}]'
        else:
            body = b'{"id":42,"path_with_namespace":"a/b/c/d/e/repo","visibility":"public","namespace":{"full_path":"a/b/c/d/e"}}'
        return HttpResponse(200, body, {}, request_url=url, final_url=url)

    monkeypatch.setattr(HttpSessionPool, "request_once", request_once)
    monkeypatch.setattr(gitlab_actions, "_gitlab_custom_auth_context", lambda _token=None: None)
    state = gitlab_actions.GitLabLifecycleState(
        http=HttpSessionPool(timeout=1), scheme="https", host="gitlab.example", port=443
    )
    ctx = SimpleNamespace(
        host="gitlab.example",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=1, project=["a/b/c/d/e/repo"]),
        credential=SimpleNamespace(username=None, password=None, token="selected-token"),
        lifecycle_state=state,
        target=None,
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    facts = collect_gitlab_additional_cves(ctx, record).get("cve_condition_observations", {})
    assert ("gitlab.public_nested_attachment_present" in facts) is expected
    head_call = next(call for call in calls if call[0] == "HEAD")
    assert head_call[2]["headers"] == {"Accept": "*/*"}


def test_gitlab_reader_rejects_wrong_target_before_io(monkeypatch):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    calls = []

    def request_once(_pool, method, url, **options):
        calls.append((method, url, options))
        return HttpResponse(200, b"[]", {}, request_url=url, final_url=url)

    monkeypatch.setattr(HttpSessionPool, "request_once", request_once)
    monkeypatch.setattr(gitlab_actions, "_gitlab_custom_auth_context", lambda _token=None: None)
    state = gitlab_actions.GitLabLifecycleState(
        http=HttpSessionPool(timeout=1), scheme="https", host="gitlab.example", port=443
    )
    ctx = SimpleNamespace(
        host="gitlab.example",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=1, project=["group/project"]),
        credential=SimpleNamespace(username=None, password=None, token="selected-token"),
        lifecycle_state=state,
        target=None,
    )
    record = AuditRecord.from_mapping(
        {
            "host": "other.example",
            "port": 443,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    assert collect_gitlab_additional_cves(ctx, record) == {}
    assert calls == []


@pytest.mark.parametrize(
    "response",
    [
        HttpResponse(403, b"[]", {}),
        HttpResponse(200, b"not-json", {}),
        HttpResponse(200, b'[{"slug":"jira","active":true}]', {}, truncated=True),
        HttpResponse(
            200,
            b'[{"slug":"jira","active":true}]',
            {},
            request_url="https://gitlab.example/api/v4/a",
            final_url="https://elsewhere.example/login",
            redirect_history=("https://elsewhere.example/login",),
        ),
    ],
)
def test_gitlab_reader_keeps_denied_malformed_truncated_or_redirected_responses_unknown(monkeypatch, response):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    monkeypatch.setattr(HttpSessionPool, "request_once", lambda _pool, _method, _url, **_options: response)
    state = gitlab_actions.GitLabLifecycleState(
        http=HttpSessionPool(timeout=1), scheme="https", host="gitlab.example", port=443
    )
    monkeypatch.setattr(gitlab_actions, "_gitlab_custom_auth_context", lambda _token=None: None)
    ctx = SimpleNamespace(
        host="gitlab.example",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=1, project=["group/project"]),
        credential=SimpleNamespace(username=None, password=None, token="selected-token"),
        lifecycle_state=state,
        target=None,
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    assert collect_gitlab_additional_cves(ctx, record) == {}
