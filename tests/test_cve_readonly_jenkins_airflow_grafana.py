"""Read-only evaluation tests for unsupported Airflow/Grafana claim sources."""

from __future__ import annotations

import json
from types import SimpleNamespace

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.airflow_api import AirflowResponse
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.cve_checks import _CONDITION_REQUIREMENTS, _observation_requirement
from redposture_core.cve_collectors import collect_airflow_cves, collect_grafana_cves
from redposture_core.modules.airflow import actions as airflow_actions
from redposture_core.modules.grafana import actions
from redposture_core.targeting import ScanTargetSpec


def test_airflow_fab_edit_permission_does_not_stand_in_for_source_or_execution_rights():
    payload = {
        "host": "airflow.example",
        "port": 8080,
        "fab_permissions": [{"action": "can_edit", "resource": "DAGs"}],
        "roles": [{"name": "Admin", "permissions": ["DAGs.can_edit"]}],
    }
    for cve_id in ("CVE-2024-45034", "CVE-2026-58076", "CVE-2026-67587"):
        key, label = _CONDITION_REQUIREMENTS[cve_id][0]
        requirement = _observation_requirement(key, label, payload, module="airflow")
        assert requirement["id"] == key
        assert requirement["status"] == "unknown"
        assert requirement["source"] is None


def test_airflow_cves_use_separate_prerequisite_ids_and_never_generic_fab_role():
    assert _CONDITION_REQUIREMENTS["CVE-2024-45034"][0][0] == "airflow.dag_folder_source_write"
    assert _CONDITION_REQUIREMENTS["CVE-2026-58076"][0][0] == "airflow.dag_executor_config_author"
    assert _CONDITION_REQUIREMENTS["CVE-2026-67587"][0][0] == "airflow.task_execution_next_kwargs_control"
    assert "airflow.dag_author_access" not in str(_CONDITION_REQUIREMENTS)


def test_airflow_collector_does_not_turn_fab_roles_into_dag_source_authority(monkeypatch):
    class ReadOnlyExampleDagClient:
        def __init__(self):
            self.calls = []

        def get(self, path, **options):
            self.calls.append((path, options))
            return AirflowResponse(404, {}, b"{}")

    client = ReadOnlyExampleDagClient()
    monkeypatch.setattr(airflow_actions, "_client_for", lambda _ctx, **_kwargs: client)
    ctx = SimpleNamespace(
        host="airflow.example",
        port=8080,
        args=SimpleNamespace(timeout=2),
        credential=SimpleNamespace(username=None, password=None),
        lifecycle_state=None,
    )
    record = AuditRecord.from_mapping(
        {
            "host": "airflow.example",
            "port": 8080,
            "is_airflow": True,
            "api_generation": "v1",
            "auth_required": False,
            "fab_permissions": [{"action": "can_edit", "resource": "DAGs"}],
            "roles": [{"name": "Admin", "permissions": ["DAGs.can_edit"]}],
        },
        module="airflow",
    )
    result = collect_airflow_cves(ctx, record)
    assert len(client.calls) == 3
    assert "airflow.dag_folder_source_write" not in str(result)
    assert "airflow.dag_executor_config_author" not in str(result)
    assert "airflow.task_execution_next_kwargs_control" not in str(result)


def test_grafana_conditions_remain_unknown_without_safe_complete_evidence():
    payload = {"host": "grafana.example", "port": 3000}
    conditions = (
        ("grafana.authenticated_plugin_proxy_used", "Authenticated plugin proxy used"),
        ("grafana.avatar_proxy_available", "Avatar proxy available"),
        ("grafana.azure_oauth_multitenant", "Entra OAuth app is multi-tenant"),
        ("grafana.duckdb_available", "DuckDB available in process PATH"),
        ("grafana.renderer_reachable", "Renderer endpoint reachable"),
        ("grafana.renderer_token_known", "Renderer token known to actor"),
    )
    for condition_id, label in conditions:
        requirement = _observation_requirement(condition_id, label, payload, module="grafana")
        assert requirement["status"] == "unknown"
        assert requirement["source"] is None


def test_grafana_renderer_version_route_is_same_origin_bounded_and_credential_free(monkeypatch):
    pool = HttpSessionPool(timeout=2)
    calls = []

    def request(method, url, **options):
        calls.append((method, url, options))
        assert method == "GET"
        assert options["timeout"] <= 2
        if url.endswith("/api/plugins"):
            return HttpResponse(200, b'[{"id":"grafana-image-renderer","info":{"version":"4.0.17"}}]', {})
        if url.endswith("/apis/dashboard.grafana.app/v0alpha1/"):
            return HttpResponse(404, b"{}", {})
        if url.endswith("/public/plugins/alertlist/plugin.json"):
            return HttpResponse(404, b"{}", {})
        if url.endswith("/api/admin/settings"):
            settings = {"rendering": {"server_url": "https://grafana.example:443/prefix/render"}}
            return HttpResponse(200, json.dumps(settings).encode(), {})
        if url.endswith("/prefix/render/version"):
            assert options["headers"] == {"Accept": "application/json"}
            return HttpResponse(
                200,
                b'{"version":"4.0.17"}',
                {"Content-Type": "application/json"},
                request_url=url,
                final_url=url,
            )
        if url.endswith("/api/users?perpage=1000&page=1"):
            return HttpResponse(200, b"[]", {})
        raise AssertionError(f"unexpected request URL: {url}")

    monkeypatch.setattr(pool, "request_once", request)
    state = actions.GrafanaLifecycleState(
        http=pool,
        host="grafana.example",
        port=443,
        scheme="https",
        auth_header="Basic dTpw",
    )
    ctx = SimpleNamespace(
        host="grafana.example",
        port=443,
        args=SimpleNamespace(timeout=2),
        lifecycle_state=state,
        credential=SimpleNamespace(source="provided", username="u", password="p"),
        target=ScanTargetSpec(host="grafana.example", explicit_port=443, scheme="https", path="/prefix/"),
    )
    record = AuditRecord.from_mapping(
        {"host": "grafana.example", "port": 443, "is_grafana": True, "provided_credentials_ok": True},
        module="grafana",
    )
    try:
        result = collect_grafana_cves(ctx, record)
    finally:
        pool.close()
    fact = result["cve_condition_observations"]["grafana.renderer_reachable"]
    assert fact["value"] is True
    assert fact["scope"] == "selected_grafana_renderer_component_same_origin_route_and_version"
    renderer_call = next(call for call in calls if call[1].endswith("/prefix/render/version"))
    assert renderer_call[2]["headers"] == {"Accept": "application/json"}


def test_grafana_renderer_malformed_truncated_redirect_and_fault_remain_unknown(monkeypatch):
    for response in (
        HttpResponse(200, b"not-json", {"Content-Type": "application/json"}),
        HttpResponse(200, b'{"version":"x"}', {"Content-Type": "application/json"}, truncated=True),
        HttpResponse(
            200,
            b'{"version":"x"}',
            {"Content-Type": "application/json"},
            request_url="https://grafana.example:443/prefix/render/version",
            final_url="https://elsewhere.example/render/version",
            redirect_history=("https://elsewhere.example/render/version",),
        ),
        HttpResponse(403, b"{}", {}),
        HttpResponse(404, b"{}", {}),
        HttpResponse(0, b"", {}, error="timed out"),
        HttpResponse(200, b'{"version":"x"}', {"Content-Type": "text/html"}),
    ):
        result, urls = _run_grafana_renderer_case(monkeypatch, "https://grafana.example:443/prefix/render", response)
        assert "grafana.renderer_reachable" not in result.get("cve_condition_observations", {})
        assert not any("Authorization" in options["headers"] for url, options in urls if "/render/version" in url)


def test_grafana_renderer_other_origin_is_never_requested(monkeypatch):
    result, urls = _run_grafana_renderer_case(
        monkeypatch,
        "https://renderer.other.example:443/prefix/render",
        HttpResponse(200, b'{"version":"4"}', {"Content-Type": "application/json"}),
    )
    assert "grafana.renderer_reachable" not in result.get("cve_condition_observations", {})
    assert not any("/render/version" in url for url, _ in urls)


def test_grafana_renderer_wrong_port_and_custom_auth_context_stay_unknown(monkeypatch):
    renderer_ok = HttpResponse(200, b'{"version":"4"}', {"Content-Type": "application/json"})
    result, urls = _run_grafana_renderer_case(monkeypatch, "https://grafana.example:8443/prefix/render", renderer_ok)
    assert "grafana.renderer_reachable" not in result.get("cve_condition_observations", {})
    assert not any("/render/version" in url for url, _ in urls)

    monkeypatch.setattr(actions, "_grafana_header_context", lambda: {"source": "custom_headers"})
    result, urls = _run_grafana_renderer_case(monkeypatch, "https://grafana.example:443/prefix/render", renderer_ok)
    assert "grafana.renderer_reachable" not in result.get("cve_condition_observations", {})
    assert not any("/api/admin/settings" in url or "/render/version" in url for url, _ in urls)


def test_grafana_renderer_different_configured_base_path_is_not_requested(monkeypatch):
    result, urls = _run_grafana_renderer_case(
        monkeypatch,
        "https://grafana.example:443/other/render",
        HttpResponse(200, b'{"version":"4.0.17"}', {"Content-Type": "application/json"}),
    )
    assert "grafana.renderer_reachable" not in result.get("cve_condition_observations", {})
    assert not any("/render/version" in url for url, _ in urls)


def _run_grafana_renderer_case(monkeypatch, configured_url, renderer_response):
    pool = HttpSessionPool(timeout=2)
    urls = []

    def request(method, url, **options):
        urls.append((url, options))
        if url.endswith("/api/plugins"):
            return HttpResponse(200, b'[{"id":"grafana-image-renderer","info":{"version":"4.0.17"}}]', {})
        if url.endswith("/apis/dashboard.grafana.app/v0alpha1/"):
            return HttpResponse(404, b"{}", {})
        if url.endswith("/public/plugins/alertlist/plugin.json"):
            return HttpResponse(404, b"{}", {})
        if url.endswith("/api/admin/settings"):
            return HttpResponse(
                200,
                json.dumps({"rendering": {"server_url": configured_url}}).encode(),
                {},
            )
        if "/render/version" in url:
            if renderer_response.request_url is None:
                return HttpResponse(
                    renderer_response.status,
                    renderer_response.body,
                    renderer_response.headers,
                    error=renderer_response.error,
                    truncated=renderer_response.truncated,
                    request_url=url,
                    final_url=url if not renderer_response.redirected else renderer_response.final_url,
                    redirect_history=renderer_response.redirect_history,
                )
            return renderer_response
        if url.endswith("/api/users?perpage=1000&page=1"):
            return HttpResponse(200, b"[]", {})
        raise AssertionError(f"unexpected request URL: {url}")

    monkeypatch.setattr(pool, "request_once", request)
    state = actions.GrafanaLifecycleState(
        http=pool, host="grafana.example", port=443, scheme="https", auth_header="Basic dTpw"
    )
    ctx = SimpleNamespace(
        host="grafana.example",
        port=443,
        args=SimpleNamespace(timeout=2),
        lifecycle_state=state,
        credential=SimpleNamespace(source="provided", username="u", password="p"),
        target=ScanTargetSpec(host="grafana.example", explicit_port=443, scheme="https", path="/prefix/"),
    )
    record = AuditRecord.from_mapping(
        {"host": "grafana.example", "port": 443, "is_grafana": True, "provided_credentials_ok": True},
        module="grafana",
    )
    try:
        return collect_grafana_cves(ctx, record), urls
    finally:
        pool.close()
