"""Applicability collectors only read component metadata on the chosen target."""

from __future__ import annotations

import base64
import json
from contextlib import contextmanager, nullcontext
from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.airflow_api import AirflowResponse
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.cve_collectors import (
    _consul_http_check_redirect_value,
    _mongo_authorization_disabled_value,
    _vault_empty_principals_default_is_permissive,
    collect_airflow_cves,
    collect_clickhouse_cves,
    collect_consul_cves,
    collect_docker_cves,
    collect_elastic_cves,
    collect_etcd_cves,
    collect_gitlab_cves,
    collect_grafana_cves,
    collect_harbor_cves,
    collect_jenkins_cves,
    collect_keycloak_cves,
    collect_minio_cves,
    collect_mongodb_cves,
    collect_nexus_cves,
    collect_postgres_cves,
    collect_qdrant_cves,
    collect_rabbitmq_cves,
    collect_redis_cves,
    collect_vault_cves,
    collect_zookeeper_cves,
)
from redposture_core.modules.airflow import actions as airflow_actions
from redposture_core.modules.grafana import actions
from redposture_core.modules.qdrant import actions as qdrant_actions
from redposture_core.targeting import ScanTargetSpec


def _airflow_cve_context(monkeypatch, responses, *, record_extra, credential=None, header_context=None):
    calls = []

    class Client:
        def get(self, path, **options):
            calls.append((path, options))
            status, body = responses[path]
            return AirflowResponse(status, {}, body)

    client = Client()
    client_builds = []

    def client_for(ctx, **options):
        client_builds.append(options)
        return client

    monkeypatch.setattr(airflow_actions, "_client_for", client_for)
    monkeypatch.setattr(airflow_actions, "_header_context", lambda: header_context)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8080,
        args=SimpleNamespace(timeout=2),
        credential=credential or SimpleNamespace(username=None, password=None, source="anonymous"),
        lifecycle_state=SimpleNamespace(bearer_tokens={}),
    )
    record = AuditRecord.from_mapping(
        {"host": ctx.host, "port": ctx.port, "is_airflow": True, "api_generation": "v1", **record_extra},
        module="airflow",
    )
    return ctx, record, calls, client_builds


def test_airflow_cve_collector_reports_only_exactly_confirmed_example_dags(monkeypatch):
    trigger_path = "/api/v1/dags/example_trigger_target_dag"
    vulnerable_example_path = "/api/v1/dags/example_passing_params_via_test_command"
    inlet_path = "/api/v1/dags/read_dataset_event_from_classic"
    ctx, record, calls, client_builds = _airflow_cve_context(
        monkeypatch,
        {
            trigger_path: (200, b'{"dag_id":"example_trigger_target_dag"}'),
            vulnerable_example_path: (200, b'{"dag_id":"example_passing_params_via_test_command"}'),
            inlet_path: (200, b'{"dag_id":"read_dataset_event_from_classic"}'),
        },
        record_extra={"auth_required": False},
    )

    result = collect_airflow_cves(ctx, record)
    facts = result["cve_condition_observations"]
    assert facts["airflow.cve_2020_11978_example_dag_present"]["value"] is True
    assert facts["airflow.example_dags_present"]["value"] is True
    assert facts["airflow.cve_2024_45498_example_dag_present"]["value"] is True
    assert all(fact["module"] == "airflow" and fact["host"] == "qa.invalid" for fact in facts.values())
    assert [path for path, _options in calls] == [trigger_path, vulnerable_example_path, inlet_path]
    assert all(options == {"authed": False, "response_size_cap": 64 * 1024, "timeout": 2.0} for _, options in calls)
    assert client_builds == [{}]


@pytest.mark.parametrize(
    ("status", "body", "truncated", "redirect_history"),
    [
        (403, b'{"detail":"forbidden"}', False, ()),
        (404, b'{"detail":"not found"}', False, ()),
        (200, b"not-json", False, ()),
        (200, b'{"dag_id":"different_dag"}', False, ()),
        (200, b'{"dag_id":"example_trigger_target_dag"}', True, ()),
        (200, b'{"dag_id":"example_trigger_target_dag"}', False, ("https://idp.invalid/login",)),
    ],
)
def test_airflow_cve_collector_leaves_unconfirmed_dag_visibility_unknown(
    monkeypatch, status, body, truncated, redirect_history
):
    from redposture_core.modules.airflow import actions as airflow_actions

    trigger_path = "/api/v1/dags/example_trigger_target_dag"

    class Client:
        def get(self, path, **_options):
            if path == trigger_path:
                return AirflowResponse(status, {}, body, truncated=truncated, redirect_history=redirect_history)
            return AirflowResponse(404, {}, b'{"detail":"not found"}')

    monkeypatch.setattr(airflow_actions, "_client_for", lambda *_args, **_kwargs: Client())
    monkeypatch.setattr(airflow_actions, "_header_context", lambda: None)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8080,
        args=SimpleNamespace(timeout=2),
        credential=SimpleNamespace(username=None, password=None, source="anonymous"),
        lifecycle_state=SimpleNamespace(bearer_tokens={}),
    )
    record = AuditRecord.from_mapping(
        {"host": ctx.host, "port": ctx.port, "is_airflow": True, "api_generation": "v1", "auth_required": False},
        module="airflow",
    )

    assert collect_airflow_cves(ctx, record) == {}


def test_airflow_cve_collector_requires_proven_api_identity_for_credentials(monkeypatch):
    username, password = "reader", "secret"
    ctx, record, calls, client_builds = _airflow_cve_context(
        monkeypatch,
        {},
        credential=SimpleNamespace(username=username, password=password, source="provided"),
        record_extra={"auth_required": True, "provided_credentials_ok": True, "credential_proof_surface": "web"},
    )
    assert collect_airflow_cves(ctx, record) == {}
    assert calls == []
    assert client_builds == []


@pytest.mark.parametrize("source", ["provided", "default"])
def test_airflow_cve_collector_uses_verified_selected_v1_identity(monkeypatch, source):
    username, password = "reader", "secret"
    trigger_path = "/api/v1/dags/example_trigger_target_dag"
    vulnerable_example_path = "/api/v1/dags/example_passing_params_via_test_command"
    inlet_path = "/api/v1/dags/read_dataset_event_from_classic"
    ctx, record, calls, client_builds = _airflow_cve_context(
        monkeypatch,
        {
            trigger_path: (200, b'{"dag_id":"example_trigger_target_dag"}'),
            vulnerable_example_path: (200, b'{"dag_id":"example_passing_params_via_test_command"}'),
            inlet_path: (404, b'{"detail":"not found"}'),
        },
        credential=SimpleNamespace(username=username, password=password, source=source),
        record_extra={
            "auth_required": True,
            "provided_credentials_ok": True,
            "default_credentials": source == "default",
        },
    )

    result = collect_airflow_cves(ctx, record)
    facts = result["cve_condition_observations"]
    assert facts["airflow.cve_2020_11978_example_dag_present"]["value"] is True
    assert facts["airflow.example_dags_present"]["value"] is True
    assert "airflow.cve_2024_45498_example_dag_present" not in facts
    assert [path for path, _options in calls] == [trigger_path, vulnerable_example_path, inlet_path]
    assert client_builds == [{"basic_user": username, "basic_password": password}]


def test_airflow_cve_collector_uses_verified_selected_v2_bearer(monkeypatch):
    username, password, token = "reader", "secret", "signed-token"
    trigger_path = "/api/v2/dags/example_trigger_target_dag"
    vulnerable_example_path = "/api/v2/dags/example_passing_params_via_test_command"
    inlet_path = "/api/v2/dags/read_dataset_event_from_classic"
    ctx, record, calls, client_builds = _airflow_cve_context(
        monkeypatch,
        {
            trigger_path: (404, b'{"detail":"not found"}'),
            vulnerable_example_path: (200, b'{"dag_id":"example_passing_params_via_test_command"}'),
            inlet_path: (200, b'{"dag_id":"read_dataset_event_from_classic"}'),
        },
        credential=SimpleNamespace(username=username, password=password, source="provided"),
        record_extra={
            "api_generation": "v2",
            "auth_required": True,
            "provided_credentials_ok": True,
        },
    )
    ctx.lifecycle_state.bearer_tokens[(username, password)] = token

    result = collect_airflow_cves(ctx, record)
    facts = result["cve_condition_observations"]
    assert facts["airflow.example_dags_present"]["value"] is True
    assert facts["airflow.cve_2024_45498_example_dag_present"]["value"] is True
    assert "airflow.cve_2020_11978_example_dag_present" not in facts
    assert [path for path, _options in calls] == [trigger_path, vulnerable_example_path, inlet_path]
    assert client_builds == [{"bearer_token": token}]


def test_airflow_cve_collector_skips_ambiguous_custom_headers(monkeypatch):
    ctx, record, calls, client_builds = _airflow_cve_context(
        monkeypatch,
        {},
        record_extra={"auth_required": False},
        header_context={"source": "custom_headers"},
    )
    assert collect_airflow_cves(ctx, record) == {}
    assert calls == []
    assert client_builds == []


@pytest.mark.parametrize(
    ("ostype", "authorization", "expected_platform", "expected_authz"),
    [
        ("linux", ["authz-example"], True, True),
        ("windows", [], False, False),
    ],
)
def test_docker_cve_collector_uses_target_bound_read_only_info(
    monkeypatch, ostype, authorization, expected_platform, expected_authz
):
    from redposture_core.modules.docker import actions

    calls = []

    class Client:
        def info(self):
            calls.append("GET /info")
            return {"ID": "daemon-id", "OSType": ostype, "Plugins": {"Authorization": authorization}}

        def close(self):
            calls.append("close")

    def client_factory(host, port, transport, timeout, **options):
        assert (host, port, transport) == ("qa.invalid", 2376, "tls")
        assert timeout == 2
        assert options["tls_cert"] == "/tmp/client.pem"
        assert options["tls_key"] == "/tmp/client-key.pem"
        return Client()

    monkeypatch.setattr(actions, "_docker_client", client_factory)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=2376,
        args=SimpleNamespace(
            enum_cve=True,
            timeout=2,
            insecure=True,
            tls_ca="/tmp/ca.pem",
            tls_cert="/tmp/client.pem",
            tls_key="/tmp/client-key.pem",
        ),
        target=ScanTargetSpec(host="qa.invalid", explicit_port=2376, path="/engine/"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 2376,
            "is_docker": True,
            "auth_required": False,
            "transport_mode": "tls",
            "ostype": ostype,
        },
        module="docker",
    )

    result = collect_docker_cves(ctx, record)
    facts = result["cve_condition_observations"]
    assert facts["docker.non_windows_platform"]["value"] is expected_platform
    assert facts["docker.non_windows_platform"]["source"] == "/version.Os"
    assert facts["docker.authz_plugins_enabled"]["value"] is expected_authz
    assert facts["docker.authz_plugins_enabled"]["source"] == "/info.Plugins.Authorization"
    assert facts["docker.authz_plugins_enabled"]["host"] == "qa.invalid"
    assert facts["docker.authz_plugins_enabled"]["port"] == 2376
    assert calls == ["GET /info", "close"]


def test_docker_cve_collector_does_not_query_info_without_verified_access(monkeypatch):
    from redposture_core.modules.docker import actions

    monkeypatch.setattr(actions, "_docker_client", lambda *_args, **_kwargs: pytest.fail("unverified /info request"))
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=2375,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        target=None,
    )
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 2375, "is_docker": True, "auth_required": True, "ostype": "linux"},
        module="docker",
    )

    result = collect_docker_cves(ctx, record)
    facts = result["cve_condition_observations"]
    assert facts["docker.non_windows_platform"]["value"] is True
    assert "docker.authz_plugins_enabled" not in facts


def test_elastic_cve_collector_reads_explicit_script_settings_with_selected_auth(monkeypatch):
    from redposture_core.modules.elastic import actions

    responses = [
        (200, b'{"limits":{"total_ml_processors":4}}', {}, None),
        (
            200,
            b'{"endpoints":[{"service":"custom","inference_id":"sensitive-id",'
            b'"service_settings":{"secret_parameters":{"api_key":"secret-value-not-for-output"}}}]}',
            {},
            None,
        ),
        (200, b'{"cluster":["monitor_inference"],"indices":[],"applications":[],"run_as":[]}', {}, None),
        (200, b'{"persistent":{},"transient":{},"defaults":{"script.disable_dynamic":false}}', {}, None),
        (200, b'{"nodes":{"n1":{"settings":{"script.disable_dynamic":false}}}}', {}, None),
    ]
    calls = []

    def request(host, port, path, timeout, **options):
        calls.append((host, port, path, timeout, options))
        return responses.pop(0)

    monkeypatch.setattr(actions, "_elastic_request", request)
    state = actions.ElasticLifecycleState()
    credential = SimpleNamespace(username="reader", password="secret", token=None, source="provided")
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=9200,
        args=SimpleNamespace(enum_cve=True, timeout=2, ca_file=None),
        credential=credential,
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=9200, scheme="http", path="/elastic/"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 9200,
            "is_elastic": True,
            "vendor": "elasticsearch",
            "auth_required": True,
            "_cve_credentials_verified": True,
            "scheme": "http",
        },
        module="elastic",
    )

    result = collect_elastic_cves(ctx, record)
    observation = result["cve_condition_observations"]["elasticsearch.dynamic_scripting_enabled"]
    assert observation["value"] is True
    assert observation["source"] == "/_cluster/settings + /_nodes/settings"
    assert observation["module"] == "elastic"
    ml_observation = result["cve_condition_observations"]["elasticsearch.ml_model_management_available"]
    assert ml_observation["value"] is True
    assert ml_observation["source"] == "/_ml/info.limits.total_ml_processors"
    observations = result["cve_condition_observations"]
    assert observations["elasticsearch.custom_inference_configured"]["value"] is True
    assert observations["elasticsearch.custom_inference_secret_configured"]["value"] is True
    assert observations["elasticsearch.inference_execution_allowed"]["value"] is True
    assert "sensitive-id" not in str(result)
    assert "secret-value-not-for-output" not in str(result)
    assert [call[2] for call in calls] == [
        "/_ml/info",
        "/_inference",
        "/_security/user/_privileges",
        "/_cluster/settings?include_defaults=true&flat_settings=true",
        "/_nodes/settings?flat_settings=true",
    ]
    assert calls[0][4]["headers"]["Authorization"].startswith("Basic ")
    assert calls[1][4]["response_size_cap"] == 256 * 1024
    assert calls[2][4]["response_size_cap"] == 256 * 1024
    actions.close_elastic_lifecycle_state(state)


@pytest.mark.parametrize(
    ("authc", "expected"),
    [
        (
            {
                "openid_domain": {
                    "http_enabled": True,
                    "http_authenticator": {
                        "type": "openid",
                        "config": {"roles_key": "roles", "signing_key": "discard-this-key"},
                    },
                },
                "basic_domain": {"http_enabled": True, "http_authenticator": {"type": "basic"}},
            },
            True,
        ),
        (
            {
                "saml_domain": {
                    "http_enabled": True,
                    "http_authenticator": {"type": "saml", "config": {"roles_key": "Role"}},
                },
                "basic_domain": {"http_enabled": True, "http_authenticator": {"type": "basic"}},
            },
            True,
        ),
        (
            {
                "openid_domain": {
                    "http_enabled": True,
                    "http_authenticator": {"type": "openid", "config": {"roles_key": ["realm.roles"]}},
                },
                "incomplete": {},
            },
            True,
        ),
        (
            {
                "openid_domain": {
                    "http_enabled": True,
                    "http_authenticator": {"type": "openid", "config": {}},
                }
            },
            False,
        ),
        (
            {
                "saml_domain": {
                    "http_enabled": False,
                    "http_authenticator": {"type": "saml"},
                }
            },
            False,
        ),
        ({"incomplete": {"http_enabled": True}}, None),
    ],
)
def test_opensearch_cve_collector_reads_only_typed_idp_role_claim_domains(monkeypatch, authc, expected):
    from redposture_core.modules.elastic import actions

    calls = []
    response_body = json.dumps({"config": {"dynamic": {"authc": authc}}}).encode()

    def request(host, port, path, timeout, **options):
        calls.append((host, port, path, timeout, options))
        return 200, response_body, {}, None

    monkeypatch.setattr(actions, "_elastic_request", request)
    state = actions.ElasticLifecycleState()
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=9200,
        args=SimpleNamespace(enum_cve=True, timeout=2, ca_file=None),
        credential=SimpleNamespace(username="admin", password="verified-secret", token=None, source="provided"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=9200, scheme="https", path="/search/"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 9200,
            "is_elastic": True,
            "vendor": "opensearch",
            "auth_required": True,
            "_cve_credentials_verified": True,
            "scheme": "https",
        },
        module="elastic",
    )

    result = collect_elastic_cves(ctx, record)
    observations = result.get("cve_condition_observations", {})
    fact = observations.get("opensearch.idp_role_claim_extraction_enabled")
    if expected is None:
        assert fact is None
    else:
        assert fact["value"] is expected
        assert fact["source"] == "GET /_plugins/_security/api/securityconfig.config.dynamic.authc"
        assert fact["module"] == "elastic"
        assert fact["scope"] == "selected_opensearch_cluster"
    assert len(calls) == 1
    host, port, path, timeout, options = calls[0]
    assert (host, port, path) == ("qa.invalid", 9200, "/_plugins/_security/api/securityconfig")
    assert 0 < timeout <= 2
    assert options["headers"]["Authorization"].startswith("Basic ")
    assert options["response_size_cap"] == 1024 * 1024
    assert "discard-this-key" not in str(result)
    assert "verified-secret" not in str(result)
    actions.close_elastic_lifecycle_state(state)


@pytest.mark.parametrize(
    ("response", "verified", "custom_headers"),
    [
        ((200, b'{"config":{"dynamic":{"authc":{}}}}', {}, None), False, ()),
        ((403, b'{"error":"sensitive-denial-detail"}', {}, None), True, ()),
        ((200, b'{"config":{"dynamic":{"authc":{}}}}', {"__redposture_response_truncated__": "true"}, None), True, ()),
        ((200, b'{"config":{"dynamic":{"authc":{}}}}', {}, "timeout"), True, ()),
        ((200, b'{"config":{"dynamic":{"authc":{}}}}', {}, None), True, (("Authorization", "Basic other"),)),
    ],
)
def test_opensearch_cve_collector_leaves_unverified_or_incomplete_authc_unknown(
    monkeypatch, response, verified, custom_headers
):
    from redposture_core.http_headers import custom_http_headers
    from redposture_core.modules.elastic import actions

    calls = []

    def request(*_args, **_kwargs):
        calls.append(True)
        return response

    monkeypatch.setattr(actions, "_elastic_request", request)
    state = actions.ElasticLifecycleState()
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=9200,
        args=SimpleNamespace(enum_cve=True, timeout=2, ca_file=None),
        credential=SimpleNamespace(username="admin", password="verified-secret", token=None, source="provided"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=9200, scheme="https"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 9200,
            "is_elastic": True,
            "vendor": "opensearch",
            "auth_required": True,
            "_cve_credentials_verified": verified,
            "scheme": "https",
        },
        module="elastic",
    )

    with custom_http_headers(custom_headers):
        result = collect_elastic_cves(ctx, record)
    assert "opensearch.idp_role_claim_extraction_enabled" not in result.get("cve_condition_observations", {})
    assert "sensitive-denial-detail" not in str(result)
    assert len(calls) == (0 if not verified or custom_headers else 1)
    actions.close_elastic_lifecycle_state(state)


def test_elastic_cve_collector_keeps_missing_or_incomplete_script_setting_unknown(monkeypatch):
    from redposture_core.modules.elastic import actions

    responses = [
        (403, b'{"error":"forbidden"}', {}, None),
        (403, b'{"error":"forbidden"}', {}, None),
        (403, b'{"error":"forbidden"}', {}, None),
        (200, b'{"persistent":{},"transient":{},"defaults":{}}', {}, None),
        (200, b'{"nodes":{"n1":{"settings":{}}}}', {}, None),
    ]
    monkeypatch.setattr(actions, "_elastic_request", lambda *_args, **_kwargs: responses.pop(0))
    state = actions.ElasticLifecycleState()
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=9200,
        args=SimpleNamespace(enum_cve=True, timeout=2, ca_file=None),
        credential=SimpleNamespace(username=None, password=None, token=None, source="anonymous"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=9200, scheme="http"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 9200,
            "is_elastic": True,
            "vendor": "elasticsearch",
            "auth_required": False,
            "scheme": "http",
        },
        module="elastic",
    )

    assert collect_elastic_cves(ctx, record) == {}
    actions.close_elastic_lifecycle_state(state)


@pytest.mark.parametrize(
    ("ml_response", "expected"),
    [
        ((200, b'{"limits":{"total_ml_processors":3}}', {}, None), True),
        ((200, b'{"limits":{"total_ml_processors":0}}', {}, None), False),
        ((200, b'{"limits":{}}', {}, None), None),
        ((200, b'{"limits":{"total_ml_processors":"0"}}', {}, None), None),
        ((403, b'{"error":"forbidden"}', {}, None), None),
    ],
)
def test_elastic_ml_model_management_fact_uses_typed_read_only_capacity(monkeypatch, ml_response, expected):
    from redposture_core.modules.elastic import actions

    responses = [
        ml_response,
        (403, b'{"error":"forbidden"}', {}, None),
        (403, b'{"error":"forbidden"}', {}, None),
        (403, b'{"error":"forbidden"}', {}, None),
    ]
    calls = []

    def request(host, port, path, timeout, **options):
        calls.append(path)
        return responses.pop(0)

    monkeypatch.setattr(actions, "_elastic_request", request)
    state = actions.ElasticLifecycleState()
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=9200,
        args=SimpleNamespace(enum_cve=True, timeout=2, ca_file=None),
        credential=SimpleNamespace(username=None, password=None, token=None, source="anonymous"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=9200, scheme="http"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 9200,
            "is_elastic": True,
            "vendor": "elasticsearch",
            "auth_required": False,
            "scheme": "http",
        },
        module="elastic",
    )

    result = collect_elastic_cves(ctx, record)
    observation = result.get("cve_condition_observations", {}).get("elasticsearch.ml_model_management_available")
    if expected is None:
        assert observation is None
    else:
        assert observation["value"] is expected
        assert observation["source"] == "/_ml/info.limits.total_ml_processors"
    assert calls[0] == "/_ml/info"
    actions.close_elastic_lifecycle_state(state)


@pytest.mark.parametrize(
    ("inference_response", "privileges_response", "expected"),
    [
        (
            (
                200,
                b'{"endpoints":[{"service":"openai","service_settings":{}},{"service":"custom",'
                b'"service_settings":{"secret_parameters":{"api_key":"discard-this"}}}]}',
                {},
                None,
            ),
            (200, b'{"cluster":["monitor_inference"]}', {}, None),
            {
                "elasticsearch.custom_inference_configured": True,
                "elasticsearch.custom_inference_secret_configured": True,
                "elasticsearch.inference_execution_allowed": True,
            },
        ),
        (
            (200, b'{"endpoints":[]}', {}, None),
            (200, b'{"cluster":[]}', {}, None),
            {
                "elasticsearch.custom_inference_configured": False,
                "elasticsearch.custom_inference_secret_configured": False,
                "elasticsearch.inference_execution_allowed": False,
            },
        ),
        (
            (200, b'{"endpoints":[{"service":"custom","service_settings":{"secret_parameters":{}}}]}', {}, None),
            (200, b'{"cluster":["monitor"]}', {}, None),
            {
                "elasticsearch.custom_inference_configured": True,
                "elasticsearch.custom_inference_secret_configured": False,
                "elasticsearch.inference_execution_allowed": False,
            },
        ),
        (
            (200, b'{"endpoints":[{"service":"custom","service_settings":{}}]}', {}, None),
            (403, b'{"error":"forbidden"}', {}, None),
            {"elasticsearch.custom_inference_configured": True},
        ),
        (
            (200, b'{"endpoints":[{"service":"openai"},{"broken":true}]}', {}, None),
            (200, b'{"cluster":["monitor_inference"]}', {}, None),
            {"elasticsearch.inference_execution_allowed": True},
        ),
        (
            (200, b'{"endpoints":[]}', {"__redposture_response_truncated__": "true"}, None),
            (200, b'{"cluster":["monitor_inference"]}', {}, None),
            {"elasticsearch.inference_execution_allowed": True},
        ),
        (
            (200, b'{"endpoints":[]}', {}, None),
            (200, b'{"cluster":["monitor_inference"]}', {"__redposture_response_truncated__": "true"}, None),
            {
                "elasticsearch.custom_inference_configured": False,
                "elasticsearch.custom_inference_secret_configured": False,
            },
        ),
        (
            (200, b'{"endpoints":[]}', {}, None),
            (200, b'{"cluster":["monitor_inference",7]}', {}, None),
            {
                "elasticsearch.custom_inference_configured": False,
                "elasticsearch.custom_inference_secret_configured": False,
            },
        ),
    ],
)
def test_elastic_inference_conditions_use_complete_read_only_evidence(
    monkeypatch, inference_response, privileges_response, expected
):
    from redposture_core.modules.elastic import actions

    def request(_host, _port, path, _timeout, **_options):
        if path == "/_ml/info":
            return 403, b'{"error":"forbidden"}', {}, None
        if path == "/_inference":
            return inference_response
        if path == "/_security/user/_privileges":
            return privileges_response
        if path == "/_cluster/settings?include_defaults=true&flat_settings=true":
            return 403, b'{"error":"forbidden"}', {}, None
        pytest.fail(f"unexpected Elastic CVE request: {path}")

    monkeypatch.setattr(actions, "_elastic_request", request)
    state = actions.ElasticLifecycleState()
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=9200,
        args=SimpleNamespace(enum_cve=True, timeout=2, ca_file=None),
        credential=SimpleNamespace(username="reader", password="secret", token=None, source="provided"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=9200, scheme="http"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 9200,
            "is_elastic": True,
            "vendor": "elasticsearch",
            "auth_required": True,
            "_cve_credentials_verified": True,
            "scheme": "http",
        },
        module="elastic",
    )

    result = collect_elastic_cves(ctx, record)
    observations = result.get("cve_condition_observations", {})
    assert {key: value["value"] for key, value in observations.items()} == expected
    assert "discard-this" not in str(result)
    actions.close_elastic_lifecycle_state(state)


def test_elastic_cve_collector_does_not_request_settings_without_verified_access(monkeypatch):
    from redposture_core.modules.elastic import actions

    monkeypatch.setattr(
        actions, "_elastic_request", lambda *_args, **_kwargs: pytest.fail("unverified settings request")
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=9200,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="reader", password="wrong", token=None, source="provided"),
        lifecycle_state=actions.ElasticLifecycleState(),
        target=None,
    )
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 9200, "is_elastic": True, "auth_required": False},
        module="elastic",
    )

    assert collect_elastic_cves(ctx, record) == {}


def test_read_only_cve_collectors_are_wired_to_module_specs():
    from redposture_core.cve_enrichment import CveCollectorChain
    from redposture_core.cve_readonly_gitlab_nexus import collect_gitlab_additional_cves, collect_nexus_additional_cves
    from redposture_core.cve_readonly_nexus_permissions import collect_nexus_permission_cves
    from redposture_core.cve_readonly_platform_services import (
        collect_nomad_additional_cves,
        collect_yarn_additional_cves,
    )
    from redposture_core.modules.clickhouse.stage import build_clickhouse_spec
    from redposture_core.modules.consul.stage import build_consul_spec
    from redposture_core.modules.docker.stage import build_docker_spec
    from redposture_core.modules.elastic.stage import build_elastic_spec
    from redposture_core.modules.etcd.stage import build_etcd_spec
    from redposture_core.modules.gitlab.stage import build_gitlab_spec
    from redposture_core.modules.harbor.stage import build_harbor_spec
    from redposture_core.modules.jenkins.stage import build_jenkins_spec
    from redposture_core.modules.keycloak.stage import build_keycloak_spec
    from redposture_core.modules.nomad.stage import build_nomad_spec
    from redposture_core.modules.postgres.stage import build_postgres_spec
    from redposture_core.modules.qdrant.stage import build_qdrant_spec
    from redposture_core.modules.rabbitmq.stage import build_rabbitmq_spec
    from redposture_core.modules.registry.stage import build_registry_spec
    from redposture_core.modules.vault.stage import build_vault_spec
    from redposture_core.modules.yarn.stage import build_yarn_spec
    from redposture_core.modules.zookeeper.stage import build_zookeeper_spec

    assert build_docker_spec(SimpleNamespace()).cve_collect is collect_docker_cves
    assert build_etcd_spec(SimpleNamespace()).cve_collect is collect_etcd_cves
    assert build_elastic_spec(SimpleNamespace()).cve_collect is collect_elastic_cves
    gitlab = build_gitlab_spec(SimpleNamespace()).cve_collect
    assert isinstance(gitlab, CveCollectorChain)
    assert gitlab.primary is collect_gitlab_cves and gitlab.additional is collect_gitlab_additional_cves
    assert build_harbor_spec(SimpleNamespace()).cve_collect is collect_harbor_cves
    nexus = build_registry_spec(SimpleNamespace(), product="nexus").cve_collect
    assert isinstance(nexus, CveCollectorChain)
    assert nexus.additional is collect_nexus_permission_cves
    assert isinstance(nexus.primary, CveCollectorChain)
    assert nexus.primary.primary is collect_nexus_cves and nexus.primary.additional is collect_nexus_additional_cves
    assert build_jenkins_spec(SimpleNamespace()).cve_collect is collect_jenkins_cves
    assert build_keycloak_spec(SimpleNamespace()).cve_collect is collect_keycloak_cves
    assert build_postgres_spec(SimpleNamespace()).cve_collect is collect_postgres_cves
    assert build_qdrant_spec(SimpleNamespace()).cve_collect is collect_qdrant_cves
    assert build_vault_spec(SimpleNamespace()).cve_collect is collect_vault_cves
    assert build_clickhouse_spec(SimpleNamespace()).cve_collect is collect_clickhouse_cves
    assert build_consul_spec(SimpleNamespace()).cve_collect is collect_consul_cves
    assert build_rabbitmq_spec(SimpleNamespace()).cve_collect is collect_rabbitmq_cves
    assert build_zookeeper_spec(SimpleNamespace()).cve_collect is collect_zookeeper_cves
    nomad = build_nomad_spec(SimpleNamespace()).cve_collect
    assert isinstance(nomad, CveCollectorChain)
    assert nomad.primary is None and nomad.additional is collect_nomad_additional_cves
    yarn = build_yarn_spec(SimpleNamespace()).cve_collect
    assert isinstance(yarn, CveCollectorChain)
    assert yarn.primary is None and yarn.additional is collect_yarn_additional_cves


@pytest.mark.parametrize(
    ("xml", "expected"),
    [
        (
            b'<hudson><useSecurity>true</useSecurity><securityRealm class="org.jenkinsci.plugins.Wso2IdSecurityRealm"><clientSecret>do-not-retain</clientSecret></securityRealm></hudson>',
            True,
        ),
        (
            b'<hudson><useSecurity>true</useSecurity><securityRealm class="hudson.security.HudsonPrivateSecurityRealm"/></hudson>',
            False,
        ),
        (b"<hudson><useSecurity>false</useSecurity></hudson>", False),
        (b"<hudson><useSecurity>true</useSecurity></hudson>", None),
    ],
)
def test_jenkins_cve_collector_reads_only_typed_active_realm(monkeypatch, xml, expected):
    from redposture_core.modules.jenkins import actions as jenkins_actions
    from redposture_core.modules.jenkins.actions import JenkinsLifecycleState

    calls = []

    class Client:
        def get(self, url, *, headers, timeout):
            calls.append((url, headers, timeout))
            if url.endswith("/cli"):
                return HttpResponse(
                    200,
                    b"<html><title>Jenkins CLI</title></html>",
                    {"Content-Type": "text/html"},
                    request_url=url,
                    final_url=url,
                )
            if "/api/json?tree=jobs" in url:
                return HttpResponse(
                    200,
                    b'{"jobs":[]}',
                    {"Content-Type": "application/json"},
                    request_url=url,
                    final_url=url,
                )
            return HttpResponse(200, xml, {"Content-Type": "application/xml"}, request_url=url, final_url=url)

    monkeypatch.setattr(jenkins_actions, "_client", lambda _ctx: Client())
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8080,
        target=ScanTargetSpec(host="qa.invalid", scheme="http", explicit_port=8080),
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="admin", password="verified-secret", source="provided"),
        lifecycle_state=JenkinsLifecycleState(HttpSessionPool(timeout=2)),
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_jenkins": True,
            "api_endpoint": "http://qa.invalid:8080",
            "provided_credentials_ok": True,
        },
        module="jenkins",
    )

    result = collect_jenkins_cves(ctx, record)
    facts = result.get("cve_condition_observations", {})
    assert facts["jenkins.cli_endpoint_available"]["value"] is True
    assert facts["jenkins.cli_endpoint_available"]["source"] == "GET /cli (Jenkins CLI page)"
    if expected is None:
        assert "jenkins.wso2_security_realm_active" not in facts
    else:
        assert facts["jenkins.wso2_security_realm_active"]["value"] is expected
    assert len(calls) == 3
    assert calls[0][0] == "http://qa.invalid:8080/config.xml"
    assert calls[1][0] == "http://qa.invalid:8080/cli"
    assert calls[2][0].endswith("/api/json?tree=jobs[name,lastBuild[number]]{0,20}")
    assert calls[0][1]["Authorization"].startswith("Basic ")
    assert calls[1][1]["Authorization"].startswith("Basic ")
    assert "do-not-retain" not in str(result)
    assert "verified-secret" not in str(result)
    ctx.lifecycle_state.close()


@pytest.mark.parametrize(
    ("record_fields", "source", "custom_headers"),
    [
        ({"provided_credentials_ok": False}, "provided", ()),
        ({"provided_credentials_ok": True}, "anonymous", ()),
        ({"provided_credentials_ok": True}, "provided", (("Authorization", "Basic custom"),)),
    ],
)
def test_jenkins_cve_collector_skips_unverified_or_ambiguous_auth(monkeypatch, record_fields, source, custom_headers):
    from redposture_core.http_headers import custom_http_headers
    from redposture_core.modules.jenkins import actions as jenkins_actions
    from redposture_core.modules.jenkins.actions import JenkinsLifecycleState

    monkeypatch.setattr(jenkins_actions, "_client", lambda _ctx: pytest.fail("must not request config.xml"))
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8080,
        target=ScanTargetSpec(host="qa.invalid", scheme="http", explicit_port=8080),
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="admin", password="verified-secret", source=source),
        lifecycle_state=JenkinsLifecycleState(HttpSessionPool(timeout=2)),
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_jenkins": True,
            "api_endpoint": "http://qa.invalid:8080",
            **record_fields,
        },
        module="jenkins",
    )
    with custom_http_headers(custom_headers):
        assert collect_jenkins_cves(ctx, record) == {}
    ctx.lifecycle_state.close()


@pytest.mark.parametrize(
    "response",
    [
        HttpResponse(403, b"denied-secret", {}),
        HttpResponse(200, b"<hudson><useSecurity>true</useSecurity>", {}, truncated=True),
        HttpResponse(
            200,
            b'<hudson><useSecurity>true</useSecurity><securityRealm class="org.jenkinsci.plugins.Wso2IdSecurityRealm"/></hudson>',
            {},
            redirect_history=("http://other.invalid/config.xml",),
        ),
        HttpResponse(200, b"not-xml-secret", {}),
    ],
)
def test_jenkins_cve_collector_keeps_denied_or_incomplete_config_unknown(monkeypatch, response):
    from redposture_core.modules.jenkins import actions as jenkins_actions
    from redposture_core.modules.jenkins.actions import JenkinsLifecycleState

    class Client:
        def get(self, *_args, **_kwargs):
            return response

    monkeypatch.setattr(jenkins_actions, "_client", lambda _ctx: Client())
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8080,
        target=ScanTargetSpec(host="qa.invalid", scheme="http", explicit_port=8080),
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="admin", password="verified-secret", source="provided"),
        lifecycle_state=JenkinsLifecycleState(HttpSessionPool(timeout=2)),
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_jenkins": True,
            "api_endpoint": "http://qa.invalid:8080",
            "provided_credentials_ok": True,
        },
        module="jenkins",
    )
    result = collect_jenkins_cves(ctx, record)
    assert "jenkins.wso2_security_realm_active" not in result.get("cve_condition_observations", {})
    assert "denied-secret" not in str(result)
    assert "not-xml-secret" not in str(result)
    ctx.lifecycle_state.close()


@pytest.mark.parametrize(
    "cli_response",
    [
        HttpResponse(404, b"not found", {}),
        HttpResponse(200, b"<html><title>Sign in</title></html>", {}),
        HttpResponse(200, b"<html><title>Jenkins CLI</title></html>", {}, truncated=True),
        HttpResponse(
            200,
            b"<html><title>Jenkins CLI</title></html>",
            {},
            redirect_history=("https://other.invalid/cli",),
        ),
    ],
)
def test_jenkins_cve_collector_keeps_cli_endpoint_unknown_without_complete_cli_page(monkeypatch, cli_response):
    from redposture_core.modules.jenkins import actions as jenkins_actions
    from redposture_core.modules.jenkins.actions import JenkinsLifecycleState

    class Client:
        def get(self, url, **_kwargs):
            if url.endswith("/cli"):
                return cli_response
            return HttpResponse(
                200,
                b'<hudson><useSecurity>true</useSecurity><securityRealm class="hudson.security.HudsonPrivateSecurityRealm"/></hudson>',
                {"Content-Type": "application/xml"},
                request_url=url,
                final_url=url,
            )

    monkeypatch.setattr(jenkins_actions, "_client", lambda _ctx: Client())
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8080,
        target=ScanTargetSpec(host="qa.invalid", scheme="http", explicit_port=8080),
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="admin", password="verified-secret", source="provided"),
        lifecycle_state=JenkinsLifecycleState(HttpSessionPool(timeout=2)),
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_jenkins": True,
            "api_endpoint": "http://qa.invalid:8080",
            "provided_credentials_ok": True,
        },
        module="jenkins",
    )

    result = collect_jenkins_cves(ctx, record)
    facts = result["cve_condition_observations"]
    assert "jenkins.cli_endpoint_available" not in facts
    assert facts["jenkins.wso2_security_realm_active"]["value"] is False
    ctx.lifecycle_state.close()


@pytest.mark.parametrize(
    ("build_response", "expected_report", "expected_read"),
    [
        (
            HttpResponse(
                200,
                b'{"number":7,"url":"http://qa.invalid:8080/job/report/7/","actions":[{"_class":"org.allurereport.jenkins.AllureReportBuildAction"}]}',
                {},
                request_url="http://qa.invalid:8080/job/report/7/api/json?tree=number,url,actions[_class]",
                final_url="http://qa.invalid:8080/job/report/7/api/json?tree=number,url,actions[_class]",
            ),
            True,
            True,
        ),
        (
            HttpResponse(
                200,
                b'{"number":7,"url":"http://qa.invalid:8080/job/report/7/","actions":[]}',
                {},
                request_url="http://qa.invalid:8080/job/report/7/api/json?tree=number,url,actions[_class]",
                final_url="http://qa.invalid:8080/job/report/7/api/json?tree=number,url,actions[_class]",
            ),
            None,
            None,
        ),
        (HttpResponse(403, b"denied", {}), None, None),
        (HttpResponse(404, b"not found", {}), None, None),
        (TimeoutError("request timed out"), None, None),
        (HttpResponse(200, b'{"number":7,', {}), None, None),
        (
            HttpResponse(
                200,
                b'{"number":7,"url":"http://other.invalid/job/report/7/","actions":[{"_class":"org.allurereport.jenkins.AllureReportBuildAction"}]}',
                {},
                request_url="http://qa.invalid:8080/job/report/7/api/json?tree=number,url,actions[_class]",
                final_url="http://qa.invalid:8080/job/report/7/api/json?tree=number,url,actions[_class]",
            ),
            None,
            None,
        ),
    ],
)
def test_jenkins_cve_collector_binds_allure_and_item_read_to_same_build(
    monkeypatch, build_response, expected_report, expected_read
):
    from redposture_core.modules.jenkins import actions as jenkins_actions
    from redposture_core.modules.jenkins.actions import JenkinsLifecycleState

    calls = []
    base = "http://qa.invalid:8080"
    jobs_url = base + "/api/json?tree=jobs[name,lastBuild[number]]{0,20}"
    build_url = base + "/job/report/7/api/json?tree=number,url,actions[_class]"

    class Client:
        def get(self, url, *, headers, timeout):
            calls.append((url, headers, timeout))
            if url.endswith("/config.xml"):
                return HttpResponse(
                    200, b"<hudson><useSecurity>false</useSecurity></hudson>", {}, request_url=url, final_url=url
                )
            if url.endswith("/cli"):
                return HttpResponse(404, b"", {}, request_url=url, final_url=url)
            if url == jobs_url:
                return HttpResponse(
                    200, b'{"jobs":[{"name":"report","lastBuild":{"number":7}}]}', {}, request_url=url, final_url=url
                )
            if url == build_url:
                if isinstance(build_response, BaseException):
                    raise build_response
                return build_response
            pytest.fail(f"unexpected Jenkins request: {url}")

    monkeypatch.setattr(jenkins_actions, "_client", lambda _ctx: Client())
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8080,
        target=ScanTargetSpec(host="qa.invalid", scheme="http", explicit_port=8080),
        args=SimpleNamespace(enum_cve=True, timeout=2, show_jobs=False, show_builds=False),
        credential=SimpleNamespace(username="admin", password="verified-secret", source="provided"),
        lifecycle_state=JenkinsLifecycleState(HttpSessionPool(timeout=2)),
    )
    record = AuditRecord.from_mapping(
        {"host": ctx.host, "port": ctx.port, "is_jenkins": True, "api_endpoint": base, "provided_credentials_ok": True},
        module="jenkins",
    )

    result = collect_jenkins_cves(ctx, record)
    observations = result.get("cve_condition_observations", {})
    assert observations.get("jenkins.allure_report_published", {}).get("value") is expected_report
    assert observations.get("jenkins.item_read_permission", {}).get("value") is expected_read
    if expected_report is True:
        assert (
            observations["jenkins.allure_report_published"]["scope"]
            == observations["jenkins.item_read_permission"]["scope"]
        )
        assert "report" in observations["jenkins.allure_report_published"]["scope"]
    assert calls[-1][0] == build_url
    assert calls[-1][1]["Authorization"].startswith("Basic ")
    assert "verified-secret" not in str(result)
    ctx.lifecycle_state.close()


def test_jenkins_cve_collector_uses_selected_build_inventory_and_rejects_truncation(monkeypatch):
    from redposture_core.modules.jenkins import actions as jenkins_actions
    from redposture_core.modules.jenkins.actions import JenkinsLifecycleState

    calls = []
    selected_build_url = "http://qa.invalid:8080/job/team/job/report/42/api/json?tree=number,url,actions[_class]"

    class Client:
        def get(self, url, *, headers, timeout):
            calls.append(url)
            if url.endswith("/config.xml"):
                return HttpResponse(403, b"denied", {}, request_url=url, final_url=url)
            if url.endswith("/cli"):
                return HttpResponse(404, b"", {}, request_url=url, final_url=url)
            if url == selected_build_url:
                return HttpResponse(
                    200,
                    b'{"number":42,"url":"http://qa.invalid:8080/job/team/job/report/42/","actions":[{"_class":"org.allurereport.jenkins.AllureReportBuildAction"}]}',
                    {},
                    truncated=True,
                    request_url=url,
                    final_url=url,
                )
            pytest.fail(f"unexpected Jenkins request: {url}")

    monkeypatch.setattr(jenkins_actions, "_client", lambda _ctx: Client())
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8080,
        target=ScanTargetSpec(host="qa.invalid", scheme="http", explicit_port=8080),
        args=SimpleNamespace(enum_cve=True, timeout=2, show_jobs=1, show_builds=1),
        credential=SimpleNamespace(username="admin", password="verified-secret", source="provided"),
        lifecycle_state=JenkinsLifecycleState(HttpSessionPool(timeout=2)),
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_jenkins": True,
            "api_endpoint": "http://qa.invalid:8080",
            "provided_credentials_ok": True,
            "jobs": [{"name": "team/report"}],
            "builds": [{"job": "team/report", "number": 42}],
        },
        module="jenkins",
    )
    result = collect_jenkins_cves(ctx, record)
    observations = result.get("cve_condition_observations", {})
    assert "jenkins.allure_report_published" not in observations
    assert "jenkins.item_read_permission" not in observations
    assert calls[-1] == selected_build_url
    ctx.lifecycle_state.close()


def test_jenkins_complete_inventory_without_active_allure_skips_job_build_reads(monkeypatch):
    from redposture_core.modules.jenkins import actions as jenkins_actions
    from redposture_core.modules.jenkins.actions import JenkinsLifecycleState

    calls = []

    class Client:
        def get(self, url, **_kwargs):
            calls.append(url)
            if url.endswith("/config.xml"):
                return HttpResponse(
                    200, b"<hudson><useSecurity>false</useSecurity></hudson>", {}, request_url=url, final_url=url
                )
            if url.endswith("/cli"):
                return HttpResponse(404, b"", {}, request_url=url, final_url=url)
            pytest.fail(f"unexpected Jenkins job/build request: {url}")

    monkeypatch.setattr(jenkins_actions, "_client", lambda _ctx: Client())
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8080,
        target=ScanTargetSpec(host="qa.invalid", scheme="http", explicit_port=8080),
        args=SimpleNamespace(enum_cve=True, timeout=2, show_jobs=False, show_builds=False),
        credential=SimpleNamespace(username="admin", password="verified-secret", source="provided"),
        lifecycle_state=JenkinsLifecycleState(HttpSessionPool(timeout=2)),
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_jenkins": True,
            "api_endpoint": "http://qa.invalid:8080",
            "provided_credentials_ok": True,
            "plugins": [{"short_name": "wso2id-oauth", "version": "2.0", "active": True}],
            "plugins_access": "allowed",
            "plugins_count": 1,
        },
        module="jenkins",
    )

    result = collect_jenkins_cves(ctx, record)
    assert calls == [
        "http://qa.invalid:8080/config.xml",
        "http://qa.invalid:8080/cli",
    ]
    observations = result.get("cve_condition_observations", {})
    assert "jenkins.allure_report_published" not in observations
    assert "jenkins.item_read_permission" not in observations
    ctx.lifecycle_state.close()


def test_jenkins_cve_collector_does_not_combine_item_read_from_another_job(monkeypatch):
    from redposture_core.modules.jenkins import actions as jenkins_actions
    from redposture_core.modules.jenkins.actions import JenkinsLifecycleState

    base = "http://qa.invalid:8080"
    job_list = base + "/api/json?tree=jobs[name,lastBuild[number]]{0,20}"
    read_only_job = base + "/job/read-only/3/api/json?tree=number,url,actions[_class]"
    allure_job = base + "/job/allure/9/api/json?tree=number,url,actions[_class]"
    calls = []

    class Client:
        def get(self, url, *, headers, timeout):
            calls.append(url)
            if url.endswith("/config.xml"):
                return HttpResponse(403, b"denied", {}, request_url=url, final_url=url)
            if url.endswith("/cli"):
                return HttpResponse(404, b"", {}, request_url=url, final_url=url)
            if url == job_list:
                return HttpResponse(
                    200,
                    b'{"jobs":[{"name":"read-only","lastBuild":{"number":3}},'
                    b'{"name":"allure","lastBuild":{"number":9}}]}',
                    {},
                    request_url=url,
                    final_url=url,
                )
            if url == read_only_job:
                return HttpResponse(
                    200,
                    b'{"number":3,"url":"http://qa.invalid:8080/job/read-only/3/","actions":[]}',
                    {},
                    request_url=url,
                    final_url=url,
                )
            if url == allure_job:
                return HttpResponse(
                    200,
                    b'{"number":9,"url":"http://qa.invalid:8080/job/allure/9/",'
                    b'"actions":[{"_class":"org.allurereport.jenkins.AllureReportBuildAction"}]}',
                    {},
                    request_url=url,
                    final_url=url,
                )
            pytest.fail(f"unexpected Jenkins request: {url}")

    monkeypatch.setattr(jenkins_actions, "_client", lambda _ctx: Client())
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8080,
        target=ScanTargetSpec(host="qa.invalid", scheme="http", explicit_port=8080),
        args=SimpleNamespace(enum_cve=True, timeout=2, show_jobs=False, show_builds=False),
        credential=SimpleNamespace(username="admin", password="verified-secret", source="provided"),
        lifecycle_state=JenkinsLifecycleState(HttpSessionPool(timeout=2)),
    )
    record = AuditRecord.from_mapping(
        {"host": ctx.host, "port": ctx.port, "is_jenkins": True, "api_endpoint": base, "provided_credentials_ok": True},
        module="jenkins",
    )

    result = collect_jenkins_cves(ctx, record)
    observations = result["cve_condition_observations"]
    assert observations["jenkins.allure_report_published"]["value"] is True
    assert observations["jenkins.item_read_permission"]["value"] is True
    assert "allure" in observations["jenkins.item_read_permission"]["scope"]
    assert "read-only" not in observations["jenkins.item_read_permission"]["scope"]
    assert calls[-2:] == [read_only_job, allure_job]
    ctx.lifecycle_state.close()


def test_jenkins_cve_collector_does_not_expand_an_empty_selected_build_scope(monkeypatch):
    from redposture_core.modules.jenkins import actions as jenkins_actions
    from redposture_core.modules.jenkins.actions import JenkinsLifecycleState

    calls = []

    class Client:
        def get(self, url, *, headers, timeout):
            calls.append(url)
            return HttpResponse(403, b"denied", {}, request_url=url, final_url=url)

    monkeypatch.setattr(jenkins_actions, "_client", lambda _ctx: Client())
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8080,
        target=ScanTargetSpec(host="qa.invalid", scheme="http", explicit_port=8080),
        args=SimpleNamespace(enum_cve=True, timeout=2, show_jobs=1, show_builds=1),
        credential=SimpleNamespace(username="admin", password="verified-secret", source="provided"),
        lifecycle_state=JenkinsLifecycleState(HttpSessionPool(timeout=2)),
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_jenkins": True,
            "api_endpoint": "http://qa.invalid:8080",
            "provided_credentials_ok": True,
            "jobs": [{"name": "selected"}],
            "builds": [],
        },
        module="jenkins",
    )
    result = collect_jenkins_cves(ctx, record)
    assert "jenkins.allure_report_published" not in result.get("cve_condition_observations", {})
    assert "jenkins.item_read_permission" not in result.get("cve_condition_observations", {})
    assert not any("/api/json?tree=jobs" in url or "/lastBuild" in url for url in calls)
    ctx.lifecycle_state.close()


def _keycloak_cve_context(monkeypatch, route_responses, *, server_admin: bool = True):
    from urllib.parse import urlsplit

    from redposture_core.modules.keycloak import actions as keycloak_actions

    calls = []

    class FakeClient:
        def get(self, url, *, headers, timeout):
            parsed = urlsplit(url)
            path = parsed.path + ("?" + parsed.query if parsed.query else "")
            calls.append((path, headers, timeout))
            response = route_responses.get(path)
            if response is None:
                return HttpResponse(404, b"{}", {"Content-Type": "application/json"})
            if isinstance(response, HttpResponse):
                return response
            return HttpResponse(200, json.dumps(response).encode(), {"Content-Type": "application/json"})

    monkeypatch.setattr(keycloak_actions, "_client", lambda _ctx: FakeClient())
    monkeypatch.setattr(keycloak_actions, "_previous_realms", lambda *_args: ["master"])
    monkeypatch.setattr(keycloak_actions, "_header_context", lambda _token: None)
    claims = {"iss": "https://qa.invalid/realms/master", "realm_access": {"roles": ["admin"] if server_admin else []}}
    token_payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    token = f"header.{token_payload}.signature"
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8080,
        target=ScanTargetSpec(host="qa.invalid", scheme="http", explicit_port=8080),
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(token=token, source="provided"),
        lifecycle_state=keycloak_actions.KeycloakLifecycleState(HttpSessionPool(timeout=2)),
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_keycloak": True,
            "auth_required": True,
            "api_endpoint": "http://qa.invalid:8080",
            "detected_realm": "master",
            "_cve_credentials_verified": True,
        },
        module="keycloak",
        service="keycloak",
    )
    return ctx, record, calls


def test_keycloak_cve_collector_requires_vulnerable_idp_and_allowed_confidential_client(monkeypatch):
    key = "-----BEGIN PUBLIC KEY-----secret-public-key-----END PUBLIC KEY-----"
    provider = {
        "alias": "dangerous-idp-alias",
        "providerId": "oidc",
        "enabled": True,
        "config": {
            "jwtAuthorizationGrantEnabled": "true",
            "useJwksUrl": "false",
            "publicKeySignatureVerifier": key,
        },
    }
    client = {
        "id": "internal-client-id-must-not-leak",
        "enabled": True,
        "publicClient": False,
        "attributes": {
            "oauth2.jwt.authorization.grant.enabled": "true",
            "oauth2.jwt.authorization.grant.idp": "dangerous-idp-alias",
        },
    }
    ctx, record, calls = _keycloak_cve_context(
        monkeypatch,
        {
            "/admin/realms/master/identity-provider/instances": [provider],
            "/admin/realms/master/clients?first=0&max=100": [client],
        },
    )

    result = collect_keycloak_cves(ctx, record)
    observations = result["cve_condition_observations"]
    assert observations["keycloak.jwt_authorization_grant_enabled"]["value"] is True
    serialized = json.dumps(result)
    assert key not in serialized
    assert "dangerous-idp-alias" not in serialized
    assert "internal-client-id-must-not-leak" not in serialized
    assert [call[0] for call in calls] == [
        "/admin/realms/master/identity-provider/instances",
        "/admin/realms/master/clients?first=0&max=100",
    ]
    assert all(call[1]["Authorization"] == f"Bearer {ctx.credential.token}" for call in calls)
    ctx.lifecycle_state.close()


def test_keycloak_cve_collector_distinguishes_saml_presence_and_disabled_state(monkeypatch):
    ctx, record, _calls = _keycloak_cve_context(
        monkeypatch,
        {
            "/admin/realms/master/identity-provider/instances": [
                {"alias": "enabled-saml", "providerId": "saml", "enabled": True, "config": {}},
                {"alias": "disabled-saml", "providerId": "saml", "enabled": False, "config": {}},
                {
                    "alias": "safe-oidc",
                    "providerId": "oidc",
                    "enabled": True,
                    "config": {"jwtAuthorizationGrantEnabled": "false", "useJwksUrl": "true"},
                },
            ],
        },
    )

    observations = collect_keycloak_cves(ctx, record)["cve_condition_observations"]
    assert observations["keycloak.saml_broker_configured"]["value"] is True
    assert observations["keycloak.saml_identity_provider_disabled"]["value"] is True
    assert observations["keycloak.jwt_authorization_grant_enabled"]["value"] is False
    ctx.lifecycle_state.close()


def test_keycloak_limited_realm_admin_does_not_turn_visible_absence_into_server_false(monkeypatch):
    ctx, record, _calls = _keycloak_cve_context(
        monkeypatch,
        {"/admin/realms/master/identity-provider/instances": []},
        server_admin=False,
    )

    result = collect_keycloak_cves(ctx, record)
    assert result.get("cve_condition_observations", {}) == {}
    ctx.lifecycle_state.close()


def test_keycloak_limited_realm_admin_keeps_observed_positive_configuration(monkeypatch):
    ctx, record, _calls = _keycloak_cve_context(
        monkeypatch,
        {
            "/admin/realms/master/identity-provider/instances": [
                {"alias": "visible-saml", "providerId": "saml", "enabled": False, "config": {}}
            ]
        },
        server_admin=False,
    )

    facts = collect_keycloak_cves(ctx, record)["cve_condition_observations"]
    assert facts["keycloak.saml_broker_configured"]["value"] is True
    assert facts["keycloak.saml_identity_provider_disabled"]["value"] is True
    ctx.lifecycle_state.close()


@pytest.mark.parametrize(
    ("provider_overrides", "expected_client_inventory"),
    [
        ({}, True),
        ({"enabled": False}, False),
        ({"config": {"jwtAuthorizationGrantEnabled": "false", "useJwksUrl": "false"}}, False),
        (
            {
                "config": {
                    "jwtAuthorizationGrantEnabled": "true",
                    "useJwksUrl": "true",
                    "publicKeySignatureVerifier": "public-key",
                }
            },
            False,
        ),
        (
            {
                "config": {
                    "jwtAuthorizationGrantEnabled": "true",
                    "useJwksUrl": "false",
                    "publicKeySignatureVerifier": "public-key",
                    "jwtAuthorizationGrantAssertionSignatureAlg": "RS256",
                }
            },
            False,
        ),
    ],
)
def test_keycloak_jwt_grant_safe_configuration_is_explicitly_not_applicable(
    monkeypatch, provider_overrides, expected_client_inventory
):
    provider = {
        "alias": "candidate-idp",
        "providerId": "oidc",
        "enabled": True,
        "config": {
            "jwtAuthorizationGrantEnabled": "true",
            "useJwksUrl": "false",
            "publicKeySignatureVerifier": "public-key",
        },
        **provider_overrides,
    }
    responses = {"/admin/realms/master/identity-provider/instances": [provider]}
    if expected_client_inventory:
        responses["/admin/realms/master/clients?first=0&max=100"] = []
    ctx, record, calls = _keycloak_cve_context(monkeypatch, responses)

    facts = collect_keycloak_cves(ctx, record)["cve_condition_observations"]
    assert facts["keycloak.jwt_authorization_grant_enabled"]["value"] is False
    assert any("/clients?" in call[0] for call in calls) is expected_client_inventory
    ctx.lifecycle_state.close()


def test_keycloak_jwt_grant_requires_confidential_client_and_matching_idp(monkeypatch):
    provider = {
        "alias": "candidate-idp",
        "providerId": "oidc",
        "enabled": True,
        "config": {
            "jwtAuthorizationGrantEnabled": "true",
            "useJwksUrl": "false",
            "publicKeySignatureVerifier": "public-key",
        },
    }
    client = {
        "id": "client-id",
        "enabled": True,
        "publicClient": True,
        "attributes": {
            "oauth2.jwt.authorization.grant.enabled": "true",
            "oauth2.jwt.authorization.grant.idp": "candidate-idp",
        },
    }
    ctx, record, _calls = _keycloak_cve_context(
        monkeypatch,
        {
            "/admin/realms/master/identity-provider/instances": [provider],
            "/admin/realms/master/clients?first=0&max=100": [client],
        },
    )

    facts = collect_keycloak_cves(ctx, record)["cve_condition_observations"]
    assert facts["keycloak.jwt_authorization_grant_enabled"]["value"] is False
    ctx.lifecycle_state.close()


@pytest.mark.parametrize(
    ("allowed_idps", "grant_enabled", "expected"),
    [
        ("other-idp##candidate-idp##another-idp", "true", True),
        ("other-idp##candidate-idp##another-idp", "TRUE", True),
        ("candidate-idp-extra##other-idp", "true", False),
        ("other-idp##prefix-candidate-idp", "true", False),
    ],
)
def test_keycloak_jwt_grant_matches_complete_multivalued_idp_aliases(
    monkeypatch, allowed_idps: str, grant_enabled: str, expected: bool
):
    provider = {
        "alias": "candidate-idp",
        "providerId": "oidc",
        "enabled": True,
        "config": {
            "jwtAuthorizationGrantEnabled": "true",
            "useJwksUrl": "false",
            "publicKeySignatureVerifier": "public-key",
        },
    }
    client = {
        "id": "client-id",
        "enabled": True,
        "publicClient": False,
        "attributes": {
            "oauth2.jwt.authorization.grant.enabled": grant_enabled,
            "oauth2.jwt.authorization.grant.idp": allowed_idps,
        },
    }
    ctx, record, _calls = _keycloak_cve_context(
        monkeypatch,
        {
            "/admin/realms/master/identity-provider/instances": [provider],
            "/admin/realms/master/clients?first=0&max=100": [client],
        },
    )

    facts = collect_keycloak_cves(ctx, record)["cve_condition_observations"]
    assert facts["keycloak.jwt_authorization_grant_enabled"]["value"] is expected
    ctx.lifecycle_state.close()


def test_keycloak_jwt_grant_keeps_malformed_enabled_attribute_unknown(monkeypatch):
    provider = {
        "alias": "candidate-idp",
        "providerId": "oidc",
        "enabled": True,
        "config": {
            "jwtAuthorizationGrantEnabled": "true",
            "useJwksUrl": "false",
            "publicKeySignatureVerifier": "public-key",
        },
    }
    client = {
        "id": "client-id",
        "enabled": True,
        "publicClient": False,
        "attributes": {
            "oauth2.jwt.authorization.grant.enabled": True,
            "oauth2.jwt.authorization.grant.idp": "candidate-idp",
        },
    }
    ctx, record, _calls = _keycloak_cve_context(
        monkeypatch,
        {
            "/admin/realms/master/identity-provider/instances": [provider],
            "/admin/realms/master/clients?first=0&max=100": [client],
        },
    )

    result = collect_keycloak_cves(ctx, record)
    assert "keycloak.jwt_authorization_grant_enabled" not in result.get("cve_condition_observations", {})
    ctx.lifecycle_state.close()


def test_keycloak_jwt_grant_paginates_and_stops_after_matching_confidential_client(monkeypatch):
    provider = {
        "alias": "candidate-idp",
        "providerId": "oidc",
        "enabled": True,
        "config": {
            "jwtAuthorizationGrantEnabled": "true",
            "useJwksUrl": "false",
            "publicKeySignatureVerifier": "public-key",
        },
    }
    filler_clients = [
        {"id": f"client-{index}", "enabled": True, "publicClient": True, "attributes": {}} for index in range(100)
    ]
    matching_client = {
        "id": "matching-client",
        "enabled": True,
        "publicClient": False,
        "attributes": {
            "oauth2.jwt.authorization.grant.enabled": "true",
            "oauth2.jwt.authorization.grant.idp": "candidate-idp",
        },
    }
    ctx, record, calls = _keycloak_cve_context(
        monkeypatch,
        {
            "/admin/realms/master/identity-provider/instances": [provider],
            "/admin/realms/master/clients?first=0&max=100": filler_clients,
            "/admin/realms/master/clients?first=100&max=100": [matching_client],
        },
    )

    facts = collect_keycloak_cves(ctx, record)["cve_condition_observations"]
    assert facts["keycloak.jwt_authorization_grant_enabled"]["value"] is True
    assert [call[0] for call in calls if "/clients?" in call[0]] == [
        "/admin/realms/master/clients?first=0&max=100",
        "/admin/realms/master/clients?first=100&max=100",
    ]
    ctx.lifecycle_state.close()


def test_keycloak_jwt_grant_denied_client_inventory_stays_unknown(monkeypatch):
    provider = {
        "alias": "candidate-idp",
        "providerId": "oidc",
        "enabled": True,
        "config": {
            "jwtAuthorizationGrantEnabled": "true",
            "useJwksUrl": "false",
            "publicKeySignatureVerifier": "public-key",
        },
    }
    ctx, record, _calls = _keycloak_cve_context(
        monkeypatch,
        {
            "/admin/realms/master/identity-provider/instances": [provider],
            "/admin/realms/master/clients?first=0&max=100": HttpResponse(
                403, b'{"error":"forbidden"}', {"Content-Type": "application/json"}
            ),
        },
    )

    result = collect_keycloak_cves(ctx, record)
    assert "keycloak.jwt_authorization_grant_enabled" not in result.get("cve_condition_observations", {})
    ctx.lifecycle_state.close()


@pytest.mark.parametrize(
    "response",
    [
        HttpResponse(403, b'{"error":"forbidden"}', {"Content-Type": "application/json"}),
        HttpResponse(200, b"not-json", {"Content-Type": "application/json"}),
        HttpResponse(200, b"[]", {"Content-Type": "application/json"}, truncated=True),
    ],
)
def test_keycloak_cve_collector_keeps_unreadable_inventory_unknown(monkeypatch, response):
    ctx, record, _calls = _keycloak_cve_context(
        monkeypatch,
        {"/admin/realms/master/identity-provider/instances": response},
    )

    assert collect_keycloak_cves(ctx, record) == {}
    ctx.lifecycle_state.close()


def test_keycloak_cve_collector_does_not_attribute_custom_auth_header(monkeypatch):
    from redposture_core.modules.keycloak import actions as keycloak_actions

    ctx, record, calls = _keycloak_cve_context(monkeypatch, {})
    monkeypatch.setattr(keycloak_actions, "_header_context", lambda _token: {"source": "custom_headers"})

    assert collect_keycloak_cves(ctx, record) == {}
    assert calls == []
    ctx.lifecycle_state.close()


@pytest.mark.parametrize(
    ("checks", "filtered", "expected"),
    [
        ({"web": {"Type": "http", "HTTP": "https://service.invalid/health", "DisableRedirects": False}}, False, True),
        (
            {
                "web": {
                    "Type": "http",
                    "Definition": {"HTTP": "https://service.invalid/health", "DisableRedirects": True},
                }
            },
            False,
            False,
        ),
        ({"tcp": {"Type": "tcp", "TCP": "service.invalid:443"}}, False, False),
        ({"web": {"Type": "http", "HTTP": "https://service.invalid/health"}}, False, None),
        ({"web": {"HTTP": "https://service.invalid/health", "DisableRedirects": False}}, True, None),
    ],
)
def test_consul_http_check_redirect_classifier_is_conservative(checks, filtered, expected):
    assert _consul_http_check_redirect_value(checks, filtered=filtered) is expected


def test_consul_cve_collector_reads_only_selected_local_check_metadata(monkeypatch):
    from redposture_core.modules.consul import actions as consul_actions

    calls = []

    def request(host, port, method, path, timeout, **options):
        calls.append((host, port, method, path, timeout, options))
        return (
            200,
            b'{"web":{"Type":"http","HTTP":"https://private.invalid/health",'
            b'"Header":{"Authorization":["do-not-retain"]},"DisableRedirects":false}}',
            {},
            None,
        )

    monkeypatch.setattr(consul_actions, "_http_request", request)
    ctx = SimpleNamespace(
        host="consul.qa.invalid",
        port=8500,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="operator", password="secret", token=None, source="provided"),
        lifecycle_state=consul_actions.ConsulLifecycleState(
            scheme="http", origin_scheme="http", host="consul.qa.invalid", port=8500
        ),
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_consul": True,
            "auth_valid": True,
            "auth_required": True,
        },
        module="consul",
        service="consul",
    )
    result = collect_consul_cves(ctx, record)
    observation = result["cve_condition_observations"]["consul.http_health_check_redirects_enabled"]
    assert observation["value"] is True
    assert observation["scope"] == "selected_local_agent"
    assert "private.invalid" not in json.dumps(result)
    assert "do-not-retain" not in json.dumps(result)
    assert calls[0][2:4] == ("GET", "/v1/agent/checks")
    assert calls[0][5]["headers"]["Authorization"].startswith("Basic ")


def test_consul_cve_collector_rejects_unverified_or_acl_filtered_inventory(monkeypatch):
    from redposture_core.modules.consul import actions as consul_actions

    calls = []
    monkeypatch.setattr(
        consul_actions,
        "_http_request",
        lambda *args, **kwargs: (
            calls.append((args, kwargs))
            or (
                200,
                b'{"web":{"Type":"http","DisableRedirects":false}}',
                {"x-consul-results-filtered-by-acls": "true"},
                None,
            )
        ),
    )
    ctx = SimpleNamespace(
        host="consul.qa.invalid",
        port=8500,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="operator", password="secret", token=None, source="provided"),
        lifecycle_state=consul_actions.ConsulLifecycleState(scheme="http", origin_scheme="http"),
    )
    unverified = AuditRecord.from_mapping(
        {"host": ctx.host, "port": ctx.port, "is_consul": True, "auth_valid": None, "auth_required": True},
        module="consul",
        service="consul",
    )
    assert collect_consul_cves(ctx, unverified) == {}
    assert calls == []
    verified = AuditRecord.from_mapping(
        {"host": ctx.host, "port": ctx.port, "is_consul": True, "auth_valid": True, "auth_required": True},
        module="consul",
        service="consul",
    )
    assert collect_consul_cves(ctx, verified) == {}


def test_harbor_cve_collector_keeps_only_typed_auth_settings(monkeypatch):
    from redposture_core import cve_collectors
    from redposture_core.modules.registry import actions as registry_actions

    raw = json.dumps(
        {
            "auth_mode": "db_auth",
            "self_registration": True,
            "oidc_client_secret": "sensitive-config-must-not-be-retained",
        }
    ).encode()
    calls = []
    monkeypatch.setattr(cve_collectors, "http_target_context", lambda *args, **kwargs: nullcontext())

    def request(host, port, method, path, timeout, **options):
        calls.append((host, port, method, path, timeout, options))
        return 200, raw, {}, None

    monkeypatch.setattr(registry_actions, "_http_request", request)
    ctx = SimpleNamespace(
        host="harbor.qa.invalid",
        port=443,
        target=None,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="admin", password="secret", token=None, source="provided"),
        lifecycle_state=registry_actions.RegistryLifecycleState(),
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_harbor": True,
            "is_registry": True,
            "status": "valid_credentials",
            "provided_credentials_ok": True,
        },
        module="harbor",
        service="harbor",
    )

    result = collect_harbor_cves(ctx, record)
    observations = result["cve_condition_observations"]
    assert observations["harbor.database_auth_backend"]["value"] is True
    assert observations["harbor.self_registration_enabled"]["value"] is True
    assert "sensitive-config-must-not-be-retained" not in json.dumps(result)
    assert calls[0][2:4] == ("GET", "/api/v2.0/configurations")
    assert calls[0][5]["headers"]["Authorization"].startswith("Basic ")


def _nexus_cve_context(monkeypatch, *, status=200, body=b"[]", headers=None, error=None, extra=None):
    from redposture_core import cve_collectors
    from redposture_core.modules.registry import actions as registry_actions

    calls = []
    monkeypatch.setattr(cve_collectors, "http_target_context", lambda *args, **kwargs: nullcontext())

    def request(host, port, method, path, timeout, **options):
        calls.append((host, port, method, path, timeout, options))
        return status, body, headers or {}, error

    monkeypatch.setattr(registry_actions, "_http_request", request)
    ctx = SimpleNamespace(
        host="nexus.qa.invalid",
        port=8081,
        target=None,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="admin", password="secret", token=None, source="provided"),
        lifecycle_state=registry_actions.RegistryLifecycleState(),
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_registry": True,
            "is_nexus": True,
            "provided_credentials_ok": True,
            "_cve_credentials_verified": True,
            **(extra or {}),
        },
        module="nexus",
        service="nexus",
    )
    return ctx, record, calls


@pytest.mark.parametrize("repository_format", ["swift", "terraform", "conda", "ConDa"])
def test_nexus_cve_collector_reports_only_affected_hosted_repository_presence(monkeypatch, repository_format):
    body = json.dumps(
        [
            {"name": "hidden-repository-name", "format": repository_format, "type": "hosted"},
            {"name": "other", "format": "maven2", "type": "hosted"},
        ]
    ).encode()
    ctx, record, calls = _nexus_cve_context(monkeypatch, body=body)

    result = collect_nexus_cves(ctx, record)

    fact = result["cve_condition_observations"]["nexus.affected_hosted_repository_present"]
    assert fact == {
        "value": True,
        "source": "GET /service/rest/v1/repositories (browse-visible repository catalogue)",
        "module": "nexus",
        "host": "nexus.qa.invalid",
        "port": 8081,
        "scope": "request_context_visible_repository_inventory",
    }
    assert result["cve_condition_observations"]["nexus_repository_read_permission"] == fact
    assert "hidden-repository-name" not in json.dumps(result)
    assert calls[0][2:4] == ("GET", "/service/rest/v1/repositories")
    assert calls[0][5]["response_size_cap"] == 2 * 1024 * 1024
    assert calls[0][5]["headers"]["Authorization"].startswith("Basic ")


@pytest.mark.parametrize(
    ("status", "body", "headers", "error"),
    [
        (403, b"[]", {}, None),
        (200, b"[]", {"x-redposture-truncated": "true"}, None),
        (200, b"not-json", {}, None),
        (200, b"{}", {}, None),
        (0, b"", {}, "timeout"),
    ],
)
def test_nexus_cve_collector_leaves_incomplete_inventory_unknown(monkeypatch, status, body, headers, error):
    ctx, record, calls = _nexus_cve_context(monkeypatch, status=status, body=body, headers=headers, error=error)

    assert collect_nexus_cves(ctx, record) == {}
    assert len(calls) == 1


@pytest.mark.parametrize(
    ("items", "expected"),
    [
        ([{"format": "maven2", "type": "hosted"}], False),
        ([{"format": "swift", "type": "proxy"}], False),
        ([{"format": "conda", "type": "group"}], False),
        ([{"format": "terraform", "type": "hosted"}], True),
        ([{"format": "terraform", "type": "hosted"}, None], True),
    ],
)
def test_nexus_cve_repository_condition_requires_exact_affected_format_and_hosted_type(monkeypatch, items, expected):
    ctx, record, _calls = _nexus_cve_context(monkeypatch, body=json.dumps(items).encode())

    result = collect_nexus_cves(ctx, record)

    fact = result.get("cve_condition_observations", {}).get("nexus.affected_hosted_repository_present")
    if expected:
        assert fact is not None and fact["value"] is True
    else:
        # The selected identity may have scoped repository visibility. An
        # empty/mismatched list therefore never proves global absence.
        assert fact is None


@pytest.mark.parametrize(
    ("verified", "anonymous", "custom_header", "should_request"),
    [
        (False, False, False, False),
        (True, False, False, True),
        (False, True, False, True),
        (True, False, True, False),
    ],
)
def test_nexus_cve_collector_requires_verified_or_confirmed_anonymous_context(
    monkeypatch, verified, anonymous, custom_header, should_request
):
    from redposture_core.http_headers import custom_http_headers

    ctx, record, calls = _nexus_cve_context(
        monkeypatch,
        body=b'[{"format":"swift","type":"hosted"}]',
        extra={
            "_cve_credentials_verified": verified,
            "provided_credentials_ok": verified,
            "auth_required": False if anonymous else True,
        },
    )
    if anonymous:
        ctx.credential = SimpleNamespace(username=None, password=None, token=None, source="anonymous")

    def run():
        return collect_nexus_cves(ctx, record)

    if custom_header:
        with custom_http_headers((("Authorization", "Basic Y3VzdG9tOmNvbnRleHQ="),)):
            result = run()
    else:
        result = run()

    assert bool(calls) is should_request
    facts = result.get("cve_condition_observations", {})
    assert ("nexus.affected_hosted_repository_present" in facts) is should_request
    assert ("nexus_repository_read_permission" in facts) is should_request


@pytest.mark.parametrize(
    ("verified", "status", "body", "expected"),
    [
        (False, 200, b'{"auth_mode":"db_auth","self_registration":true}', {}),
        (True, 403, b"", {}),
        (True, 200, b'{"auth_mode":"unknown","self_registration":"true"}', {}),
    ],
)
def test_harbor_cve_collector_requires_verified_identity_and_known_fields(
    monkeypatch, verified, status, body, expected
):
    from redposture_core import cve_collectors
    from redposture_core.modules.registry import actions as registry_actions

    monkeypatch.setattr(cve_collectors, "http_target_context", lambda *args, **kwargs: nullcontext())
    monkeypatch.setattr(
        registry_actions,
        "_http_request",
        lambda *_args, **_kwargs: (status, body, {}, None),
    )
    ctx = SimpleNamespace(
        host="harbor.qa.invalid",
        port=5000,
        target=None,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="user", password="pass", token=None, source="provided"),
        lifecycle_state=registry_actions.RegistryLifecycleState(),
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_harbor": True,
            "is_registry": True,
            "status": "valid_credentials" if verified else "unknown_auth",
            "provided_credentials_ok": verified,
        },
        module="harbor",
        service="harbor",
    )
    assert collect_harbor_cves(ctx, record).get("cve_condition_observations", {}) == expected


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (
            "clientPort=2181\nserverId=1\nserver.1=node1:2888:3888:participant;2181\nquorum.auth.enableSasl=true\n",
            {"zookeeper.quorum_configuration_present": True, "zookeeper.quorum_sasl_enabled": True},
        ),
        (
            "clientPort=2181\nquorum.auth.enableSasl=true\nquorum.auth.enableSasl=false\n",
            {},
        ),
        (
            "clientPort=2181\nstandaloneEnabled=true\nquorum.auth.enableSasl=false\n",
            {"zookeeper.quorum_configuration_present": False, "zookeeper.quorum_sasl_enabled": False},
        ),
        (
            "clientPort=2181\nserver.1=node1:2888:3888:participant;2181\n",
            {"zookeeper.quorum_configuration_present": True},
        ),
        ("clientPort=2181\n", {}),
    ],
)
def test_zookeeper_cve_collector_reports_only_explicit_conf_settings(monkeypatch, response, expected):
    from redposture_core.clients import zookeeper as zk_client
    from redposture_core.clients.zookeeper import ZkFourLetterResult, ZkTransportConfig

    calls = []

    def query(host, port, timeout, command, **options):
        calls.append((host, port, timeout, command, options))
        return ZkFourLetterResult(command=command, response=response)

    monkeypatch.setattr(zk_client, "query_four_letter_word", query)
    config = ZkTransportConfig(mode="tls", insecure=True)
    ctx = SimpleNamespace(
        host="zk.qa.invalid",
        port=2281,
        args=SimpleNamespace(enum_cve=True, timeout=3),
        lifecycle_state=SimpleNamespace(zookeeper_state=SimpleNamespace(selected_transport_config=config)),
    )
    record = AuditRecord.from_mapping(
        {"host": ctx.host, "port": ctx.port, "is_zookeeper": True, "is_keeper": False, "transport": "tls"},
        module="zookeeper",
    )

    result = collect_zookeeper_cves(ctx, record)
    facts = result.get("cve_condition_observations", {})
    assert {key: item["value"] for key, item in facts.items()} == expected
    assert all(item["host"] == ctx.host and item["scope"] == "selected_server" for item in facts.values())
    assert "node1" not in str(result)
    assert calls == [(ctx.host, ctx.port, 3.0, "conf", {"transport": "tls", "config": config})]


@pytest.mark.parametrize(
    ("record_values", "enum_cve"),
    [
        ({"is_zookeeper": True, "is_keeper": None, "transport": "tls"}, True),
        ({"is_zookeeper": True, "is_keeper": True, "transport": "tls"}, True),
        ({"is_zookeeper": True, "is_keeper": False, "transport": "tls"}, False),
    ],
)
def test_zookeeper_cve_collector_gates_unknown_products_keeper_and_disabled_enum(monkeypatch, record_values, enum_cve):
    from redposture_core.clients import zookeeper as zk_client
    from redposture_core.clients.zookeeper import ZkTransportConfig

    calls = []
    monkeypatch.setattr(zk_client, "query_four_letter_word", lambda *args, **kwargs: calls.append(args))
    ctx = SimpleNamespace(
        host="zk.qa.invalid",
        port=2181,
        args=SimpleNamespace(enum_cve=enum_cve, timeout=3),
        lifecycle_state=SimpleNamespace(
            zookeeper_state=SimpleNamespace(selected_transport_config=ZkTransportConfig(mode="plaintext"))
        ),
    )
    record = AuditRecord.from_mapping({"host": ctx.host, "port": ctx.port, **record_values}, module="zookeeper")

    assert collect_zookeeper_cves(ctx, record) == {}
    assert calls == []


def test_zookeeper_cve_collector_leaves_missing_or_failed_conf_unknown(monkeypatch):
    from redposture_core.clients import zookeeper as zk_client
    from redposture_core.clients.zookeeper import ZkFourLetterResult, ZkTransportConfig

    monkeypatch.setattr(
        zk_client,
        "query_four_letter_word",
        lambda *args, **kwargs: ZkFourLetterResult(command="conf", error="not in whitelist"),
    )
    ctx = SimpleNamespace(
        host="zk.qa.invalid",
        port=2181,
        args=SimpleNamespace(enum_cve=True, timeout=3),
        lifecycle_state=SimpleNamespace(
            zookeeper_state=SimpleNamespace(selected_transport_config=ZkTransportConfig(mode="plaintext"))
        ),
    )
    record = AuditRecord.from_mapping(
        {"host": ctx.host, "port": ctx.port, "is_zookeeper": True, "is_keeper": False, "transport": "plaintext"},
        module="zookeeper",
    )

    assert collect_zookeeper_cves(ctx, record) == {}


@pytest.mark.parametrize(
    ("is_rabbitmq", "detection_status", "enum_cve", "expected"),
    [
        (True, "confirmed", True, True),
        (True, "probable", True, None),
        (False, "not_service", True, None),
        (True, "confirmed", False, None),
    ],
)
def test_rabbitmq_management_plugin_cve_fact_requires_confirmed_detection(
    is_rabbitmq, detection_status, enum_cve, expected
):
    ctx = SimpleNamespace(host="qa.invalid", port=15672, args=SimpleNamespace(enum_cve=enum_cve))
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 15672, "is_rabbitmq": is_rabbitmq, "detection_status": detection_status},
        module="rabbitmq",
    )
    result = collect_rabbitmq_cves(ctx, record)
    if expected is None:
        assert result == {}
    else:
        assert result["cve_condition_observations"]["rabbitmq.management_plugin_enabled"]["value"] is expected


@pytest.mark.parametrize(
    ("nodes", "outcome", "expected_mqtt", "expected_extensions"),
    [
        (
            [{"name": "rabbit@one", "running": True, "enabled_plugins": ["rabbitmq_mqtt"]}],
            "ok",
            True,
            False,
        ),
        ([{"name": "rabbit@one", "running": True, "enabled_plugins": []}], "ok", False, False),
        (
            [
                {"name": "rabbit@one", "running": True, "enabled_plugins": []},
                {"name": "rabbit@two", "running": True, "enabled_plugins": ["rabbitmq_mqtt"]},
            ],
            "ok",
            True,
            False,
        ),
        (
            [{"name": "rabbit@one", "running": True, "enabled_plugins": ["rabbitmq_stream_management"]}],
            "ok",
            False,
            True,
        ),
        (
            [{"name": "rabbit@one", "running": True, "enabled_plugins": ["rabbitmq_management"]}],
            "ok",
            False,
            False,
        ),
        ([{"name": "rabbit@one", "running": True}], "ok", None, None),
        ([{"name": "rabbit@one", "running": False, "enabled_plugins": []}], "ok", None, None),
        ([], "ok", None, None),
        (None, "denied", None, None),
    ],
)
def test_rabbitmq_plugin_facts_require_complete_typed_nodes_evidence(
    monkeypatch, nodes, outcome, expected_mqtt, expected_extensions
):
    from redposture_core.modules.rabbitmq import actions

    class Client:
        def get(self, path):
            if path == "/api/nodes":
                return SimpleNamespace(outcome=outcome, data=nodes)
            assert path == "/api/overview"
            return SimpleNamespace(outcome="ok", data={})

    args = SimpleNamespace(enum_cve=True, timeout=1, retries=0)
    ctx = SimpleNamespace(host="qa.invalid", port=15672, args=args, credential=None, target=None)
    state = actions.RabbitMQLifecycleState(ctx)
    monkeypatch.setattr(state, "client", lambda _credential=None: Client())
    ctx.lifecycle_state = state
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 15672,
            "is_rabbitmq": True,
            "auth_required": False,
            "detection_status": "confirmed",
        },
        module="rabbitmq",
    )
    try:
        result = collect_rabbitmq_cves(ctx, record)
    finally:
        state.close()

    observations = result["cve_condition_observations"]
    for condition, expected in (
        ("rabbitmq.mqtt_plugin_enabled", expected_mqtt),
        ("rabbitmq.multiple_management_extensions_enabled", expected_extensions),
    ):
        observation = observations.get(condition)
        if expected is None:
            assert observation is None
        else:
            assert observation["value"] is expected
            assert observation["source"] == "GET /api/nodes[].enabled_plugins"


def test_rabbitmq_mqtt_plugin_fact_does_not_query_for_unverified_credentials(monkeypatch):
    from redposture_core.modules.rabbitmq import actions

    ctx = SimpleNamespace(
        host="qa.invalid",
        port=15672,
        args=SimpleNamespace(enum_cve=True, timeout=1, retries=0),
        credential=SimpleNamespace(source="explicit", username="u", password="p"),
        target=None,
    )
    state = actions.RabbitMQLifecycleState(ctx)
    monkeypatch.setattr(state, "client", lambda *_args, **_kwargs: pytest.fail("unexpected node inventory request"))
    ctx.lifecycle_state = state
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 15672, "is_rabbitmq": True, "auth_required": True},
        module="rabbitmq",
    )
    try:
        assert "rabbitmq.mqtt_plugin_enabled" not in collect_rabbitmq_cves(ctx, record).get(
            "cve_condition_observations", {}
        )
    finally:
        state.close()


def test_rabbitmq_plugin_facts_do_not_use_custom_auth_header_as_selected_identity(monkeypatch):
    from redposture_core.modules.rabbitmq import actions

    ctx = SimpleNamespace(
        host="qa.invalid",
        port=15672,
        args=SimpleNamespace(enum_cve=True, timeout=1, retries=0),
        credential=None,
        target=None,
    )
    state = actions.RabbitMQLifecycleState(ctx)
    monkeypatch.setattr(state, "client", lambda *_args, **_kwargs: pytest.fail("unexpected node inventory request"))
    monkeypatch.setattr(actions, "_header_context", lambda _credential=None: {"source": "custom_headers"})
    ctx.lifecycle_state = state
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 15672,
            "is_rabbitmq": True,
            "auth_required": False,
            "detection_status": "confirmed",
        },
        module="rabbitmq",
    )
    try:
        observations = collect_rabbitmq_cves(ctx, record)["cve_condition_observations"]
        assert "rabbitmq.management_plugin_enabled" in observations
        assert "rabbitmq.mqtt_plugin_enabled" not in observations
        assert "rabbitmq.multiple_management_extensions_enabled" not in observations
    finally:
        state.close()


@pytest.mark.parametrize(
    ("listeners", "expected"),
    [
        ([{"ip_address": "127.0.0.1"}], True),
        ([{"ip_address": "::1"}], True),
        ([{"ip_address": "0.0.0.0"}], False),
        ([{"ip_address": "127.0.0.1"}, {}], True),
        ([{"ip_address": "0.0.0.0"}, {}], None),
        ([], False),
        (None, None),
    ],
)
def test_rabbitmq_loopback_listener_fact_requires_typed_overview_inventory(monkeypatch, listeners, expected):
    from redposture_core.modules.rabbitmq import actions

    class Client:
        def get(self, path):
            if path == "/api/nodes":
                return SimpleNamespace(outcome="ok", data=[])
            assert path == "/api/overview"
            data = {} if listeners is None else {"listeners": listeners}
            return SimpleNamespace(outcome="ok", data=data)

    ctx = SimpleNamespace(
        host="qa.invalid",
        port=15672,
        args=SimpleNamespace(enum_cve=True, timeout=1, retries=0),
        credential=None,
        target=None,
    )
    state = actions.RabbitMQLifecycleState(ctx)
    monkeypatch.setattr(state, "client", lambda _credential=None: Client())
    ctx.lifecycle_state = state
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 15672, "is_rabbitmq": True, "auth_required": False},
        module="rabbitmq",
    )
    try:
        observations = collect_rabbitmq_cves(ctx, record).get("cve_condition_observations", {})
    finally:
        state.close()

    observation = observations.get("rabbitmq.loopback_bound_backend")
    if expected is None:
        assert observation is None
    else:
        assert observation["value"] is expected
        assert observation["source"] == "GET /api/overview.listeners[].ip_address"


@pytest.mark.parametrize(
    ("protocol", "is_clickhouse", "enabled", "expected"),
    [
        ("native", True, True, True),
        ("http", True, True, None),
        ("native", False, True, None),
        ("native", True, False, None),
    ],
)
def test_clickhouse_native_cve_fact_requires_positive_native_handshake(protocol, is_clickhouse, enabled, expected):
    ctx = SimpleNamespace(host="qa.invalid", port=9000, args=SimpleNamespace(enum_cve=enabled))
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 9000, "is_clickhouse": is_clickhouse, "protocol": protocol},
        module="clickhouse",
    )
    result = collect_clickhouse_cves(ctx, record)
    if expected is None:
        assert result == {}
    else:
        observation = result["cve_condition_observations"]["clickhouse.native_interface_enabled"]
        assert observation["value"] is expected
        assert observation["scope"] == "selected_endpoint"


def _vault_cve_context(monkeypatch, replies, *, version="1.17.5", enterprise=False):
    from redposture_core.clients.scoped_http import HttpLifecycleState
    from redposture_core.modules.vault import actions as vault_actions

    pool = HttpSessionPool(timeout=1, insecure=False)
    state = HttpLifecycleState(pool)
    calls = []
    remaining = iter(replies)

    def request(_client, base, path, *, token=None, method="GET", timeout=None):
        assert method == "GET"
        assert token == "verified-token"
        assert timeout is not None and 0 < timeout <= 1
        calls.append((base, path, method))
        status, payload = next(remaining)
        return HttpResponse(status, json.dumps(payload).encode(), {"content-type": "application/json"})

    monkeypatch.setattr(vault_actions, "_request", request)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8200,
        args=SimpleNamespace(enum_cve=True, timeout=1),
        credential=SimpleNamespace(token="verified-token", source="provided"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=8200, scheme="https"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 8200,
            "is_vault": True,
            "initialized": True,
            "sealed": False,
            "status": "valid_credentials",
            "api_endpoint": "https://qa.invalid:8200",
            "version": version,
            "enterprise": enterprise,
        },
        module="vault",
    )
    return ctx, record, calls, state


@pytest.mark.parametrize(
    ("version", "enterprise", "role", "expected"),
    [
        ("1.17.5", False, {"key_type": "ca", "default_user": ""}, True),
        ("1.17.5", False, {"key_type": "ca", "default_user": "", "allow_empty_principals": False}, False),
        ("1.17.5", False, {"key_type": "ca", "default_user": "", "allow_empty_principals": True}, True),
        ("1.17.6", False, {"key_type": "ca", "default_user": ""}, False),
        ("1.17.5", False, {"key_type": "ca", "default_user": "svc"}, False),
        ("1.17.5", False, {"key_type": "otp", "default_user": ""}, False),
    ],
)
def test_vault_cve_collector_reads_mounts_and_roles_without_mutation(monkeypatch, version, enterprise, role, expected):
    replies = [
        (200, {"data": {"ssh/": {"type": "ssh"}}}),
        (200, {"data": {"keys": ["role-a"]}}),
        (200, {"data": role}),
    ]
    ctx, record, calls, state = _vault_cve_context(monkeypatch, replies, version=version, enterprise=enterprise)
    try:
        result = collect_vault_cves(ctx, record)
        observations = result["cve_condition_observations"]
        assert observations["vault.ssh_secrets_engine_enabled"]["value"] is True
        assert observations["vault.valid_principals_unrestricted"]["value"] is expected
        assert [call[1] for call in calls] == [
            "/v1/sys/mounts",
            "/v1/ssh/roles?list=true",
            "/v1/ssh/roles/role-a",
        ]
        assert all(call[2] == "GET" for call in calls)
    finally:
        state.close()


def test_vault_cve_collector_keeps_incomplete_role_catalog_unknown(monkeypatch):
    ctx, record, calls, state = _vault_cve_context(
        monkeypatch,
        [
            (200, {"data": {"ssh/": {"type": "ssh"}}}),
            (403, {"errors": ["permission denied"]}),
        ],
    )
    try:
        result = collect_vault_cves(ctx, record)
        observations = result["cve_condition_observations"]
        assert observations["vault.ssh_secrets_engine_enabled"]["value"] is True
        assert "vault.valid_principals_unrestricted" not in observations
    finally:
        state.close()


def test_vault_cve_collector_uses_list_metadata_when_ca_role_omits_default_fields(monkeypatch):
    ctx, record, calls, state = _vault_cve_context(
        monkeypatch,
        [
            (200, {"data": {"ssh/": {"type": "ssh"}}}),
            (200, {"data": {"keys": ["role-a"], "key_info": {"role-a": {"key_type": "ca"}}}}),
            (200, {"data": {"allow_empty_principals": True, "allow_user_certificates": True}}),
        ],
    )
    try:
        result = collect_vault_cves(ctx, record)
        observations = result["cve_condition_observations"]
        assert observations["vault.valid_principals_unrestricted"]["value"] is True
        assert calls[-1][1] == "/v1/ssh/roles/role-a"
    finally:
        state.close()


def test_vault_cve_collector_proves_no_ssh_engine_only_from_complete_catalog(monkeypatch):
    ctx, record, calls, state = _vault_cve_context(monkeypatch, [(200, {"data": {"secret/": {"type": "kv"}}})])
    try:
        result = collect_vault_cves(ctx, record)
        observations = result["cve_condition_observations"]
        assert observations["vault.ssh_secrets_engine_enabled"]["value"] is False
        assert observations["vault.valid_principals_unrestricted"]["value"] is False
        assert len(calls) == 1
    finally:
        state.close()


def test_vault_cve_collector_does_not_read_without_verified_access(monkeypatch):
    from redposture_core.clients.scoped_http import HttpLifecycleState

    pool = HttpSessionPool(timeout=1, insecure=False)
    state = HttpLifecycleState(pool)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8200,
        args=SimpleNamespace(enum_cve=True, timeout=1),
        credential=SimpleNamespace(token="unverified-token", source="provided"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=8200, scheme="https"),
    )
    record = AuditRecord.from_mapping(
        {
            "is_vault": True,
            "initialized": True,
            "sealed": False,
            "auth_required": True,
            "api_endpoint": "https://qa.invalid:8200",
        },
        module="vault",
    )
    monkeypatch.setattr(
        "redposture_core.modules.vault.actions._request",
        lambda *_args, **_kwargs: pytest.fail("unverified token must not be used for CVE inventory"),
    )
    try:
        assert collect_vault_cves(ctx, record) == {}
    finally:
        state.close()


@pytest.mark.parametrize(
    ("version", "enterprise", "expected"),
    [
        ("1.7.6", False, False),
        ("1.7.7", False, True),
        ("1.17.5", False, True),
        ("1.17.6", False, False),
        ("1.15.14+ent", True, True),
        ("1.15.15+ent", True, False),
        ("1.16.9+ent", True, True),
        ("1.16.10+ent", True, False),
        ("1.17.5+ent", True, True),
        ("1.17.6+ent", True, False),
        ("1.17.5+ent", None, None),
        ("unknown", True, None),
    ],
)
def test_vault_empty_principal_default_tracks_published_ce_and_ee_fixes(version, enterprise, expected):
    assert _vault_empty_principals_default_is_permissive(version, enterprise) is expected


def test_vault_cve_collector_does_not_attribute_custom_auth_headers(monkeypatch):
    ctx, record, calls, state = _vault_cve_context(monkeypatch, [])
    payload = record.to_dict()
    payload["http_auth_context"] = {"source": "custom_headers"}
    record = AuditRecord.from_mapping(payload, module="vault")
    try:
        assert collect_vault_cves(ctx, record) == {}
        assert calls == []
    finally:
        state.close()


@pytest.mark.parametrize(
    ("transport_mode", "status", "expected"),
    [("tls", "open_no_auth", True), ("plaintext", "open_no_auth", None), ("tls", "detected", None)],
)
def test_valkey_tls_cve_fact_requires_confirmed_tls_transport(transport_mode, status, expected):
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=6379,
        args=SimpleNamespace(enum_cve=True, timeout=1),
        lifecycle_state=None,
        credential=SimpleNamespace(username=None, password=None, token=None),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 6379,
            "is_redis": True,
            "implementation": "valkey",
            "transport_mode": transport_mode,
            "status": status,
        },
        module="redis",
    )
    result = collect_redis_cves(ctx, record)
    if expected is None:
        assert "valkey.tls_enabled" not in result.get("cve_condition_observations", {})
    else:
        assert result["cve_condition_observations"]["valkey.tls_enabled"]["value"] is expected


@pytest.mark.parametrize("enabled", [True, False])
def test_etcd_cve_collector_reuses_detected_v3_auth_evidence(enabled):
    from redposture_core.modules.etcd import actions as etcd_actions

    state = etcd_actions._EtcdHttpLifecycle(pool=HttpSessionPool(timeout=2), auth_status_enabled=enabled)
    ctx = SimpleNamespace(host="qa.invalid", port=2379, args=SimpleNamespace(enum_cve=True), lifecycle_state=state)
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 2379, "is_etcd": True, "api_auth_required": {"v3": enabled}},
        module="etcd",
    )

    try:
        result = collect_etcd_cves(ctx, record)
    finally:
        state.close()

    observation = result["cve_condition_observations"]["etcd.authentication_enabled"]
    assert observation["value"] is enabled
    assert observation["source"] == "POST /v3/auth/status typed enabled field"
    assert observation["scope"] == "v3_api"


@pytest.mark.parametrize(
    "payload",
    [
        {"is_etcd": False, "api_auth_required": {"v3": True}},
        {"is_etcd": True, "api_auth_required": {"v2": True, "v3": None}},
        {"is_etcd": True, "api_auth_required": "invalid"},
    ],
)
def test_etcd_cve_collector_keeps_unconfirmed_auth_state_unknown(payload):
    from redposture_core.modules.etcd import actions as etcd_actions

    state = etcd_actions._EtcdHttpLifecycle(pool=HttpSessionPool(timeout=2))
    ctx = SimpleNamespace(host="qa.invalid", port=2379, args=SimpleNamespace(enum_cve=True), lifecycle_state=state)
    record = AuditRecord.from_mapping(payload, module="etcd")
    try:
        assert collect_etcd_cves(ctx, record) == {}
    finally:
        state.close()


def test_qdrant_cve_collector_uses_only_read_only_logger_get(monkeypatch):
    state = qdrant_actions.QdrantLifecycleState(
        http=HttpSessionPool(timeout=2), scheme="https", host="qa.invalid", port=6334
    )
    calls = []

    def request(host, port, method, path, timeout, **options):
        calls.append((host, port, method, path, timeout, options))
        return 200, {"log_level": "INFO", "on_disk": {"enabled": False}}, None

    monkeypatch.setattr(qdrant_actions, "_http_json_request", request)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=6334,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username=None, password=None, token="selected-key"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=6334, scheme="https", path="/qdrant/"),
    )
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 6334, "is_qdrant": True, "_cve_credentials_verified": True},
        module="qdrant",
    )

    try:
        result = collect_qdrant_cves(ctx, record)
    finally:
        state.close()

    assert calls == [
        (
            "qa.invalid",
            6334,
            "GET",
            "/logger",
            2,
            {"headers": {"api-key": "selected-key"}, "response_size_cap": 64 * 1024},
        )
    ]
    observation = result["cve_condition_observations"]["qdrant.logger_endpoint_available"]
    assert observation["value"] is True
    assert observation["source"] == "GET /logger"
    assert observation["scope"] == "selected_endpoint_and_identity"


@pytest.mark.parametrize(
    ("verified", "status", "body", "expected"),
    [
        (False, 200, {"log_level": "INFO"}, False),
        (True, 403, {"status": {"error": "Forbidden"}}, False),
        (True, 200, {"message": "reverse proxy default"}, False),
    ],
)
def test_qdrant_cve_collector_requires_verified_access_and_typed_logger_response(
    monkeypatch, verified, status, body, expected
):
    state = qdrant_actions.QdrantLifecycleState(
        http=HttpSessionPool(timeout=2), scheme="http", host="qa.invalid", port=6333
    )
    calls = []
    monkeypatch.setattr(
        qdrant_actions,
        "_http_json_request",
        lambda *_args, **_kwargs: (calls.append("GET /logger") or status, body, None),
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=6333,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username=None, password=None, token="candidate"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=6333, scheme="http"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 6333,
            "is_qdrant": True,
            "_cve_credentials_verified": verified,
        },
        module="qdrant",
    )
    try:
        result = collect_qdrant_cves(ctx, record)
    finally:
        state.close()

    observations = result.get("cve_condition_observations", {})
    assert ("qdrant.logger_endpoint_available" in observations) is expected
    assert calls == (["GET /logger"] if verified else [])


def test_qdrant_anonymous_open_endpoint_can_be_read_without_credentials(monkeypatch):
    state = qdrant_actions.QdrantLifecycleState(
        http=HttpSessionPool(timeout=2), scheme="http", host="qa.invalid", port=6333
    )
    calls = []
    monkeypatch.setattr(
        qdrant_actions,
        "_http_json_request",
        lambda *_args, **options: (calls.append(options) or 200, {"log_level": "INFO"}, None),
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=6333,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username=None, password=None, token=None),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=6333, scheme="http"),
    )
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 6333, "is_qdrant": True, "auth_required": False},
        module="qdrant",
    )
    try:
        result = collect_qdrant_cves(ctx, record)
    finally:
        state.close()
    assert result["cve_condition_observations"]["qdrant.logger_endpoint_available"]["value"] is True
    assert calls == [{"headers": None, "response_size_cap": 64 * 1024}]


def test_gitlab_cve_collector_reads_only_typed_admin_settings(monkeypatch):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    state = gitlab_actions.GitLabLifecycleState(
        token_valid=True,
        http=HttpSessionPool(timeout=2),
        scheme="https",
        host="qa.invalid",
        port=443,
    )
    calls = []

    def request(host, port, method, path, timeout, **options):
        calls.append((host, port, method, path, timeout, options))
        return (
            200,
            b'{"allow_local_requests_from_web_hooks_and_services":true,"duo_agent_platform_enabled":true,"import_sources":["git","github"],"mirror_available":true,"terms":"do not retain"}',
            {},
            None,
        )

    monkeypatch.setattr(gitlab_actions, "_http_request", request)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username=None, password=None, token="verified-token", source="provided"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=443, scheme="https", path="/gitlab/"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 443,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )

    try:
        result = collect_gitlab_cves(ctx, record)
    finally:
        state.close()

    facts = result["cve_condition_observations"]
    assert facts["gitlab.webhook_internal_requests_enabled"]["value"] is True
    assert facts["gitlab.project_import_enabled"]["value"] is True
    assert facts["gitlab.project_maintainers_can_configure_mirroring"]["value"] is True
    assert facts["gitlab.project_maintainers_can_configure_mirroring"]["source"] == (
        "/api/v4/application/settings.mirror_available"
    )
    assert facts["gitlab.duo_agent_platform_enabled"]["value"] is True
    assert facts["gitlab.duo_agent_platform_enabled"]["source"] == (
        "/api/v4/application/settings.duo_agent_platform_enabled"
    )
    assert facts["gitlab.webhook_internal_requests_enabled"]["scope"] == "instance_application_settings"
    assert "terms" not in str(result)
    assert calls[0][2:4] == ("GET", "/api/v4/application/settings")
    assert calls[0][5]["headers"] == {"PRIVATE-TOKEN": "verified-token"}
    assert calls[0][5]["response_size_cap"] == 512 * 1024


@pytest.mark.parametrize(
    "license_status,license_body,license_error,expected",
    [
        (200, b'{"plan":"premium","expired":false,"licensee":{"Email":"private@example.invalid"}}', None, True),
        (200, b'{"plan":"ultimate","expired":false}', None, True),
        (200, b'{"plan":"free","expired":false}', None, False),
        (200, b'{"plan":"premium","expired":true}', None, None),
        (200, b'{"plan":["premium"],"expired":false}', None, None),
        (403, b'{"message":"forbidden"}', None, None),
        (200, b"{not-json", None, None),
    ],
)
def test_gitlab_cve_collector_uses_only_typed_active_license_plan(
    monkeypatch, license_status, license_body, license_error, expected
):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    state = gitlab_actions.GitLabLifecycleState(
        token_valid=True, http=HttpSessionPool(timeout=2), scheme="https", host="qa.invalid", port=443
    )
    calls = []

    def request(host, port, method, path, timeout, **options):
        assert gitlab_actions._THREAD_LOCAL_HTTP.state is state
        calls.append((method, path, options))
        if path == "/api/v4/application/settings":
            return 200, b'{"import_sources":[]}', {}, None
        return license_status, license_body, {}, license_error

    monkeypatch.setattr(gitlab_actions, "_http_request", request)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username=None, password=None, token="verified-token", source="provided"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=443, scheme="https"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 443,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    try:
        result = collect_gitlab_cves(ctx, record)
    finally:
        state.close()

    fact = result.get("cve_condition_observations", {}).get("gitlab.premium_subscription")
    assert (fact["value"] if fact else None) is expected
    assert len(calls) == 2
    assert calls[1][0:2] == ("GET", "/api/v4/license")
    assert calls[1][2]["response_size_cap"] == 128 * 1024
    assert "private@example.invalid" not in json.dumps(result)


def test_gitlab_cve_collector_does_not_read_admin_settings_without_verified_identity(monkeypatch):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    monkeypatch.setattr(
        gitlab_actions,
        "_http_request",
        lambda *_args, **_kwargs: pytest.fail("unverified application-settings request"),
    )
    state = gitlab_actions.GitLabLifecycleState(http=HttpSessionPool(timeout=2), scheme="https")
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="admin", password="wrong", token=None, source="provided"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=443, scheme="https"),
    )
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 443, "is_gitlab": True, "gitlab_surface": "web", "auth_required": False},
        module="gitlab",
    )
    try:
        assert collect_gitlab_cves(ctx, record) == {}
    finally:
        state.close()


def test_gitlab_cve_collector_does_not_attribute_custom_header_settings(monkeypatch):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    monkeypatch.setattr(
        gitlab_actions,
        "_gitlab_custom_auth_context",
        lambda _token=None: {"source": "custom_headers"},
    )
    monkeypatch.setattr(
        gitlab_actions,
        "_http_request",
        lambda *_args, **_kwargs: pytest.fail("custom-header settings request must not be attributed"),
    )
    state = gitlab_actions.GitLabLifecycleState(
        http=HttpSessionPool(timeout=2), scheme="https", host="qa.invalid", port=443
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username=None, password=None, token="some-token", source="provided"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=443, scheme="https"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 443,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    try:
        assert collect_gitlab_cves(ctx, record) == {}
    finally:
        state.close()


def test_gitlab_cve_collector_reports_explicit_webhook_deny_but_keeps_empty_import_scope_unknown(monkeypatch):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    state = gitlab_actions.GitLabLifecycleState(
        token_valid=True, http=HttpSessionPool(timeout=2), scheme="https", host="qa.invalid", port=443
    )
    monkeypatch.setattr(
        gitlab_actions,
        "_http_request",
        lambda *_args, **_kwargs: (
            200,
            b'{"allow_local_requests_from_web_hooks_and_services":false,"duo_agent_platform_enabled":false,"import_sources":[],"mirror_available":false}',
            {},
            None,
        ),
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username=None, password=None, token="verified-token", source="provided"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=443, scheme="https"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 443,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    try:
        facts = collect_gitlab_cves(ctx, record)["cve_condition_observations"]
    finally:
        state.close()
    assert facts["gitlab.webhook_internal_requests_enabled"]["value"] is False
    assert facts["gitlab.duo_agent_platform_enabled"]["value"] is False
    assert "gitlab.project_import_enabled" not in facts
    assert "gitlab.project_maintainers_can_configure_mirroring" not in facts


def test_gitlab_cve_collector_keeps_admin_api_denial_unknown(monkeypatch):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    state = gitlab_actions.GitLabLifecycleState(
        http=HttpSessionPool(timeout=2), scheme="https", host="qa.invalid", port=443
    )
    monkeypatch.setattr(
        gitlab_actions,
        "_http_request",
        lambda *_args, **_kwargs: (403, b'{"message":"403 Forbidden"}', {}, None),
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username=None, password=None, token="verified-reader-token", source="provided"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=443, scheme="https"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 443,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    try:
        assert collect_gitlab_cves(ctx, record) == {}
    finally:
        state.close()


@pytest.mark.parametrize(
    "settings",
    [
        {
            "allow_local_requests_from_web_hooks_and_services": True,
            "allow_local_requests_from_hooks_and_services": False,
        },
        {"allow_local_requests_from_web_hooks_and_services": "true", "import_sources": "git"},
        {"duo_agent_platform_enabled": "true"},
    ],
)
def test_gitlab_cve_collector_keeps_conflicting_or_malformed_settings_unknown(monkeypatch, settings):
    from redposture_core.modules.gitlab import actions as gitlab_actions

    state = gitlab_actions.GitLabLifecycleState(
        token_valid=True, http=HttpSessionPool(timeout=2), scheme="https", host="qa.invalid", port=443
    )
    monkeypatch.setattr(
        gitlab_actions,
        "_http_request",
        lambda *_args, **_kwargs: (200, json.dumps(settings).encode(), {}, None),
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=443,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username=None, password=None, token="verified-token", source="provided"),
        lifecycle_state=state,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=443, scheme="https"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 443,
            "is_gitlab": True,
            "gitlab_surface": "web",
            "_cve_credentials_verified": True,
        },
        module="gitlab",
    )
    try:
        result = collect_gitlab_cves(ctx, record)
    finally:
        state.close()
    assert result == {}


@pytest.mark.parametrize("scheme,port", [("http", 1234), ("https", 443)])
def test_grafana_only_gets_normal_component_metadata_with_selected_transport(monkeypatch, scheme, port):
    pool = HttpSessionPool(timeout=2, insecure=False)
    calls = []

    def request(method, url, **options):
        assert method == "GET"
        assert url.startswith(f"{scheme}://qa.invalid:{port}/prefix/")
        assert options["timeout"] <= 2
        calls.append((method, url, options))
        if url.endswith("/api/plugins"):
            assert options["headers"]["Authorization"] == "Bearer owned-token"
            return HttpResponse(200, b'[{"id":"grafana-image-renderer","info":{"version":"4.0.16"}}]', {})
        if url.endswith("/apis/dashboard.grafana.app/v0alpha1/"):
            assert options["headers"]["Authorization"] == "Bearer owned-token"
            assert options["response_size_cap"] == 64 * 1024
            return HttpResponse(404, b"{}", {})
        assert url.endswith("/public/plugins/alertlist/plugin.json")
        assert not any(k.lower() in {"authorization", "cookie"} for k in options["headers"])
        return HttpResponse(200, b'{"id":"alertlist","type":"panel"}', {})

    monkeypatch.setattr(pool, "request_once", request)
    state = actions.GrafanaLifecycleState(
        http=pool, host="qa.invalid", port=port, scheme=scheme, auth_header="Bearer owned-token"
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=port,
        args=SimpleNamespace(timeout=2),
        lifecycle_state=state,
        credential=SimpleNamespace(source="provided"),
        target=ScanTargetSpec(host="qa.invalid", explicit_port=port, scheme=scheme, path="/prefix/"),
    )
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": port, "is_grafana": True, "server_version": "8.2.6"}, module="grafana"
    )
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    try:
        result = collect_grafana_cves(ctx, record)
        assert len(calls) == 3
        assert result["cve_plugin_inventory"]["components"][0]["id"] == "grafana-image-renderer"
        assert result["cve_condition_observations"]["grafana.public_plugin_assets"]["value"] is True
        assert "cve_check_results" not in result
        assert pool.insecure is False
        assert getattr(actions._THREAD_LOCAL_HTTP, "state", None) is previous
    finally:
        pool.close()


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (
            HttpResponse(
                200,
                json.dumps(
                    {
                        "kind": "APIResourceList",
                        "apiVersion": "v1",
                        "groupVersion": "dashboard.grafana.app/v0alpha1",
                        "resources": [{"name": "dashboards", "kind": "Dashboard", "verbs": ["get", "list"]}],
                    }
                ).encode(),
                {},
            ),
            True,
        ),
        (
            HttpResponse(
                200,
                b'{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"other/v0alpha1",'
                b'"resources":[{"name":"dashboards","kind":"Dashboard"}]}',
                {},
            ),
            None,
        ),
        (HttpResponse(403, b'{"message":"forbidden"}', {}), None),
        (HttpResponse(404, b'{"message":"not found"}', {}), None),
        (
            HttpResponse(
                200,
                b'{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"dashboard.grafana.app/v0alpha1",'
                b'"resources":[{"name":"dashboards","kind":"Dashboard"}]}',
                {},
                truncated=True,
            ),
            None,
        ),
        (HttpResponse(200, b"not-json", {}), None),
    ],
)
def test_grafana_dashboard_api_condition_requires_typed_complete_discovery(monkeypatch, response, expected):
    pool = HttpSessionPool(timeout=2, insecure=False)
    calls = []

    def request(method, url, **options):
        assert method == "GET"
        calls.append((url, options))
        if url.endswith("/api/plugins"):
            return HttpResponse(200, b"[]", {})
        if url.endswith("/apis/dashboard.grafana.app/v0alpha1/"):
            assert options["response_size_cap"] == 64 * 1024
            assert options["headers"] == {"Accept": "application/json"}
            return response
        assert url.endswith("/public/plugins/alertlist/plugin.json")
        return HttpResponse(404, b"{}", {})

    monkeypatch.setattr(pool, "request_once", request)
    state = actions.GrafanaLifecycleState(http=pool, host="qa.invalid", port=3000, scheme="https")
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=3000,
        args=SimpleNamespace(timeout=2, enum_cve=True),
        lifecycle_state=state,
        credential=SimpleNamespace(username=None, password=None, token=None, source="anonymous"),
        target=ScanTargetSpec(host="qa.invalid", explicit_port=3000, scheme="https", path="/prefix/"),
    )
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 3000, "is_grafana": True, "server_version": "11.6.0"}, module="grafana"
    )
    try:
        result = collect_grafana_cves(ctx, record)
    finally:
        pool.close()

    api_calls = [call for call in calls if call[0].endswith("/apis/dashboard.grafana.app/v0alpha1/")]
    assert len(api_calls) == 1
    assert api_calls[0][0] == "https://qa.invalid:3000/prefix/apis/dashboard.grafana.app/v0alpha1/"
    observation = result["cve_condition_observations"].get("grafana.dashboard_api_enabled")
    if expected is True:
        assert observation == {
            "value": True,
            "source": "/apis/dashboard.grafana.app/v0alpha1/ APIResourceList",
            "module": "grafana",
            "host": "qa.invalid",
            "port": 3000,
            "scope": "selected_endpoint",
        }
    else:
        assert observation is None


@pytest.mark.parametrize(
    (
        "settings",
        "expected_enabled",
        "expected_cache",
        "expected_url_login",
        "expected_sql_expressions",
        "expected_scim_feature",
        "expected_scim_user_sync",
    ),
    [
        (
            {
                "auth.proxy": {"enabled": "true", "sync_ttl": "15"},
                "auth.jwt": {"url_login": "true"},
                "auth.scim": {"user_sync_enabled": "true"},
                "feature_toggles": {"sqlExpressions": "true", "enableSCIM": "false"},
            },
            True,
            True,
            True,
            True,
            False,
            True,
        ),
        (
            {
                "auth.proxy": {"enabled": "false", "sync_ttl": "0"},
                "auth.jwt": {"url_login": "false"},
                "auth.scim": {"user_sync_enabled": False},
                "feature_toggles": {"sqlExpressions": "false", "enableSCIM": "true"},
            },
            False,
            False,
            False,
            False,
            True,
            False,
        ),
        (
            {"auth.proxy": {"enabled": True, "sync_ttl": "not-an-integer"}},
            True,
            None,
            None,
            None,
            None,
            None,
        ),
        (
            {
                "auth.proxy": {"enabled": "maybe", "sync_ttl": "15"},
                "auth.jwt": {"url_login": "not-bool"},
                "auth.scim": {"user_sync_enabled": "unknown"},
                "feature_toggles": {"sqlExpressions": "on", "enableSCIM": 1},
            },
            None,
            True,
            None,
            None,
            None,
            None,
        ),
    ],
)
def test_grafana_cve_collector_reads_auth_proxy_settings_only_with_verified_basic(
    monkeypatch,
    settings,
    expected_enabled,
    expected_cache,
    expected_url_login,
    expected_sql_expressions,
    expected_scim_feature,
    expected_scim_user_sync,
):
    pool = HttpSessionPool(timeout=2, insecure=False)
    calls = []

    def request(method, url, **options):
        assert method == "GET"
        calls.append(url)
        if url.endswith("/api/plugins"):
            return HttpResponse(200, b"[]", {})
        if url.endswith("/apis/dashboard.grafana.app/v0alpha1/"):
            assert options["headers"]["Authorization"] == "Basic dXNlcjpwYXNz"
            return HttpResponse(404, b"{}", {})
        if url.endswith("/public/plugins/alertlist/plugin.json"):
            return HttpResponse(404, b"{}", {})
        if url.endswith("/api/users?perpage=1000&page=1"):
            assert options["headers"]["Authorization"] == "Basic dXNlcjpwYXNz"
            assert options["response_size_cap"] == 1024 * 1024
            return HttpResponse(200, b"[]", {})
        assert url.endswith("/api/admin/settings")
        assert options["headers"]["Authorization"] == "Basic dXNlcjpwYXNz"
        return HttpResponse(200, json.dumps(settings).encode(), {})

    monkeypatch.setattr(pool, "request_once", request)
    state = actions.GrafanaLifecycleState(
        http=pool, host="qa.invalid", port=3000, scheme="http", auth_header="Basic dXNlcjpwYXNz"
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=3000,
        args=SimpleNamespace(timeout=2, enum_cve=True),
        lifecycle_state=state,
        credential=SimpleNamespace(username="user", password="pass", token=None, source="provided"),
        target=ScanTargetSpec(host="qa.invalid", explicit_port=3000, scheme="http"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 3000,
            "is_grafana": True,
            "provided_credentials_ok": True,
        },
        module="grafana",
    )
    try:
        result = collect_grafana_cves(ctx, record)
        observations = result["cve_condition_observations"]
        assert (observations.get("grafana.auth_proxy_enabled") or {}).get("value") is expected_enabled
        assert (observations.get("grafana.identity_cache_enabled") or {}).get("value") is expected_cache
        assert (observations.get("grafana.url_login_enabled") or {}).get("value") is expected_url_login
        assert (observations.get("grafana.sql_expressions_enabled") or {}).get("value") is expected_sql_expressions
        assert (observations.get("grafana.scim_feature_enabled") or {}).get("value") is expected_scim_feature
        assert (observations.get("grafana.scim_user_sync_enabled") or {}).get("value") is expected_scim_user_sync
        assert any(url.endswith("/api/admin/settings") for url in calls)
        assert any(url.endswith("/api/users?perpage=1000&page=1") for url in calls)
        assert "grafana.ldap_or_oauth_identity_present" not in observations
    finally:
        pool.close()


@pytest.mark.parametrize(
    ("users_response", "expected"),
    [
        (
            HttpResponse(
                200,
                b'[{"login":"private-user","email":"private@example.invalid","isDisabled":false,'
                b'"authLabels":["OAuth"]}]',
                {},
            ),
            True,
        ),
        (
            HttpResponse(200, b'[{"isDisabled":false,"authLabels":["LDAP"]}]', {}),
            True,
        ),
        (HttpResponse(200, b'[{"isDisabled":true,"authLabels":["OAuth"]}]', {}), None),
        (HttpResponse(200, b'[{"isDisabled":false,"authLabels":[]}]', {}), None),
        (HttpResponse(403, b'{"message":"forbidden"}', {}), None),
        (HttpResponse(200, b'[{"isDisabled":false,"authLabels":["OAuth"]}]', {}, truncated=True), None),
        (HttpResponse(200, b"not-json", {}), None),
    ],
)
def test_grafana_external_auth_identity_requires_active_auth_label_on_complete_admin_list(
    monkeypatch, users_response, expected
):
    pool = HttpSessionPool(timeout=2, insecure=False)
    calls = []

    def request(method, url, **options):
        assert method == "GET"
        calls.append(url)
        if url.endswith("/api/plugins"):
            return HttpResponse(200, b"[]", {})
        if url.endswith("/apis/dashboard.grafana.app/v0alpha1/"):
            return HttpResponse(404, b"{}", {})
        if url.endswith("/public/plugins/alertlist/plugin.json"):
            return HttpResponse(404, b"{}", {})
        if url.endswith("/api/admin/settings"):
            assert options["headers"]["Authorization"] == "Basic dXNlcjpwYXNz"
            return HttpResponse(200, b"{}", {})
        assert url.endswith("/api/users?perpage=1000&page=1")
        assert options["headers"]["Authorization"] == "Basic dXNlcjpwYXNz"
        assert options["response_size_cap"] == 1024 * 1024
        return users_response

    monkeypatch.setattr(pool, "request_once", request)
    state = actions.GrafanaLifecycleState(
        http=pool, host="qa.invalid", port=3000, scheme="http", auth_header="Basic dXNlcjpwYXNz"
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=3000,
        args=SimpleNamespace(timeout=2, enum_cve=True),
        lifecycle_state=state,
        credential=SimpleNamespace(username="user", password="pass", token=None, source="provided"),
        target=ScanTargetSpec(host="qa.invalid", explicit_port=3000, scheme="http"),
    )
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 3000, "is_grafana": True, "provided_credentials_ok": True},
        module="grafana",
    )
    try:
        result = collect_grafana_cves(ctx, record)
    finally:
        pool.close()

    assert any(url.endswith("/api/users?perpage=1000&page=1") for url in calls)
    observations = result["cve_condition_observations"]
    observation = observations.get("grafana.ldap_or_oauth_identity_present")
    if expected is True:
        assert observation == {
            "value": True,
            "module": "grafana",
            "host": "qa.invalid",
            "port": 3000,
            "scope": "selected_server",
            "source": "GET /api/users?perpage=1000&page=1 authLabels",
        }
        serialized = json.dumps(observation)
        assert "private-user" not in serialized
        assert "private@example.invalid" not in serialized
    else:
        assert observation is None


@pytest.mark.parametrize(
    ("credential", "auth_header", "record_fields"),
    [
        (SimpleNamespace(username="user", password="pass", token=None, source="provided"), "Basic dXNlcjpwYXNz", {}),
        (
            SimpleNamespace(username=None, password=None, token="token", source="provided"),
            "Bearer token",
            {"provided_credentials_ok": True},
        ),
    ],
)
def test_grafana_admin_settings_requires_verified_basic_identity(monkeypatch, credential, auth_header, record_fields):
    pool = HttpSessionPool(timeout=2, insecure=False)
    calls = []

    def request(method, url, **_options):
        calls.append(url)
        if url.endswith("/api/plugins"):
            return HttpResponse(200, b"[]", {})
        if url.endswith("/apis/dashboard.grafana.app/v0alpha1/"):
            return HttpResponse(404, b"{}", {})
        if url.endswith("/public/plugins/alertlist/plugin.json"):
            return HttpResponse(404, b"{}", {})
        raise AssertionError("admin settings must not be requested for this identity")

    monkeypatch.setattr(pool, "request_once", request)
    state = actions.GrafanaLifecycleState(
        http=pool, host="qa.invalid", port=3000, scheme="http", auth_header=auth_header
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=3000,
        args=SimpleNamespace(timeout=2, enum_cve=True),
        lifecycle_state=state,
        credential=credential,
        target=ScanTargetSpec(host="qa.invalid", explicit_port=3000, scheme="http"),
    )
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 3000, "is_grafana": True, **record_fields}, module="grafana"
    )
    try:
        result = collect_grafana_cves(ctx, record)
        assert not any(url.endswith("/api/admin/settings") for url in calls)
        assert "grafana.auth_proxy_enabled" not in result["cve_condition_observations"]
        assert "grafana.identity_cache_enabled" not in result["cve_condition_observations"]
        assert "grafana.url_login_enabled" not in result["cve_condition_observations"]
        assert "grafana.sql_expressions_enabled" not in result["cve_condition_observations"]
        assert "grafana.scim_feature_enabled" not in result["cve_condition_observations"]
        assert "grafana.scim_user_sync_enabled" not in result["cve_condition_observations"]
    finally:
        pool.close()


def test_grafana_admin_settings_denial_does_not_become_negative_evidence(monkeypatch):
    pool = HttpSessionPool(timeout=2, insecure=False)

    def request(method, url, **_options):
        if url.endswith("/api/plugins"):
            return HttpResponse(200, b"[]", {})
        if url.endswith("/apis/dashboard.grafana.app/v0alpha1/"):
            return HttpResponse(404, b"{}", {})
        if url.endswith("/public/plugins/alertlist/plugin.json"):
            return HttpResponse(404, b"{}", {})
        assert url.endswith("/api/admin/settings")
        return HttpResponse(403, b'{"message":"forbidden"}', {})

    monkeypatch.setattr(pool, "request_once", request)
    state = actions.GrafanaLifecycleState(
        http=pool, host="qa.invalid", port=3000, scheme="http", auth_header="Basic dXNlcjpwYXNz"
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=3000,
        args=SimpleNamespace(timeout=2, enum_cve=True),
        lifecycle_state=state,
        credential=SimpleNamespace(username="user", password="pass", token=None, source="provided"),
        target=ScanTargetSpec(host="qa.invalid", explicit_port=3000, scheme="http"),
    )
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 3000, "is_grafana": True, "provided_credentials_ok": True},
        module="grafana",
    )
    try:
        result = collect_grafana_cves(ctx, record)
        assert not {
            "grafana.auth_proxy_enabled",
            "grafana.identity_cache_enabled",
            "grafana.url_login_enabled",
            "grafana.sql_expressions_enabled",
            "grafana.scim_feature_enabled",
            "grafana.scim_user_sync_enabled",
        }.intersection(result["cve_condition_observations"])
    finally:
        pool.close()


def test_minio_reuses_existing_capability_facts_without_new_requests():
    # An empty context makes any accidental transport/client access fail.
    record = AuditRecord.from_mapping(
        {
            "is_minio": True,
            "cve_condition_observations": {
                "minio.distributed_deployment": {"value": True, "source": "/minio/admin/v3/info", "servers": 2}
            },
        },
        module="minio",
    )
    result = collect_minio_cves(SimpleNamespace(), record)
    assert result["cve_condition_observations"] == record.extra["cve_condition_observations"]
    assert "cve_check_results" not in result


@pytest.mark.parametrize(
    ("reply_kind", "reply_value", "expected"),
    [
        ("simple", b"OK", True),
        ("error", b"User 'default' has no permissions to run the 'restore' command", False),
        ("error", b"ACL DRYRUN is not supported", None),
    ],
)
def test_valkey_cve_collector_uses_read_only_acl_dryrun(monkeypatch, reply_kind, reply_value, expected):
    from redposture_core.modules.redis import actions as redis_actions

    class FakeSocket:
        def __init__(self):
            self.timeout = 1.0

        def gettimeout(self):
            return self.timeout

        def settimeout(self, timeout):
            self.timeout = timeout

    sock = FakeSocket()
    state = redis_actions.RedisAuditLifecycleState(
        host="qa.invalid",
        port=6379,
        timeout=2,
        retries=0,
        debug=False,
        debug_emit=None,
        started=0,
        sock=sock,
        selected_sock=sock,
        implementation="valkey",
        status="valid_credentials",
    )
    calls = []

    def send_cmd(_sock, *parts):
        calls.append(parts)
        if reply_kind == "error" and b"no permissions" in reply_value.lower():
            command = parts[3].casefold()
            return "error", f"User 'default' has no permissions to run the '{command}' command".encode()
        return reply_kind, reply_value

    monkeypatch.setattr(redis_actions, "_send_cmd", send_cmd)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=6379,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="default", password="secret"),
        lifecycle_state=state,
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 6379,
            "is_redis": True,
            "implementation": "valkey",
            "status": "valid_credentials",
        },
        module="redis",
    )

    result = collect_redis_cves(ctx, record)

    assert calls == [
        ("ACL", "DRYRUN", "default", "EVAL", "return 1", "0"),
        ("ACL", "DRYRUN", "default", "EVALSHA", "0" * 40, "0"),
        (
            "ACL",
            "DRYRUN",
            "default",
            "RESTORE",
            "__redposture_acl_check__",
            "0",
            "invalid-rdb",
        ),
    ]
    assert sock.timeout == 1.0
    observations = result.get("cve_condition_observations", {})
    fact = observations.get("valkey.lua_script_command_allowed")
    if expected is None:
        assert fact is None
    else:
        assert fact["value"] is expected
        assert fact["module"] == "redis"
        assert fact["implementation"] == "valkey"
        assert fact["scope"] == "selected_identity"
    restore_fact = observations.get("valkey.restore_command_allowed")
    if expected is None:
        assert restore_fact is None
    else:
        assert restore_fact["value"] is expected


@pytest.mark.parametrize(("evalsha_reply", "expected"), [("allowed", True), ("unknown", None)])
def test_valkey_lua_permission_requires_positive_evidence_for_unknown_paths(monkeypatch, evalsha_reply, expected):
    from redposture_core.modules.redis import actions as redis_actions

    class FakeSocket:
        def gettimeout(self):
            return 1.0

        def settimeout(self, _timeout):
            pass

    state = redis_actions.RedisAuditLifecycleState(
        host="qa.invalid",
        port=6379,
        timeout=2,
        retries=0,
        debug=False,
        debug_emit=None,
        started=0,
        sock=FakeSocket(),
        selected_sock=FakeSocket(),
        implementation="valkey",
        status="valid_credentials",
    )
    calls = []

    def send_cmd(_sock, *parts):
        calls.append(parts)
        if parts[3] == "EVAL":
            return "error", b"User 'default' has no permissions to run the 'eval' command"
        if parts[3] == "EVALSHA":
            if evalsha_reply == "allowed":
                return "simple", b"OK"
            return "error", b"ERR command unavailable through compatibility proxy"
        return "error", b"ACL DRYRUN is not supported"

    monkeypatch.setattr(redis_actions, "_send_cmd", send_cmd)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=6379,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="default", password="secret"),
        lifecycle_state=state,
    )
    record = AuditRecord.from_mapping(
        {"is_redis": True, "implementation": "valkey", "status": "valid_credentials"}, module="redis"
    )

    observations = collect_redis_cves(ctx, record).get("cve_condition_observations", {})

    fact = observations.get("valkey.lua_script_command_allowed")
    if expected is None:
        assert fact is None
    else:
        assert fact["value"] is expected
    assert calls[0][3] == "EVAL"
    assert calls[1][3] == "EVALSHA"


def test_valkey_without_verified_access_does_not_run_acl_dryrun(monkeypatch):
    from redposture_core.modules.redis import actions as redis_actions

    state = redis_actions.RedisAuditLifecycleState(
        host="qa.invalid", port=6379, timeout=2, retries=0, debug=False, debug_emit=None, started=0
    )
    monkeypatch.setattr(redis_actions, "_send_cmd", lambda *_args: pytest.fail("unverified ACL DRYRUN"))
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=6379,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="default", password="wrong"),
        lifecycle_state=state,
    )
    record = AuditRecord.from_mapping(
        {"is_redis": True, "implementation": "valkey", "status": "unknown_auth"}, module="redis"
    )
    assert collect_redis_cves(ctx, record) == {}


def _postgres_context(*, verified=True, auth_required=True):
    return SimpleNamespace(
        host="qa.invalid",
        port=5432,
        args=SimpleNamespace(
            enum_cve=True,
            timeout=2,
            database="application",
            sslmode="disable",
            ssl_ca=None,
            ssl_cert=None,
            ssl_key=None,
            ssl_server_name=None,
        ),
        credential=SimpleNamespace(username="reader", password="secret"),
        lifecycle_state=SimpleNamespace(sessions=None),
    ), AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 5432,
            "is_postgres": True,
            "credential_verified": verified,
            "auth_required": auth_required,
        },
        module="postgres",
    )


def test_postgres_cve_collector_reads_catalogs_only_and_binds_facts_to_target(monkeypatch):
    from redposture_core.cve_components import component_inventory
    from redposture_core.modules.postgres import actions, session

    queries = []
    rows = [
        ["extension", "intarray", "1.5"],
        ["available_extension", "intarray", "1.5"],
        ["available_extension", "plperl", "1.0"],
        ["language", "plperl", None],
        ["refint_library", "$libdir/refint.so", None],
        ["server_banner", "PostgreSQL 16.4 on x86_64, compiled by gcc, 64-bit", None],
    ]

    @contextmanager
    def fake_scope(*_args, **kwargs):
        assert kwargs["database"] == "application"
        assert kwargs["reuse"] is True
        yield object(), object()

    def query(_sock, sql):
        queries.append(sql)
        return rows, None

    monkeypatch.setattr(session, "session_scope", fake_scope)
    monkeypatch.setattr(actions, "_pg_tls_config", lambda *_args, **_kwargs: "tls-config")
    monkeypatch.setattr(actions, "_pg_query_rows", query)
    ctx, record = _postgres_context()

    result = collect_postgres_cves(ctx, record)
    observations = result["cve_condition_observations"]
    assert len(queries) == 1
    assert queries[0].startswith("SELECT ")
    assert "CREATE " not in queries[0] and "COPY " not in queries[0]
    assert result["cve_component_inventory"]["status"] == "complete"
    assert result["cve_component_inventory"]["scope"] == "database:application"
    assert observations["postgres.plperl_extension_present"]["value"] is True
    assert observations["postgres.plperl_extension_present"]["module"] == "postgres"
    assert observations["postgres.plperl_extension_present"]["host"] == "qa.invalid"
    assert observations["postgres.plperl_extension_present"]["port"] == 5432
    assert observations["postgres.intarray_extension_present"]["value"] is True
    assert observations["postgres.refint_module_present"]["value"] is True
    assert observations["postgres.32_bit_build"]["value"] is False
    inventory = component_inventory("postgres", result)
    assert inventory["status"] == "complete"
    assert any(
        row["id"] == "intarray" and row["scope"] == "application" and row["version"] == "1.5"
        for row in inventory["components"]
    )


def test_postgres_cve_collector_reports_complete_absence_only_for_selected_database(monkeypatch):
    from redposture_core.modules.postgres import actions, session

    @contextmanager
    def fake_scope(*_args, **_kwargs):
        yield object(), object()

    monkeypatch.setattr(session, "session_scope", fake_scope)
    monkeypatch.setattr(actions, "_pg_tls_config", lambda *_args, **_kwargs: "tls-config")
    monkeypatch.setattr(actions, "_pg_query_rows", lambda *_args: ([], None))
    ctx, record = _postgres_context()

    result = collect_postgres_cves(ctx, record)
    observations = result["cve_condition_observations"]
    assert observations["postgres.plperl_extension_present"]["value"] is False
    assert observations["postgres.pltcl_or_plperl_present"]["value"] is False
    assert observations["postgres.intarray_extension_present"]["value"] is False
    assert "postgres.32_bit_build" not in observations
    assert observations["postgres.intarray_extension_present"]["scope"] == "database:application"


@pytest.mark.parametrize("error", ["permission denied for relation pg_extension", "socket closed"])
def test_postgres_cve_collector_keeps_partial_catalog_unknown(monkeypatch, error):
    from redposture_core.modules.postgres import actions, session

    @contextmanager
    def fake_scope(*_args, **_kwargs):
        yield object(), object()

    monkeypatch.setattr(session, "session_scope", fake_scope)
    monkeypatch.setattr(actions, "_pg_tls_config", lambda *_args, **_kwargs: "tls-config")
    monkeypatch.setattr(actions, "_pg_query_rows", lambda *_args: ([["extension", "intarray", "1.5"]], error))
    ctx, record = _postgres_context()

    result = collect_postgres_cves(ctx, record)
    assert result["cve_component_inventory"]["status"] in {"denied", "partial"}
    assert result["cve_condition_observations"] == {}


def test_postgres_cve_collector_does_not_probe_unverified_authenticated_target(monkeypatch):
    from redposture_core.modules.postgres import actions

    monkeypatch.setattr(actions, "_pg_query_rows", lambda *_args: pytest.fail("unverified target queried"))
    ctx, record = _postgres_context(verified=None, auth_required=True)
    result = collect_postgres_cves(ctx, record)
    assert result["cve_component_inventory"]["status"] == "unavailable"
    assert result["cve_component_inventory"]["reason"] == "selected_identity_not_verified"
    assert "cve_condition_observations" not in result


def test_postgres_cve_collector_does_not_reuse_unverified_credentials_on_open_target(monkeypatch):
    from redposture_core.modules.postgres import actions

    monkeypatch.setattr(actions, "_pg_query_rows", lambda *_args: pytest.fail("unverified identity queried"))
    ctx, record = _postgres_context(verified=False, auth_required=False)
    result = collect_postgres_cves(ctx, record)
    assert result["cve_component_inventory"]["status"] == "unavailable"
    assert result["cve_component_inventory"]["reason"] == "selected_identity_not_verified"


@pytest.mark.parametrize(
    (
        "getkeys_reply",
        "expected_getkeys",
        "copy_reply",
        "expected_copy",
        "stralgo_reply",
        "expected_stralgo",
        "xackdel_reply",
        "expected_xackdel",
    ),
    [
        ("allowed", True, "allowed", True, "allowed", True, "allowed", True),
        ("denied", None, "denied", False, "denied", False, "denied", False),
        ("denied", None, "unknown", None, "unknown", None, "unknown", None),
    ],
)
def test_redis_cve_collector_simulates_command_acl_and_reads_replica_config(
    monkeypatch,
    getkeys_reply,
    expected_getkeys,
    copy_reply,
    expected_copy,
    stralgo_reply,
    expected_stralgo,
    xackdel_reply,
    expected_xackdel,
):
    from redposture_core.modules.redis import actions

    class Socket:
        timeout = 2.0

        def gettimeout(self):
            return self.timeout

        def settimeout(self, value):
            self.timeout = value

    sock = Socket()
    state = actions.RedisAuditLifecycleState(
        "qa.invalid",
        6379,
        2,
        0,
        False,
        None,
        0.0,
        sock=sock,
        is_redis=True,
        status="valid_credentials",
        implementation="redis",
        enum_cve=True,
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=6379,
        args=SimpleNamespace(enum_cve=True, timeout=2),
        credential=SimpleNamespace(username="app", password="secret"),
        lifecycle_state=state,
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 6379,
            "is_redis": True,
            "implementation": "redis",
            "status": "valid_credentials",
        },
        module="redis",
    )
    calls = []

    def send(_sock, *parts):
        calls.append(parts)
        if parts[:2] == ("ACL", "DRYRUN"):
            assert parts[2] == "app"
            target = parts[3]
            if target == "EVAL":
                return "simple", "OK"
            if target == "CONFIG" and parts[4] == "SET":
                return "error", "NOPERM User app has no permissions to run the 'config|set' command"
            if target == "RESTORE":
                return "error", "NOPERM User app has no permissions to run the 'restore' command"
            if target == "COMMAND" and parts[4] == "GETKEYS" and getkeys_reply == "allowed":
                return "simple", "OK"
            if target == "COMMAND":
                return "error", "NOPERM User app has no permissions to run the 'command|getkeys' command"
            command_reply = {
                "COPY": copy_reply,
                "STRALGO": stralgo_reply,
                "XACKDEL": xackdel_reply,
            }.get(target)
            if command_reply == "allowed":
                return "simple", "OK"
            if command_reply == "denied":
                return "error", f"NOPERM User app has no permissions to run the '{target.casefold()}' command"
            if command_reply == "unknown":
                return "error", "ERR ACL DRYRUN is not supported"
            return "error", "NOPERM User app has no permissions to run the 'acl|dryrun' command"
        if parts == ("INFO", "REPLICATION"):
            return "bulk", b"# Replication\r\nrole:slave\r\n"
        if parts == ("CONFIG", "GET", "replica-read-only"):
            return "array", [b"replica-read-only", b"yes"]
        if parts == ("CONFIG", "GET", "maxmemory-clients", "maxmemory"):
            return "array", [b"maxmemory-clients", b"0", b"maxmemory", b"0"]
        raise AssertionError(f"unexpected non-simulated command: {parts!r}")

    monkeypatch.setattr(actions, "_send_cmd", send)
    result = collect_redis_cves(ctx, record)
    observations = result["cve_condition_observations"]
    assert observations["redis.eval_command_allowed"]["value"] is True
    assert observations["redis.restore_command_allowed"]["value"] is False
    assert observations["redis.client_output_buffer_config_condition"]["value"] is False
    assert observations["redis.proto_max_bulk_len_change_allowed"]["value"] is False
    assert observations["redis.stream_limit_config_change_allowed"]["value"] is False
    assert observations["redis.intset_limit_config_change_allowed"]["value"] is False
    assert observations["redis.ziplist_limit_config_change_allowed"]["value"] is False
    assert observations["redis.blocked_client_flow_available"]["value"] is False
    for condition, expected in (
        ("redis.copy_command_allowed", expected_copy),
        ("redis.stralgo_command_allowed", expected_stralgo),
        ("redis.xackdel_command_allowed", expected_xackdel),
    ):
        if expected is None:
            assert condition not in observations
        else:
            assert observations[condition]["value"] is expected
    simulated_commands = {call[3] for call in calls if call[:2] == ("ACL", "DRYRUN")}
    assert {"COPY", "STRALGO", "XACKDEL"}.issubset(simulated_commands)
    getkeys = observations.get("redis.getkeys_or_acl_condition")
    if expected_getkeys is None:
        assert getkeys is None
    else:
        assert getkeys["value"] is expected_getkeys
        assert getkeys["source"] == "ACL DRYRUN COMMAND GETKEYS/GETKEYSANDFLAGS PING"
    assert observations["redis.replica_read_only_exploitable"]["value"] is False
    assert observations["redis.replica_read_only_exploitable"]["source"] == (
        "INFO REPLICATION + CONFIG GET + ACL DRYRUN"
    )
    assert all(
        call[:2] == ("ACL", "DRYRUN")
        or call
        in {
            ("INFO", "REPLICATION"),
            ("CONFIG", "GET", "replica-read-only"),
            ("CONFIG", "GET", "maxmemory-clients", "maxmemory"),
        }
        for call in calls
    )


@pytest.mark.parametrize(
    ("reply_kind", "reply", "expected"),
    [
        ("array", [b"maxmemory-clients", b"0", b"maxmemory", b"0"], False),
        ("array", [b"maxmemory-clients", b"0mb", b"maxmemory", b"1gb"], False),
        ("array", [b"maxmemory-clients", b"1gb", b"maxmemory", b"0"], True),
        ("array", [b"maxmemory-clients", b"5%", b"maxmemory", b"1gb"], True),
        ("array", [b"maxmemory-clients", b"5%", b"maxmemory", b"0"], None),
        ("array", [b"maxmemory-clients", b"0%", b"maxmemory", b"0"], False),
        ("array", [b"maxmemory-clients", b"bad", b"maxmemory", b"1gb"], None),
        ("array", [b"maxmemory-clients", b"1gb", b"maxmemory", b"1gb", b"maxmemory", b"2gb"], None),
        ("error", b"NOPERM", None),
        ("array", [b"maxmemory-clients", b"1gb"], None),
    ],
)
def test_redis_client_eviction_fact_requires_complete_typed_config(reply_kind, reply, expected):
    from redposture_core.cve_collectors import _redis_client_eviction_enabled

    assert _redis_client_eviction_enabled(reply_kind, reply) is expected


@pytest.mark.parametrize(
    ("allowed", "unknown", "expected"),
    [
        (set(), set(), (False, False, False, False)),
        (
            {"proto-max-bulk-len", "client-query-buffer-limit", "set-max-intset-entries", "zset-max-ziplist-value"},
            set(),
            (True, True, True, True),
        ),
        (
            {"proto-max-bulk-len", "zset-max-ziplist-entries"},
            {"client-query-buffer-limit", "set-max-intset-entries"},
            (True, None, None, True),
        ),
    ],
)
def test_redis_config_cve_evidence_uses_acl_dryrun_without_changing_config(monkeypatch, allowed, unknown, expected):
    from redposture_core.modules.redis import actions

    class FakeSocket:
        def gettimeout(self):
            return 1.0

        def settimeout(self, _timeout):
            pass

    sock = FakeSocket()
    state = actions.RedisAuditLifecycleState(
        host="qa.invalid",
        port=6379,
        timeout=1,
        retries=0,
        debug=False,
        debug_emit=None,
        started=0,
        sock=sock,
        selected_sock=sock,
        implementation="redis",
        status="valid_credentials",
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=6379,
        args=SimpleNamespace(enum_cve=True, timeout=1),
        credential=SimpleNamespace(username="app", password="secret"),
        lifecycle_state=state,
    )
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 6379,
            "is_redis": True,
            "implementation": "redis",
            "status": "valid_credentials",
        },
        module="redis",
    )
    calls = []

    def send(_sock, *parts):
        calls.append(parts)
        if parts[:2] == ("ACL", "DRYRUN"):
            assert parts[2] == "app"
            command = parts[3]
            if command == "CONFIG" and parts[4] == "SET":
                parameter = parts[5]
                if parameter in allowed:
                    return "simple", "OK"
                if parameter in unknown:
                    return "error", "ERR ACL simulation is unavailable"
                return "error", "NOPERM User app has no permissions to run the 'config|set' command"
            return "error", f"NOPERM User app has no permissions to run the '{command.casefold()}' command"
        if parts == ("INFO", "REPLICATION"):
            return "bulk", b"# Replication\r\nrole:master\r\n"
        if parts == ("CONFIG", "GET", "maxmemory-clients", "maxmemory"):
            return "array", [b"maxmemory-clients", b"0", b"maxmemory", b"0"]
        raise AssertionError(f"unexpected real command: {parts!r}")

    monkeypatch.setattr(actions, "_send_cmd", send)
    observations = collect_redis_cves(ctx, record)["cve_condition_observations"]
    keys = (
        "redis.proto_max_bulk_len_change_allowed",
        "redis.stream_limit_config_change_allowed",
        "redis.intset_limit_config_change_allowed",
        "redis.ziplist_limit_config_change_allowed",
    )
    assert tuple(observations.get(key, {}).get("value") for key in keys) == expected
    assert all(
        call[:2] == ("ACL", "DRYRUN")
        or call
        in {
            ("INFO", "REPLICATION"),
            ("CONFIG", "GET", "maxmemory-clients", "maxmemory"),
        }
        for call in calls
    )


def test_redis_cve_collector_uses_valkey_specific_restore_fact(monkeypatch):
    from redposture_core.modules.redis import actions

    class FakeSocket:
        def gettimeout(self):
            return 1.0

        def settimeout(self, _timeout):
            return None

    sock = FakeSocket()
    state = actions.RedisAuditLifecycleState(
        "qa.invalid", 6379, 1, 0, False, None, 0.0, sock=sock, selected_sock=sock, is_redis=True, enum_cve=True
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=6379,
        args=SimpleNamespace(enum_cve=True, timeout=1),
        credential=SimpleNamespace(username="app", password="secret"),
        lifecycle_state=state,
    )
    record = AuditRecord.from_mapping(
        {"is_redis": True, "implementation": "valkey", "status": "valid_credentials"}, module="redis"
    )
    calls = []
    monkeypatch.setattr(actions, "_send_cmd", lambda _sock, *args: calls.append(args) or ("simple", b"OK"))
    result = collect_redis_cves(ctx, record)
    assert calls == [
        ("ACL", "DRYRUN", "app", "EVAL", "return 1", "0"),
        ("ACL", "DRYRUN", "app", "EVALSHA", "0" * 40, "0"),
        ("ACL", "DRYRUN", "app", "RESTORE", "__redposture_acl_check__", "0", "invalid-rdb"),
    ]
    facts = result["cve_condition_observations"]
    assert facts["valkey.lua_script_command_allowed"]["value"] is True
    assert facts["valkey.restore_command_allowed"]["value"] is True
    assert "redis.restore_command_allowed" not in facts


@pytest.mark.parametrize("module", ["grafana", "minio"])
def test_generic_ui_does_not_use_backend_collectors(module):
    record = AuditRecord.from_mapping({f"is_{module}": True, "surface": "ui"}, module=module)
    assert (collect_grafana_cves if module == "grafana" else collect_minio_cves)(SimpleNamespace(), record) == {}


def _mongodb_cve_context(monkeypatch, replies, *, status="valid_credentials", auth_required=True, enum_cve=True):
    from redposture_core.modules.mongodb import actions as mongodb_actions

    calls = []
    opened = []

    class Client:
        def run_command(self, database, command):
            calls.append((database, command))
            key = next(iter(command))
            reply = replies.get(key)
            if isinstance(reply, Exception):
                raise reply
            return reply

        def close(self):
            calls.append(("closed", {}))

    client = Client()

    def open_client(host, port, timeout, **kwargs):
        opened.append((host, port, timeout, kwargs))
        return client

    monkeypatch.setattr(mongodb_actions, "_open_client", open_client)
    ctx = SimpleNamespace(
        host="mongo.qa.invalid",
        port=27017,
        args=SimpleNamespace(enum_cve=enum_cve, timeout=2, auth_db="admin", tls=False, tls_ca=None, tls_cert_key=None),
        credential=SimpleNamespace(username="app", password="secret", source="provided"),
    )
    record = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_mongodb": True,
            "status": status,
            "auth_required": auth_required,
            "effective_username": "app" if status in {"valid_credentials", "weak_default_creds"} else None,
        },
        module="mongodb",
    )
    return ctx, record, calls, opened


def test_mongodb_cve_collector_reports_explicit_config_and_complete_selected_privileges(monkeypatch):
    ctx, record, calls, opened = _mongodb_cve_context(
        monkeypatch,
        {
            "getCmdLineOpts": {
                "ok": 1,
                "argv": ["mongod", "--setParameter", "redacted-option"],
                "parsed": {
                    "security": {
                        "authorization": "enabled",
                        "javascriptEnabled": False,
                        "transitionToAuth": False,
                    }
                },
            },
            "connectionStatus": {
                "ok": 1,
                "authInfo": {
                    "authenticatedUsers": [{"user": "app", "db": "admin"}],
                    "authenticatedUserPrivileges": [
                        {"resource": {"cluster": True}, "actions": ["serverStatus"]},
                        {"resource": {"db": "application", "collection": "events"}, "actions": ["insert"]},
                        {
                            "resource": {"db": "application", "collection": "new_collection"},
                            "actions": ["createCollection"],
                        },
                    ],
                },
            },
        },
    )

    result = collect_mongodb_cves(ctx, record)
    facts = result["cve_condition_observations"]
    assert facts["mongodb.server_side_javascript_enabled"]["value"] is False
    assert facts["mongodb.authorization_disabled_by_config"]["value"] is False
    assert facts["mongodb.monitoring_privilege"]["value"] is True
    assert facts["mongodb.collection_write_privilege"]["value"] is True
    assert all(fact["module"] == "mongodb" and fact["host"] == ctx.host for fact in facts.values())
    assert "argv" not in json.dumps(result)
    assert opened == [(ctx.host, ctx.port, 2.0, {"username": "app", "password": "secret", "auth_db": "admin"})]
    assert calls[0] == ("admin", {"getCmdLineOpts": 1})
    assert calls[1] == ("admin", {"connectionStatus": 1, "showPrivileges": True})
    assert calls[-1] == ("closed", {})


def test_mongodb_cve_collector_reports_negative_facts_only_from_complete_evidence(monkeypatch):
    ctx, record, _calls, _opened = _mongodb_cve_context(
        monkeypatch,
        {
            "getCmdLineOpts": {
                "ok": 1,
                "argv": [],
                "parsed": {
                    "security": {
                        "authorization": "disabled",
                        "javascriptEnabled": True,
                        "transitionToAuth": False,
                    }
                },
            },
            "connectionStatus": {
                "ok": 1,
                "authInfo": {
                    "authenticatedUsers": [{"user": "app", "db": "admin"}],
                    "authenticatedUserPrivileges": [
                        {"resource": {"cluster": True}, "actions": ["listDatabases"]},
                        {"resource": {"db": "application", "collection": "events"}, "actions": ["find"]},
                    ],
                },
            },
        },
    )
    facts = collect_mongodb_cves(ctx, record)["cve_condition_observations"]
    assert facts["mongodb.authorization_disabled_by_config"]["value"] is True
    assert facts["mongodb.server_side_javascript_enabled"]["value"] is True
    assert facts["mongodb.monitoring_privilege"]["value"] is False
    assert facts["mongodb.collection_write_privilege"]["value"] is False


def test_mongodb_cve_collector_uses_anonymous_config_only_and_does_not_reuse_bad_credentials(monkeypatch):
    ctx, record, calls, opened = _mongodb_cve_context(
        monkeypatch,
        {
            "getCmdLineOpts": {"ok": 1, "argv": [], "parsed": {"security": {"javascriptEnabled": True}}},
            "connectionStatus": {"ok": 1},
        },
        status="invalid_credentials_anonymous",
        auth_required=False,
    )
    facts = collect_mongodb_cves(ctx, record)["cve_condition_observations"]
    assert facts["mongodb.server_side_javascript_enabled"]["value"] is True
    assert "mongodb.monitoring_privilege" not in facts
    assert "mongodb.collection_write_privilege" not in facts
    assert opened[0][3]["username"] is None and opened[0][3]["password"] is None
    assert [call[1] for call in calls if call[0] != "closed"] == [{"getCmdLineOpts": 1}]


@pytest.mark.parametrize(
    ("security", "expected"),
    [
        ({"authorization": "disabled"}, True),
        ({"authorization": "enabled", "transitionToAuth": False}, False),
        ({"authorization": "enabled", "transitionToAuth": True}, True),
        ({"authorization": "disabled", "keyFile": "/etc/mongodb/keyfile"}, None),
        ({"authorization": "enabled", "transitionToAuth": "unknown"}, None),
        ({}, None),
    ],
)
def test_mongodb_authorization_config_requires_explicit_consistent_evidence(security, expected):
    assert _mongo_authorization_disabled_value(security) is expected


@pytest.mark.parametrize(
    ("status", "auth_required", "enum_cve", "options_reply", "privileges"),
    [
        ("auth_required", True, True, {"ok": 1, "parsed": {"security": {"javascriptEnabled": True}}}, []),
        ("valid_credentials", True, False, {"ok": 1, "parsed": {"security": {"javascriptEnabled": True}}}, []),
        (
            "valid_credentials",
            True,
            True,
            {"ok": 1, "parsed": {"security": {"javascriptEnabled": True}}},
            [{"resource": {"cluster": True}, "actions": ["serverStatus"]}, None],
        ),
    ],
)
def test_mongodb_cve_collector_leaves_unverified_or_malformed_evidence_unknown(
    monkeypatch, status, auth_required, enum_cve, options_reply, privileges
):
    replies = {
        "getCmdLineOpts": options_reply,
        "connectionStatus": {
            "ok": 1,
            "authInfo": {
                "authenticatedUsers": [{"user": "app", "db": "admin"}],
                "authenticatedUserPrivileges": privileges,
            },
        },
    }
    ctx, record, _calls, _opened = _mongodb_cve_context(
        monkeypatch, replies, status=status, auth_required=auth_required, enum_cve=enum_cve
    )
    result = collect_mongodb_cves(ctx, record)
    facts = result.get("cve_condition_observations", {})
    if not enum_cve or status == "auth_required":
        assert facts == {}
    else:
        assert "mongodb.monitoring_privilege" not in facts
        assert "mongodb.collection_write_privilege" not in facts
