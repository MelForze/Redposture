from __future__ import annotations

import json
import socket
import urllib.request
from collections import Counter
from datetime import date
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.console import Console
from redposture_core.cve import (
    CveCatalog,
    CveCatalogError,
    DetectedProduct,
    enumerate_record,
    load_catalog,
    normalize_version,
    render_finding_lines,
    resolve_products,
    version_in_range,
)
from redposture_core.module_registry import AUDIT_MODULE_NAMES
from redposture_core.rendering import render_colored_marker_line
from redposture_core.stage_runtime import AuditCommandPlan, AuditCommandRunner, AuditCredentialRun, ModuleAuditSpec


def test_bundled_catalog_is_valid_and_policy_constrained() -> None:
    catalog = load_catalog()
    assert catalog.version == "2026-12-03"
    assert catalog.entries
    keys: set[tuple[str, str]] = set()
    for entry in catalog.entries:
        key = (entry["id"], entry["product"])
        assert key not in keys
        keys.add(key)
        assert entry["severity"] in {"HIGH", "CRITICAL"}
        assert entry["score"] >= 7.0
        vector_parts = entry["vector"].split("/")
        assert all(metric in vector_parts for metric in ("AV:N", "UI:N"))
        assert entry["privileges_required"] in {"N", "L", "H"}
        if entry["privileges_required"] == "H":
            assert entry["id"] in {"CVE-2026-77124", "CVE-2026-10748"}
            assert entry["required_permission"]
        assert f"PR:{entry['privileges_required']}" in vector_parts
        assert entry["impact"] in {
            "rce",
            "command_execution",
            "auth_bypass",
            "account_takeover",
            "file_read",
            "file_write",
            "ssrf",
            "data_disclosure",
        }
        assert entry["affected"]
        assert all(str(ref).startswith("https://") for ref in entry["references"])
        assert len(entry["references"]) >= 2
        assert any("nvd.nist.gov" in ref for ref in entry["references"])
        assert any("nvd.nist.gov" not in ref for ref in entry["references"])
        if entry.get("unknown_version_candidate") is True:
            assert date.fromisoformat(entry["published_at"])
            assert entry["impact"] == "rce"
            assert entry["privileges_required"] == "N"


def test_bundled_catalog_has_reviewed_coverage_per_product() -> None:
    counts = Counter(entry["product"] for entry in load_catalog().entries)
    assert len(load_catalog().entries) == 226
    assert counts == {
        "apache_airflow": 11,
        "apache_spark": 1,
        "apache_hadoop_yarn": 1,
        "portainer": 1,
        "apache_zookeeper": 2,
        "clickhouse": 3,
        "docker_engine": 2,
        "elasticsearch": 6,
        "etcd": 1,
        "gitlab": 72,
        "grafana": 11,
        "grafana_enterprise": 1,
        "grafana_image_renderer": 1,
        "harbor": 2,
        "hashicorp_consul": 1,
        "hashicorp_vault": 1,
        "hashicorp_vault_enterprise": 1,
        "hashicorp_nomad": 1,
        "hashicorp_nomad_enterprise": 1,
        "jupyter_server": 1,
        "kubernetes": 1,
        "keycloak": 5,
        "jenkins": 2,
        "jenkins_plugin_allure": 1,
        "jenkins_plugin_wso2id_oauth": 1,
        "minio": 5,
        "mongodb": 8,
        "nexus_repository": 11,
        "netbox": 1,
        "opensearch": 1,
        "oracle_database": 2,
        "pgadmin": 1,
        "postgresql": 23,
        "proxmox_ve": 1,
        "qdrant": 5,
        "zabbix": 1,
        "veeam": 1,
        "splunk": 1,
        "graylog": 1,
        "fleetdm": 1,
        "rabbitmq": 4,
        "redis": 23,
        "valkey": 3,
        "wazuh_manager": 1,
        "wazuh_dashboard": 1,
    }
    assert Counter(entry["impact"] for entry in load_catalog().entries)["ssrf"] == 32
    assert Counter(entry["privileges_required"] for entry in load_catalog().entries) == {"N": 102, "L": 122, "H": 2}


@pytest.mark.parametrize(
    ("raw", "scheme", "expected"),
    [
        ("v1.27.5", "numeric", (1, 27, 5)),
        ("13.10.2-ee", "numeric", (13, 10, 2)),
        ("19.0.0.0.0", "numeric", (19, 0, 0, 0, 0)),
        ("9.6.24 (Ubuntu)", "numeric", (9, 6, 24)),
        ("8.2.7-rc1", "numeric", (8, 2, 7)),
        ("1.9.0-dev", "numeric", (1, 9, 0)),
        ("8.2.7+vendor.1", "numeric", (8, 2, 7)),
        ("18c", "oracle", (18, 0, 0, 0, 0)),
        ("RELEASE.2024-01-31T20-20-33Z", "minio_release", (2024, 1, 31, 20, 20, 33)),
        ("8", "numeric", None),
        ("8.x", "numeric", None),
        ("unknown", "numeric", None),
    ],
)
def test_version_normalizers(raw: str, scheme: str, expected: tuple[int, ...] | None) -> None:
    assert normalize_version(raw, scheme) == expected


@pytest.mark.parametrize(
    ("version", "affected", "expected"),
    [
        ("8.2.0", {"introduced": "8.2.0", "fixed": "8.2.7"}, True),
        ("8.2.6", {"introduced": "8.2.0", "fixed": "8.2.7"}, True),
        ("8.2.7", {"introduced": "8.2.0", "fixed": "8.2.7"}, False),
        ("8.2.7-rc1", {"introduced": "8.2.0", "fixed": "8.2.7"}, True),
        ("8.2.7+vendor.1", {"introduced": "8.2.0", "fixed": "8.2.7"}, False),
        ("8.1.9", {"introduced": "8.2.0", "fixed": "8.2.7"}, False),
        (
            "1.9.0-dev",
            {"introduced": "1.9.0-dev", "last_affected": "1.9.0-dev"},
            True,
        ),
        (
            "1.9.0-alpha",
            {"introduced": "1.9.0-dev", "last_affected": "1.9.0-dev"},
            False,
        ),
        ("v1.12.2", {"introduced": "1.12.0", "last_affected": "1.12.2"}, True),
        ("v1.12.3", {"introduced": "1.12.0", "last_affected": "1.12.2"}, False),
        ("garbage", {"introduced": "1.0", "fixed": "2.0"}, None),
    ],
)
def test_version_range_boundaries(version: str, affected: dict[str, str], expected: bool | None) -> None:
    assert version_in_range(version, affected) is expected


def test_multiple_ranges_and_stable_newest_first_order() -> None:
    catalog = load_catalog()
    gitlab = enumerate_record("gitlab", {"version": "13.9.5"}, catalog=catalog, confirmed=True)
    assert gitlab["status"] == "matched"
    assert [finding["id"] for finding in gitlab["findings"]] == [
        "CVE-2022-0249",
        "CVE-2021-22214",
        "CVE-2021-22205",
    ]
    fixed = enumerate_record("gitlab", {"version": "14.9.2"}, catalog=catalog, confirmed=True)
    assert fixed["status"] == "no_matches"


def test_ssrf_oracle_and_postgresql_boundaries() -> None:
    catalog = load_catalog()
    consul = enumerate_record("consul", {"version": "1.11.4"}, catalog=catalog, confirmed=True)
    assert [(finding["id"], finding["impact"]) for finding in consul["findings"]] == [("CVE-2022-29153", "ssrf")]
    assert enumerate_record("consul", {"version": "1.11.5"}, catalog=catalog, confirmed=True)["status"] == (
        "no_matches"
    )

    oracle = enumerate_record("oracle", {"server_version": "18c"}, catalog=catalog, confirmed=True)
    assert [finding["id"] for finding in oracle["findings"]] == ["CVE-2018-3259"]

    postgres = enumerate_record("postgres", {"server_version": "18.3"}, catalog=catalog, confirmed=True)
    assert [finding["id"] for finding in postgres["findings"]] == ["CVE-2026-6478"]
    assert enumerate_record("postgres", {"server_version": "18.4"}, catalog=catalog, confirmed=True)["status"] == (
        "no_matches"
    )


def test_minio_and_clickhouse_catalog_boundaries() -> None:
    catalog = load_catalog()
    minio_vulnerable = enumerate_record(
        "minio",
        {"version": "RELEASE.2023-03-13T19-46-17Z"},
        catalog=catalog,
        confirmed=True,
    )
    minio_fixed = enumerate_record(
        "minio",
        {"version": "RELEASE.2023-03-20T20-16-18Z"},
        catalog=catalog,
        confirmed=True,
    )
    clickhouse_vulnerable = enumerate_record(
        "clickhouse", {"server_version": "24.4.2.140"}, catalog=catalog, confirmed=True
    )
    clickhouse_fixed = enumerate_record("clickhouse", {"server_version": "24.4.2.141"}, catalog=catalog, confirmed=True)
    assert [finding["id"] for finding in minio_vulnerable["findings"]] == ["CVE-2023-28432"]
    assert minio_fixed["status"] == "no_matches"
    assert [finding["id"] for finding in clickhouse_vulnerable["findings"]] == ["CVE-2024-6873"]
    assert clickhouse_fixed["status"] == "no_matches"


@pytest.mark.parametrize(
    ("module", "payload", "cve_id", "fixed_payload"),
    [
        (
            "registry",
            {"is_nexus": True, "nexus_info": {"version": "3.68.0"}},
            "CVE-2024-4956",
            {"is_nexus": True, "nexus_info": {"version": "3.68.1"}},
        ),
        (
            "registry",
            {"is_nexus": True, "nexus_info": {"version": "3.14.0"}},
            "CVE-2019-7238",
            {"is_nexus": True, "nexus_info": {"version": "3.15.0"}},
        ),
        (
            "registry",
            {"is_nexus": True, "nexus_info": {"version": "3.90.2"}, "auth_required": False},
            "CVE-2026-3199",
            {"is_nexus": True, "nexus_info": {"version": "3.91.0"}, "auth_required": False},
        ),
        (
            "airflow",
            {"version": "2.9.2", "auth_required": False},
            "CVE-2024-39877",
            {"version": "2.9.3", "auth_required": False},
        ),
        (
            "clickhouse",
            {"server_version": "19.13.9"},
            "CVE-2019-16535",
            {"server_version": "19.14.0"},
        ),
        (
            "gitlab",
            {"version": "14.5.2"},
            "CVE-2022-0244",
            {"version": "14.5.3"},
        ),
        (
            "gitlab",
            {"version": "13.9.3", "auth_required": False},
            "CVE-2021-22192",
            {"version": "13.9.4", "auth_required": False},
        ),
        (
            "grafana",
            {"server_version": "9.5.16", "auth_required": False},
            "CVE-2024-1442",
            {"server_version": "9.5.17", "auth_required": False},
        ),
    ],
)
def test_new_catalog_entries_respect_fixed_boundaries(
    module: str,
    payload: dict[str, object],
    cve_id: str,
    fixed_payload: dict[str, object],
) -> None:
    catalog = load_catalog()
    vulnerable = enumerate_record(module, payload, catalog=catalog, confirmed=True)
    fixed = enumerate_record(module, fixed_payload, catalog=catalog, confirmed=True)
    assert cve_id in {finding["id"] for finding in vulnerable["findings"]}
    assert cve_id not in {finding["id"] for finding in fixed["findings"]}


def test_unknown_unsupported_and_unconfirmed_are_not_guessed() -> None:
    catalog = load_catalog()
    assert enumerate_record("grafana", {"server_version": None}, catalog=catalog, confirmed=True)["status"] == (
        "version_unknown"
    )
    assert enumerate_record("kafka", {}, catalog=catalog, confirmed=True)["reason"] == ("unsupported_version_detection")
    assert enumerate_record("grpc", {}, catalog=catalog, confirmed=True)["reason"] == ("unsupported_product_detection")
    assert enumerate_record("registry", {"is_registry": True}, catalog=catalog, confirmed=True)["status"] == (
        "unsupported"
    )
    assert enumerate_record("grafana", {"server_version": "8.2.6"}, catalog=catalog, confirmed=False)["findings"] == []


@pytest.mark.parametrize(
    ("condition_value", "expected_status"),
    [(None, "unknown"), (True, "met"), (False, "not_met")],
)
def test_airflow_example_dag_applicability_requires_exact_target_bound_evidence(
    condition_value: bool | None, expected_status: str
) -> None:
    condition_id = "airflow.cve_2024_45498_example_dag_present"
    payload: dict[str, object] = {
        "host": "qa.invalid",
        "port": 8080,
        "version": "2.10.0",
        "auth_required": False,
    }
    if condition_value is not None:
        payload["cve_condition_observations"] = {
            condition_id: {
                "value": condition_value,
                "source": "/api/v1/dags/read_dataset_event_from_classic",
                "module": "airflow",
                "host": "qa.invalid",
                "port": 8080,
                "scope": "confirmed_anonymous_api_access",
            }
        }

    result = enumerate_record("airflow", payload, catalog=load_catalog(), confirmed=True)
    assessment = next(item for item in result["assessments"] if item["id"] == "CVE-2024-45498")
    requirement = next(item for item in assessment["applicability"]["requirements"] if item["id"] == condition_id)
    assert requirement["status"] == expected_status

    if condition_value is True:
        payload["cve_condition_observations"] = {
            condition_id: {
                "value": True,
                "source": "/api/v1/dags/read_dataset_event_from_classic",
                "module": "airflow",
                "host": "other.invalid",
                "port": 8080,
                "scope": "confirmed_anonymous_api_access",
            }
        }
        result = enumerate_record("airflow", payload, catalog=load_catalog(), confirmed=True)
        assessment = next(item for item in result["assessments"] if item["id"] == "CVE-2024-45498")
        requirement = next(item for item in assessment["applicability"]["requirements"] if item["id"] == condition_id)
        assert requirement["status"] == "unknown"


def test_airflow_cve_2022_24288_example_dag_evidence_satisfies_only_its_condition() -> None:
    payload: dict[str, object] = {
        "host": "qa.invalid",
        "port": 8080,
        "version": "2.2.3",
        "auth_required": False,
        "cve_condition_observations": {
            "airflow.example_dags_present": {
                "value": True,
                "source": "/api/v1/dags/example_passing_params_via_test_command",
                "module": "airflow",
                "host": "qa.invalid",
                "port": 8080,
                "scope": "confirmed_anonymous_api_access",
            }
        },
    }

    result = enumerate_record("airflow", payload, catalog=load_catalog(), confirmed=True)
    assessment = next(item for item in result["assessments"] if item["id"] == "CVE-2022-24288")
    requirement = next(
        item for item in assessment["applicability"]["requirements"] if item["id"] == "airflow.example_dags_present"
    )
    assert requirement["status"] == "met"
    # DAG presence alone does not establish the vulnerable caller's access or
    # prove that command execution works.
    assert assessment["applicability"]["status"] == "unknown"
    assert assessment["applicability"]["vulnerability_confirmed"] is False


@pytest.mark.parametrize(
    ("feature_enabled", "user_sync_enabled", "expected_status"),
    [
        (True, True, "conditions_met"),
        (False, True, "not_applicable"),
        (True, False, "not_applicable"),
        (None, True, "unknown"),
    ],
)
def test_grafana_enterprise_scim_cve_requires_feature_and_user_sync(
    feature_enabled: bool | None,
    user_sync_enabled: bool | None,
    expected_status: str,
) -> None:
    observations: dict[str, dict[str, object]] = {}
    for condition_id, value, source in (
        ("grafana.scim_feature_enabled", feature_enabled, "feature_toggles.enableSCIM"),
        ("grafana.scim_user_sync_enabled", user_sync_enabled, "auth.scim.user_sync_enabled"),
    ):
        if value is not None:
            observations[condition_id] = {
                "value": value,
                "source": f"GET /api/admin/settings {source}",
                "module": "grafana",
                "host": "grafana.qa.invalid",
                "port": 3000,
                "scope": "selected_server",
            }
    payload: dict[str, object] = {
        "host": "grafana.qa.invalid",
        "port": 3000,
        "server_version": "12.0.0",
        "edition": "enterprise",
        "auth_required": False,
        "cve_condition_observations": observations,
    }
    result = enumerate_record("grafana", payload, catalog=load_catalog(), confirmed=True)
    assessment = next(item for item in result["assessments"] if item["id"] == "CVE-2025-41115")
    assert assessment["applicability"]["status"] == expected_status
    assert assessment["applicability"]["vulnerability_confirmed"] is False


def test_grafana_dashboard_api_discovery_is_target_bound_applicability_only():
    payload: dict[str, object] = {
        "host": "grafana.qa.invalid",
        "port": 3000,
        "server_version": "11.6.0",
        "edition": "oss",
        "auth_required": True,
        "cve_condition_observations": {
            "grafana.dashboard_api_enabled": {
                "value": True,
                "source": "/apis/dashboard.grafana.app/v0alpha1/ APIResourceList",
                "module": "grafana",
                "host": "grafana.qa.invalid",
                "port": 3000,
                "scope": "selected_endpoint",
            }
        },
    }
    result = enumerate_record("grafana", payload, catalog=load_catalog(), confirmed=True, credentials_provided=True)
    assessment = next(row for row in result["assessments"] if row["id"] == "CVE-2025-3260")
    requirement = next(
        row for row in assessment["applicability"]["requirements"] if row["id"] == "grafana.dashboard_api_enabled"
    )
    assert assessment["assessment"] == "version_candidate"
    assert requirement["status"] == "met"
    assert assessment["applicability"]["status"] == "conditions_met"
    assert assessment["applicability"]["vulnerability_confirmed"] is False
    assert assessment["verification"]["status"] == "not_checked"


def test_grafana_external_auth_identity_is_applicability_only():
    payload: dict[str, object] = {
        "host": "grafana.qa.invalid",
        "port": 3000,
        "server_version": "5.2.2",
        "edition": "oss",
        "auth_required": True,
        "cve_condition_observations": {
            "grafana.ldap_or_oauth_identity_present": {
                "value": True,
                "source": "GET /api/users?perpage=1000&page=1 authLabels",
                "module": "grafana",
                "host": "grafana.qa.invalid",
                "port": 3000,
                "scope": "selected_server",
            }
        },
    }
    result = enumerate_record("grafana", payload, catalog=load_catalog(), confirmed=True, credentials_provided=True)
    assessment = next(row for row in result["assessments"] if row["id"] == "CVE-2018-15727")
    requirement = next(
        row
        for row in assessment["applicability"]["requirements"]
        if row["id"] == "grafana.ldap_or_oauth_identity_present"
    )
    assert assessment["assessment"] == "version_candidate"
    assert requirement["status"] == "met"
    assert assessment["applicability"]["status"] == "conditions_met"
    assert assessment["applicability"]["vulnerability_confirmed"] is False
    assert assessment["verification"]["status"] == "not_checked"


@pytest.mark.parametrize(
    ("condition_value", "observed_host", "expected_status"),
    [
        (True, "qa.invalid", "met"),
        (False, "qa.invalid", "not_met"),
        (True, "other.invalid", "unknown"),
    ],
)
def test_opensearch_idp_role_claim_condition_requires_target_bound_config_evidence(
    condition_value, observed_host, expected_status
):
    payload: dict[str, object] = {
        "host": "qa.invalid",
        "port": 9200,
        "server_version": "2.4.1",
        "vendor": "opensearch",
        "auth_required": True,
        "provided_credentials_ok": True,
        "cve_condition_observations": {
            "opensearch.idp_role_claim_extraction_enabled": {
                "value": condition_value,
                "source": "GET /_plugins/_security/api/securityconfig.config.dynamic.authc",
                "module": "elastic",
                "host": observed_host,
                "port": 9200,
                "scope": "selected_opensearch_cluster",
            }
        },
    }
    result = enumerate_record("elastic", payload, catalog=load_catalog(), confirmed=True)
    finding = next(row for row in result["assessments"] if row["id"] == "CVE-2023-23612")
    requirement = next(
        row
        for row in finding["applicability"]["requirements"]
        if row["id"] == "opensearch.idp_role_claim_extraction_enabled"
    )
    assert requirement["status"] == expected_status
    assert finding["applicability"]["vulnerability_confirmed"] is False
    remaining = [
        row
        for row in finding["applicability"]["requirements"]
        if row["id"]
        in {
            "opensearch.idp_allows_whitespace_in_role_names",
            "opensearch.trimmed_role_collision_or_creation_available",
        }
    ]
    assert [row["status"] for row in remaining] == ["unknown", "unknown"]
    assert finding["applicability"]["status"] == ("not_applicable" if expected_status == "not_met" else "unknown")


def test_nexus_affected_repository_inventory_is_applicability_only():
    payload: dict[str, object] = {
        "host": "nexus.qa.invalid",
        "port": 8081,
        "is_nexus": True,
        "is_registry": True,
        "nexus_info": {"version": "3.90.0"},
        "auth_required": True,
        "cve_condition_observations": {
            "nexus.affected_hosted_repository_present": {
                "value": True,
                "source": "GET /service/rest/v1/repositories (browse-visible repository catalogue)",
                "module": "nexus",
                "host": "nexus.qa.invalid",
                "port": 8081,
                "scope": "request_context_visible_repository_inventory",
            },
            "nexus_repository_read_permission": {
                "value": True,
                "source": "GET /service/rest/v1/repositories (browse-visible repository catalogue)",
                "module": "nexus",
                "host": "nexus.qa.invalid",
                "port": 8081,
                "scope": "request_context_visible_repository_inventory",
            },
        },
    }

    result = enumerate_record("nexus", payload, catalog=load_catalog(), confirmed=True, credentials_provided=True)
    assessment = next(row for row in result["assessments"] if row["id"] == "CVE-2026-14504")
    requirement = next(
        row
        for row in assessment["applicability"]["requirements"]
        if row["id"] == "nexus.affected_hosted_repository_present"
    )
    assert assessment["assessment"] == "version_candidate"
    assert requirement["status"] == "met"
    assert assessment["applicability"]["status"] == "conditions_met"
    assert assessment["applicability"]["vulnerability_confirmed"] is False
    assert assessment["verification"]["status"] == "not_checked"


@pytest.mark.parametrize(
    ("condition_value", "expected_status"),
    [(None, "unknown"), (True, "met"), (False, "not_met")],
)
def test_consul_redirect_applicability_requires_target_bound_check_evidence(
    condition_value: bool | None, expected_status: str
) -> None:
    condition_id = "consul.http_health_check_redirects_enabled"
    payload: dict[str, object] = {"host": "qa.invalid", "port": 8500, "version": "1.11.4"}
    if condition_value is not None:
        payload["cve_condition_observations"] = {
            condition_id: {
                "value": condition_value,
                "source": "GET /v1/agent/checks HTTP check definitions",
                "module": "consul",
                "host": "qa.invalid",
                "port": 8500,
                "scope": "selected_local_agent",
            }
        }
    result = enumerate_record("consul", payload, catalog=load_catalog(), confirmed=True)
    assessment = next(item for item in result["assessments"] if item["id"] == "CVE-2022-29153")
    requirement = next(item for item in assessment["applicability"]["requirements"] if item["id"] == condition_id)
    assert requirement["status"] == expected_status

    if condition_value is True:
        payload["cve_condition_observations"] = {
            condition_id: {
                "value": True,
                "source": "GET /v1/agent/checks HTTP check definitions",
                "module": "consul",
                "host": "other.invalid",
                "port": 8500,
                "scope": "selected_local_agent",
            }
        }
        result = enumerate_record("consul", payload, catalog=load_catalog(), confirmed=True)
        assessment = next(item for item in result["assessments"] if item["id"] == "CVE-2022-29153")
        requirement = next(item for item in assessment["applicability"]["requirements"] if item["id"] == condition_id)
        assert requirement["status"] == "unknown"


@pytest.mark.parametrize(
    ("observations", "expected"),
    [
        (
            {},
            {
                "elasticsearch.custom_inference_configured": "unknown",
                "elasticsearch.custom_inference_secret_configured": "unknown",
                "elasticsearch.inference_execution_allowed": "unknown",
            },
        ),
        (
            {
                "elasticsearch.custom_inference_configured": True,
                "elasticsearch.custom_inference_secret_configured": True,
                "elasticsearch.inference_execution_allowed": True,
            },
            {
                "elasticsearch.custom_inference_configured": "met",
                "elasticsearch.custom_inference_secret_configured": "met",
                "elasticsearch.inference_execution_allowed": "met",
            },
        ),
        (
            {
                "elasticsearch.custom_inference_configured": True,
                "elasticsearch.custom_inference_secret_configured": False,
                "elasticsearch.inference_execution_allowed": True,
            },
            {
                "elasticsearch.custom_inference_configured": "met",
                "elasticsearch.custom_inference_secret_configured": "not_met",
                "elasticsearch.inference_execution_allowed": "met",
            },
        ),
    ],
)
def test_elasticsearch_custom_inference_cve_requires_all_target_bound_facts(observations, expected) -> None:
    payload: dict[str, object] = {
        "host": "es.qa.invalid",
        "port": 9200,
        "vendor": "elasticsearch",
        "server_version": "8.19.18",
        "auth_required": True,
    }
    sources = {
        "elasticsearch.custom_inference_configured": "/_inference.endpoints[].service",
        "elasticsearch.custom_inference_secret_configured": "/_inference.endpoints[].service_settings.secret_parameters",
        "elasticsearch.inference_execution_allowed": "/_security/user/_privileges.cluster",
    }
    if observations:
        payload["cve_condition_observations"] = {
            condition_id: {
                "value": value,
                "source": sources[condition_id],
                "module": "elastic",
                "host": "es.qa.invalid",
                "port": 9200,
                "scope": "selected_identity" if condition_id.endswith("execution_allowed") else "selected_cluster",
            }
            for condition_id, value in observations.items()
        }
    result = enumerate_record(
        "elastic",
        payload,
        catalog=load_catalog(),
        confirmed=True,
        credentials_provided=True,
    )
    assessment = next(item for item in result["assessments"] if item["id"] == "CVE-2026-78607")
    requirement_statuses = {
        requirement["id"]: requirement["status"]
        for requirement in assessment["applicability"]["requirements"]
        if requirement["id"].startswith("elasticsearch.")
    }
    assert requirement_statuses == expected
    if all(status == "met" for status in expected.values()):
        assert assessment["applicability"]["status"] == "conditions_met"
    else:
        assert (
            assessment["applicability"]["status"] == "unknown"
            if "unknown" in expected.values()
            else (assessment["applicability"]["status"] == "not_applicable")
        )


@pytest.mark.parametrize(
    ("cve_id", "condition_id", "version", "condition_value", "expected_status"),
    [
        ("CVE-2023-44981", "zookeeper.quorum_sasl_enabled", "3.8.1", True, "met"),
        ("CVE-2023-44981", "zookeeper.quorum_sasl_enabled", "3.8.1", False, "not_met"),
        ("CVE-2018-8012", "zookeeper.quorum_configuration_present", "3.4.9", True, "met"),
        ("CVE-2018-8012", "zookeeper.quorum_configuration_present", "3.4.9", False, "not_met"),
    ],
)
def test_zookeeper_quorum_applicability_requires_target_bound_conf_evidence(
    cve_id: str, condition_id: str, version: str, condition_value: bool, expected_status: str
) -> None:
    payload = {
        "host": "zk.qa.invalid",
        "port": 2181,
        "version": version,
        "cve_condition_observations": {
            condition_id: {
                "value": condition_value,
                "source": "ZooKeeper 4LW conf",
                "module": "zookeeper",
                "host": "zk.qa.invalid",
                "port": 2181,
                "scope": "selected_server",
            }
        },
    }
    result = enumerate_record("zookeeper", payload, catalog=load_catalog(), confirmed=True)
    assessment = next(item for item in result["assessments"] if item["id"] == cve_id)
    requirement = next(item for item in assessment["applicability"]["requirements"] if item["id"] == condition_id)
    assert requirement["status"] == expected_status

    payload["cve_condition_observations"] = {
        condition_id: {
            "value": condition_value,
            "source": "ZooKeeper 4LW conf",
            "module": "zookeeper",
            "host": "another.invalid",
            "port": 2181,
            "scope": "selected_server",
        }
    }
    result = enumerate_record("zookeeper", payload, catalog=load_catalog(), confirmed=True)
    assessment = next(item for item in result["assessments"] if item["id"] == cve_id)
    requirement = next(item for item in assessment["applicability"]["requirements"] if item["id"] == condition_id)
    assert requirement["status"] == "unknown"


@pytest.mark.parametrize(
    ("cve_id", "condition_id", "version"),
    [
        ("CVE-2026-11933", "mongodb.server_side_javascript_enabled", "8.3.3"),
        ("CVE-2026-82067", "mongodb.authorization_disabled_by_config", "7.0.40"),
        ("CVE-2026-82070", "mongodb.monitoring_privilege", "7.0.39"),
        ("CVE-2026-82071", "mongodb.collection_write_privilege", "8.3.8"),
    ],
)
@pytest.mark.parametrize(
    ("condition_value", "expected_status"),
    [(None, "unknown"), (True, "met"), (False, "not_met")],
)
def test_mongodb_applicability_requires_target_bound_config_or_privilege_evidence(
    cve_id: str,
    condition_id: str,
    version: str,
    condition_value: bool | None,
    expected_status: str,
) -> None:
    payload: dict[str, object] = {"host": "mongo.qa.invalid", "port": 27017, "version": version}
    if condition_value is not None:
        payload["cve_condition_observations"] = {
            condition_id: {
                "value": condition_value,
                "source": "MongoDB read-only command",
                "module": "mongodb",
                "host": "mongo.qa.invalid",
                "port": 27017,
                "scope": "selected_server_or_identity",
            }
        }
    result = enumerate_record("mongodb", payload, catalog=load_catalog(), confirmed=True, credentials_provided=True)
    assessment = next(item for item in result["assessments"] if item["id"] == cve_id)
    requirement = next(item for item in assessment["applicability"]["requirements"] if item["id"] == condition_id)
    assert requirement["status"] == expected_status

    if condition_value is True:
        payload["cve_condition_observations"] = {
            condition_id: {
                "value": True,
                "source": "MongoDB read-only command",
                "module": "mongodb",
                "host": "other.mongo.invalid",
                "port": 27017,
                "scope": "selected_server_or_identity",
            }
        }
        result = enumerate_record("mongodb", payload, catalog=load_catalog(), confirmed=True, credentials_provided=True)
        assessment = next(item for item in result["assessments"] if item["id"] == cve_id)
        requirement = next(item for item in assessment["applicability"]["requirements"] if item["id"] == condition_id)
        assert requirement["status"] == "unknown"


@pytest.mark.parametrize(
    ("condition_value", "expected_status"),
    [(None, "unknown"), (True, "met"), (False, "not_met")],
)
def test_gitlab_duo_applicability_uses_only_target_bound_instance_setting(
    condition_value: bool | None, expected_status: str
) -> None:
    condition_id = "gitlab.duo_agent_platform_enabled"
    payload: dict[str, object] = {
        "host": "qa.invalid",
        "port": 443,
        "version": "18.10.5",
        "auth_required": False,
    }
    if condition_value is not None:
        payload["cve_condition_observations"] = {
            condition_id: {
                "value": condition_value,
                "source": "/api/v4/application/settings.duo_agent_platform_enabled",
                "module": "gitlab",
                "host": "qa.invalid",
                "port": 443,
                "scope": "instance_application_settings",
            }
        }

    result = enumerate_record("gitlab", payload, catalog=load_catalog(), confirmed=True)
    assessment = next(item for item in result["assessments"] if item["id"] == "CVE-2026-75871")
    requirement = next(item for item in assessment["applicability"]["requirements"] if item["id"] == condition_id)
    assert requirement["status"] == expected_status
    user_access = next(
        item
        for item in assessment["applicability"]["requirements"]
        if item["id"] == "gitlab.duo_agent_platform_available"
    )
    assert user_access["status"] == "unknown"
    if condition_value is True:
        assert assessment["applicability"]["status"] == "unknown"
    elif condition_value is False:
        assert assessment["applicability"]["status"] == "not_applicable"

    if condition_value is True:
        payload["cve_condition_observations"] = {
            condition_id: {
                "value": True,
                "source": "/api/v4/application/settings.duo_agent_platform_enabled",
                "module": "gitlab",
                "host": "another.invalid",
                "port": 443,
                "scope": "instance_application_settings",
            }
        }
        result = enumerate_record("gitlab", payload, catalog=load_catalog(), confirmed=True)
        assessment = next(item for item in result["assessments"] if item["id"] == "CVE-2026-75871")
        requirement = next(item for item in assessment["applicability"]["requirements"] if item["id"] == condition_id)
        assert requirement["status"] == "unknown"


@pytest.mark.parametrize(
    ("condition_value", "observation_host", "expected_status"),
    [
        (None, "qa.invalid", "unknown"),
        (True, "qa.invalid", "met"),
        (False, "qa.invalid", "not_met"),
        (True, "another.invalid", "unknown"),
    ],
)
def test_gitlab_premium_subscription_uses_target_bound_license_fact(
    condition_value: bool | None, observation_host: str, expected_status: str
) -> None:
    payload: dict[str, object] = {
        "host": "qa.invalid",
        "port": 443,
        "version": "14.8.6",
        "auth_required": False,
    }
    if condition_value is not None:
        payload["cve_condition_observations"] = {
            "gitlab.premium_subscription": {
                "value": condition_value,
                "source": "/api/v4/license.plan",
                "module": "gitlab",
                "host": observation_host,
                "port": 443,
                "scope": "instance_license",
            }
        }

    result = enumerate_record("gitlab", payload, catalog=load_catalog(), confirmed=True)
    assessment = next(item for item in result["assessments"] if item["id"] == "CVE-2022-1680")
    requirement = next(
        item for item in assessment["applicability"]["requirements"] if item["id"] == "gitlab.premium_subscription"
    )
    assert requirement["status"] == expected_status


@pytest.mark.parametrize(
    ("condition_value", "observation_host", "expected_status"),
    [
        (None, "qa.invalid", "unknown"),
        (True, "qa.invalid", "met"),
        (True, "another.invalid", "unknown"),
    ],
)
def test_gitlab_mirror_permission_uses_target_bound_positive_only_fact(
    condition_value: bool | None, observation_host: str, expected_status: str
) -> None:
    condition_id = "gitlab.project_maintainers_can_configure_mirroring"
    payload: dict[str, object] = {
        "host": "qa.invalid",
        "port": 443,
        "version": "13.1.9",
        "auth_required": False,
    }
    if condition_value is not None:
        payload["cve_condition_observations"] = {
            condition_id: {
                "value": condition_value,
                "source": "/api/v4/application/settings.mirror_available",
                "module": "gitlab",
                "host": observation_host,
                "port": 443,
                "scope": "instance_application_settings",
            }
        }

    result = enumerate_record("gitlab", payload, catalog=load_catalog(), confirmed=True)
    assessment = next(item for item in result["assessments"] if item["id"] == "CVE-2020-13309")
    requirement = next(item for item in assessment["applicability"]["requirements"] if item["id"] == condition_id)
    assert requirement["status"] == expected_status
    assert assessment["applicability"]["vulnerability_confirmed"] is False


@pytest.mark.parametrize(
    ("condition_value", "observation_host", "expected_status"),
    [
        (None, "qa.invalid", "unknown"),
        (True, "qa.invalid", "met"),
        (True, "another.invalid", "unknown"),
    ],
)
def test_jenkins_cli_endpoint_uses_target_bound_positive_only_fact(
    condition_value: bool | None, observation_host: str, expected_status: str
) -> None:
    condition_id = "jenkins.cli_endpoint_available"
    payload: dict[str, object] = {
        "host": "qa.invalid",
        "port": 8080,
        "version": "2.441",
        "auth_required": False,
    }
    if condition_value is not None:
        payload["cve_condition_observations"] = {
            condition_id: {
                "value": condition_value,
                "source": "GET /cli (Jenkins CLI page)",
                "module": "jenkins",
                "host": observation_host,
                "port": 8080,
                "scope": "selected_jenkins_controller",
            }
        }

    result = enumerate_record("jenkins", payload, catalog=load_catalog(), confirmed=True)
    assessment = next(item for item in result["assessments"] if item["id"] == "CVE-2024-23897")
    requirement = next(item for item in assessment["applicability"]["requirements"] if item["id"] == condition_id)
    assert requirement["status"] == expected_status
    assert assessment["applicability"]["vulnerability_confirmed"] is False


@pytest.mark.parametrize(
    ("module", "payload", "expected"),
    [
        ("clickhouse", {"server_version": None}, {"CVE-2024-6873"}),
        (
            "qdrant",
            {"version": "unknown"},
            {"CVE-2024-3829", "CVE-2024-3584", "CVE-2024-3078", "CVE-2024-2221"},
        ),
        ("redis", {"server_version": "7.x"}, {"CVE-2023-41056"}),
        ("keycloak", {"version": None}, {"CVE-2026-18963"}),
    ],
)
def test_confirmed_unknown_version_shows_recent_network_cves_as_speculative(
    module: str, payload: dict[str, object], expected: set[str]
) -> None:
    result = enumerate_record(module, payload, catalog=load_catalog(), confirmed=True, as_of=date(2026, 10, 6))
    assert result["status"] == "version_unknown"
    assert {item["id"] for item in result["findings"]} == expected
    assert all(item["version_assessment"] == "unknown" for item in result["findings"])
    assert all(item["detected_version"] is None for item in result["findings"])
    assert all(item["access_basis"] == "network" for item in result["findings"])
    assert all(item["privileges_required"] == "N" for item in result["findings"])
    lines = render_finding_lines({"cve_enumeration": result}, label=module.upper(), host="127.0.0.1", port=1234)
    assert len(lines) == len(expected) + 1
    assert all("[!] Possibly CVE-" in line and "version unknown" not in line for line in lines[1:])
    assert "\x1b[" not in "".join(lines)


def test_unknown_version_fallback_respects_publication_window_and_product_identity() -> None:
    catalog = load_catalog()
    redis = {"server_version": None}
    assert enumerate_record("redis", redis, catalog=catalog, confirmed=True, as_of=date(2028, 1, 9))["findings"]
    assert not enumerate_record("redis", redis, catalog=catalog, confirmed=True, as_of=date(2028, 1, 10))["findings"]
    assert not enumerate_record("redis", redis, catalog=catalog, confirmed=False, as_of=date(2026, 10, 6))["findings"]
    assert not enumerate_record(
        "redis", {"implementation": "valkey", "server_version": None}, catalog=catalog, confirmed=True
    )["findings"]
    unidentified = enumerate_record(
        "redis", {"implementation": None, "server_version": None}, catalog=catalog, confirmed=True
    )
    assert unidentified["status"] == "unsupported"
    assert unidentified["reason"] == "unsupported_product_detection"
    assert unidentified["products"] == []
    assert unidentified["findings"] == []
    identified = enumerate_record(
        "redis", {"implementation": "redis", "server_version": None}, catalog=catalog, confirmed=True
    )
    assert identified["status"] == "version_unknown"
    assert {item["product"] for item in identified["findings"]} == {"redis"}
    assert [
        item["id"]
        for item in enumerate_record("keycloak", {"version": None}, catalog=catalog, confirmed=True)["findings"]
    ] == ["CVE-2026-18963"]
    nexus_ids = {
        item["id"]
        for item in enumerate_record("nexus", {"is_nexus": True}, catalog=catalog, confirmed=True)["findings"]
    }
    assert "CVE-2024-4956" in nexus_ids
    assert "CVE-2026-77124" not in nexus_ids  # Requires elevated privileges.
    assert not enumerate_record("kafka", {}, catalog=catalog, confirmed=True)["findings"]
    assert not enumerate_record("grpc", {}, catalog=catalog, confirmed=True)["findings"]
    probable = enumerate_record(
        "demo",
        {},
        catalog=catalog,
        confirmed=True,
        resolver=lambda _payload: [DetectedProduct("redis", "Redis", None, "probable")],
    )
    assert not probable["findings"]


def test_unknown_version_recency_uses_publication_date_or_conservative_cve_year() -> None:
    base = next(item for item in load_catalog().entries if item["id"] == "CVE-2026-18963")
    entries = tuple(
        {**base, "id": cve_id, "published_at": published_at, "title": cve_id}
        for cve_id, published_at in (
            ("CVE-2020-10000", "2022-10-05"),
            ("CVE-2020-10001", "2022-10-06"),
            ("CVE-2020-10002", "2026-10-07"),
            ("CVE-2022-10003", None),
            ("CVE-2023-10004", None),
        )
    )
    catalog = CveCatalog(version="test", entries=entries)
    result = enumerate_record("keycloak", {"version": None}, catalog=catalog, confirmed=True, as_of=date(2026, 10, 6))
    assert {item["id"] for item in result["findings"]} == {"CVE-2020-10001", "CVE-2023-10004"}
    assert {item["recency_basis"] for item in result["findings"]} == {"published_at", "cve_id_year"}


def test_unknown_version_low_privilege_requires_access_and_keeps_products_separate() -> None:
    catalog = load_catalog()
    payload = {"implementation": "valkey", "server_version": None, "auth_required": True}
    without = enumerate_record("redis", payload, catalog=catalog, confirmed=True)
    with_credentials = enumerate_record("redis", payload, catalog=catalog, confirmed=True, credentials_provided=True)
    anonymous = enumerate_record("redis", {**payload, "auth_required": False}, catalog=catalog, confirmed=True)
    assert without["findings"] == []
    assert with_credentials["findings"]
    assert {item["id"] for item in with_credentials["findings"]} == {item["id"] for item in anonymous["findings"]}
    assert all(
        item["product"] == "valkey" and item["privileges_required"] == "L" for item in with_credentials["findings"]
    )
    assert all(item["access_basis"] == "provided_credentials" for item in with_credentials["findings"])
    assert all(item["access_basis"] == "anonymous_access" for item in anonymous["findings"])


@pytest.mark.parametrize(("value", "expected_status"), [(True, "met"), (False, "not_met")])
def test_valkey_lua_cve_uses_target_bound_acl_dryrun_evidence(value: bool, expected_status: str) -> None:
    payload = {
        "host": "qa.invalid",
        "port": 6379,
        "implementation": "valkey",
        "server_version": "7.2.10",
        "auth_required": True,
        "cve_condition_observations": {
            "valkey.lua_script_command_allowed": {
                "value": value,
                "source": "ACL DRYRUN EVAL/EVALSHA",
                "module": "redis",
                "implementation": "valkey",
                "host": "qa.invalid",
                "port": 6379,
                "scope": "selected_identity",
            }
        },
    }

    result = enumerate_record(
        "redis",
        payload,
        catalog=load_catalog(),
        confirmed=True,
        credentials_provided=True,
    )

    matches = [item for item in result["findings"] if item["id"] == "CVE-2025-49844"]
    if expected_status == "not_met":
        assert matches == []
        return
    finding = matches[0]
    requirement = next(
        item for item in finding["applicability"]["requirements"] if item["id"] == "valkey.lua_script_command_allowed"
    )
    assert requirement["status"] == expected_status
    assert finding["verification"]["status"] == "not_checked"


@pytest.mark.parametrize(
    ("cve_id", "condition_id", "version", "value", "expected_status"),
    [
        (
            "CVE-2023-36824",
            "redis.getkeys_or_acl_condition",
            "7.0.1",
            True,
            "met",
        ),
        (
            "CVE-2026-23479",
            "redis.blocked_client_flow_available",
            "7.2.0",
            True,
            "met",
        ),
        (
            "CVE-2026-23479",
            "redis.blocked_client_flow_available",
            "7.2.0",
            False,
            "not_met",
        ),
    ],
)
def test_redis_cve_prerequisite_evidence_never_confirms_exploitation(
    cve_id: str,
    condition_id: str,
    version: str,
    value: bool,
    expected_status: str,
) -> None:
    payload = {
        "host": "redis.qa.invalid",
        "port": 6379,
        "implementation": "redis",
        "server_version": version,
        "auth_required": True,
        "cve_condition_observations": {
            condition_id: {
                "value": value,
                "source": "read-only Redis prerequisite evidence",
                "module": "redis",
                "implementation": "redis",
                "host": "redis.qa.invalid",
                "port": 6379,
                "scope": "selected_identity_or_server_configuration",
            }
        },
    }
    result = enumerate_record(
        "redis",
        payload,
        catalog=load_catalog(),
        confirmed=True,
        credentials_provided=True,
    )
    assessment = next(item for item in result["assessments"] if item["id"] == cve_id)
    requirement = next(item for item in assessment["applicability"]["requirements"] if item["id"] == condition_id)
    assert requirement["status"] == expected_status
    assert assessment["verification"]["status"] == "not_checked"


def test_redis_blocked_client_race_stays_unknown_when_read_only_config_is_unavailable() -> None:
    result = enumerate_record(
        "redis",
        {
            "host": "redis.qa.invalid",
            "port": 6379,
            "implementation": "redis",
            "server_version": "7.2.0",
            "auth_required": True,
        },
        catalog=load_catalog(),
        confirmed=True,
        credentials_provided=True,
    )
    assessment = next(item for item in result["assessments"] if item["id"] == "CVE-2026-23479")
    requirement = next(
        item
        for item in assessment["applicability"]["requirements"]
        if item["id"] == "redis.blocked_client_flow_available"
    )
    assert requirement["status"] == "unknown"
    assert assessment["verification"]["status"] == "not_checked"


def test_known_version_match_keeps_matched_status_with_another_unknown_product() -> None:
    result = enumerate_record(
        "demo",
        {},
        catalog=load_catalog(),
        confirmed=True,
        as_of=date(2026, 10, 6),
        resolver=lambda _payload: [
            DetectedProduct("grafana", "Grafana", "8.2.6"),
            DetectedProduct("redis", "Redis", None),
        ],
    )
    assert result["status"] == "matched"
    assert {"CVE-2021-43798", "CVE-2023-41056"} <= {finding["id"] for finding in result["findings"]}


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("23.9.0", set()),
        ("24.0.4", set()),
        ("24.0.5", set()),
        ("25.0.0", set()),
        ("26.0.0", {"CVE-2026-18963"}),
        ("26.4.14", {"CVE-2026-18963"}),
        ("26.4.15", set()),
        ("26.5.7", {"CVE-2026-18963"}),
        ("26.6.5", {"CVE-2026-18963"}),
        ("26.6.6", set()),
        ("26.7.1", {"CVE-2026-18963"}),
        ("26.7.2", set()),
    ],
)
def test_keycloak_new_cve_version_boundaries(version: str, expected: set[str]) -> None:
    result = enumerate_record(
        "keycloak",
        {"version": version, "auth_required": True},
        catalog=load_catalog(),
        confirmed=True,
        credentials_provided=False,
    )
    assert {item["id"] for item in result["findings"]} == expected


def test_keycloak_low_privilege_admin_cve_requires_verified_credentials() -> None:
    catalog = load_catalog()
    vulnerable = enumerate_record(
        "keycloak",
        {"version": "24.0.4", "auth_required": True},
        catalog=catalog,
        confirmed=True,
        credentials_provided=True,
    )
    fixed = enumerate_record(
        "keycloak",
        {"version": "24.0.5", "auth_required": True},
        catalog=catalog,
        confirmed=True,
        credentials_provided=True,
    )
    assert "CVE-2024-3656" in {item["id"] for item in vulnerable["findings"]}
    assert "CVE-2024-3656" not in {item["id"] for item in fixed["findings"]}


def test_qdrant_vendor_range_includes_18_and_excludes_fixed_19() -> None:
    catalog = load_catalog()
    vulnerable = enumerate_record("qdrant", {"version": "1.8.4"}, catalog=catalog, confirmed=True)
    fixed = enumerate_record("qdrant", {"version": "1.9.0"}, catalog=catalog, confirmed=True)
    assert "CVE-2024-2221" in {item["id"] for item in vulnerable["findings"]}
    assert "CVE-2024-2221" not in {item["id"] for item in fixed["findings"]}


def test_unknown_version_finding_colors_match_airflow_baseline() -> None:
    class ConsoleStub:
        def __init__(self) -> None:
            self.lines: list[str] = []

        def _paint(self, value: str, color: str, _stream: object) -> str:
            return f"<{color}>{value}</{color}>"

        def plain(self, value: str) -> None:
            self.lines.append(value)

    result = enumerate_record(
        "redis", {"server_version": None}, catalog=load_catalog(), confirmed=True, as_of=date(2026, 10, 6)
    )
    lines = render_finding_lines({"cve_enumeration": result}, label="REDIS", host="127.0.0.1", port=6379)
    console = ConsoleStub()
    assert all(render_colored_marker_line(console, line, tag="REDIS") for line in lines)
    assert "<white>CVE's Enumeration</white>" in console.lines[0]
    assert "<yellow>[!]</yellow>" in console.lines[1]
    assert "<yellow>Possibly CVE-2023-41056 may affect this service" in console.lines[1]
    known = enumerate_record("clickhouse", {"server_version": "24.4.2.140"}, catalog=load_catalog(), confirmed=True)
    known_line = render_finding_lines({"cve_enumeration": known}, label="CLICKHOUSE", host="127.0.0.1", port=9000)[1]
    assert render_colored_marker_line(console, known_line, tag="CLICKHOUSE")
    assert "<true_red>[!]</true_red>" in console.lines[-1]
    assert "<orange>CVE-2024-6873 potentially affected" in console.lines[-1]


def test_known_version_remains_red_and_no_color_output_is_plain(capsys: pytest.CaptureFixture[str]) -> None:
    matched = enumerate_record("clickhouse", {"server_version": "24.4.2.140"}, catalog=load_catalog(), confirmed=True)
    unknown = enumerate_record("keycloak", {"version": None}, catalog=load_catalog(), confirmed=True)
    known_line = render_finding_lines({"cve_enumeration": matched}, label="CLICKHOUSE", host="host", port=9000)[1]
    unknown_line = render_finding_lines({"cve_enumeration": unknown}, label="KEYCLOAK", host="host", port=8080)[1]
    assert "[!] CVE-2024-6873 potentially affected" in known_line
    assert "[!] Possibly CVE-2026-18963 may affect this service" in unknown_line
    console = Console(no_color=True)
    assert render_colored_marker_line(console, known_line, tag="CLICKHOUSE")
    assert render_colored_marker_line(console, unknown_line, tag="KEYCLOAK")
    output = capsys.readouterr().out
    assert "\x1b[" not in output
    assert known_line in output and unknown_line in output


def test_qdrant_privileged_endpoint_check_remains_additional_evidence_without_access() -> None:
    result = enumerate_record(
        "qdrant",
        {
            "version": "1.15.5",
            "ghsa_f632_vm87_2m2f": {
                "id": "GHSA-f632-vm87-2m2f",
                "cve": "CVE-2026-25628",
                "endpoint": "/logger",
                "affected_range": ">=1.9.3,<1.15.6",
                "version": "1.15.5",
                "version_affected": True,
                "logger_reachable": True,
                "logger_blocked": False,
                "assessment": "potentially_vulnerable",
            },
        },
        catalog=load_catalog(),
        confirmed=True,
    )
    assert result["findings"] == []
    assert result["status"] == "no_matches"
    assert result["additional_evidence"] == [
        {
            "id": "CVE-2026-25628",
            "advisory_id": "GHSA-f632-vm87-2m2f",
            "title": "Arbitrary file write via /logger endpoint",
            "endpoint": "/logger",
            "detected_version": "1.15.5",
            "affected_range": ">=1.9.3,<1.15.6",
            "version_affected": True,
            "endpoint_reachable": True,
            "endpoint_blocked": False,
            "assessment": "potentially_vulnerable",
            "catalog_eligible": True,
            "catalog_access_condition": "requires_low_privileges",
        }
    ]


def test_low_privilege_cve_requires_credentials_or_anonymous_access() -> None:
    catalog = load_catalog()
    protected = enumerate_record(
        "grafana",
        {"server_version": "11.0.0", "auth_required": True},
        catalog=catalog,
        confirmed=True,
    )
    anonymous = enumerate_record(
        "grafana",
        {"server_version": "11.0.0", "auth_required": False},
        catalog=catalog,
        confirmed=True,
    )
    authenticated = enumerate_record(
        "grafana",
        {"server_version": "11.0.0", "auth_required": True},
        catalog=catalog,
        confirmed=True,
        credentials_provided=True,
    )

    assert "CVE-2024-9264" not in {finding["id"] for finding in protected["findings"]}
    anonymous_finding = next(finding for finding in anonymous["findings"] if finding["id"] == "CVE-2024-9264")
    authenticated_finding = next(finding for finding in authenticated["findings"] if finding["id"] == "CVE-2024-9264")
    assert anonymous_finding["privileges_required"] == "L"
    assert anonymous_finding["access_basis"] == "anonymous_access"
    assert authenticated_finding["privileges_required"] == "L"
    assert authenticated_finding["access_basis"] == "provided_credentials"


@pytest.mark.parametrize(
    ("module", "payload", "cve_id", "vulnerable_version", "fixed_version"),
    [
        ("airflow", {"version": "2.10.0"}, "CVE-2024-45498", "2.10.0", "2.10.1"),
        ("gitlab", {"version": "14.3.0"}, "CVE-2021-39867", "14.3.0", "14.3.1"),
        ("grafana", {"server_version": "11.2.0"}, "CVE-2024-9264", "11.2.0", "11.2.1"),
        (
            "minio",
            {"version": "RELEASE.2022-04-11T00-00-00Z"},
            "CVE-2022-24842",
            "RELEASE.2022-04-11T00-00-00Z",
            "RELEASE.2022-04-12T06-55-35Z",
        ),
        ("opensearch", {}, "CVE-2023-23612", "2.4.0", "2.5.0"),
        ("postgres", {"server_version": "16.0"}, "CVE-2023-5869", "16.0", "16.1"),
        ("proxmox", {"version": "8.0"}, "CVE-2023-43320", "8.0", "8.1"),
        ("qdrant", {"version": "1.15.5"}, "CVE-2026-25628", "1.15.5", "1.15.6"),
        ("redis", {"server_version": "7.0.3"}, "CVE-2022-31144", "7.0.3", "7.0.4"),
    ],
)
def test_low_privilege_catalog_boundaries(
    module: str,
    payload: dict[str, object],
    cve_id: str,
    vulnerable_version: str,
    fixed_version: str,
) -> None:
    version_field = next((field for field in ("version", "server_version") if field in payload), "server_version")
    vulnerable_payload = {**payload, version_field: vulnerable_version, "auth_required": False}
    fixed_payload = {**payload, version_field: fixed_version, "auth_required": False}
    if module == "opensearch":
        module = "elastic"
        vulnerable_payload["vendor"] = "opensearch"
        fixed_payload["vendor"] = "opensearch"

    vulnerable = enumerate_record(module, vulnerable_payload, catalog=load_catalog(), confirmed=True)
    fixed = enumerate_record(module, fixed_payload, catalog=load_catalog(), confirmed=True)

    assert cve_id in {finding["id"] for finding in vulnerable["findings"]}
    assert cve_id not in {finding["id"] for finding in fixed["findings"]}


def test_product_resolvers_distinguish_compatible_products() -> None:
    assert resolve_products("elastic", {"vendor": "elasticsearch", "server_version": "8.1.0"})[0].product_key == (
        "elasticsearch"
    )
    assert resolve_products("elastic", {"vendor": "opensearch", "server_version": "2.1.0"})[0].product_key == (
        "opensearch"
    )
    assert resolve_products("redis", {"implementation": "valkey", "server_version": "8.0.0"})[0].product_key == (
        "valkey"
    )
    assert resolve_products("keeper", {"version": "24.1.2"})[0].product_key == "clickhouse_keeper"
    assert resolve_products("zookeeper", {"is_keeper": False, "version": "3.8.4"})[0].product_key == (
        "apache_zookeeper"
    )
    assert resolve_products(
        "registry",
        {"is_harbor": True, "harbor_info": {"harbor_version": "v2.10.0"}},
    )[0] == DetectedProduct("harbor", "Harbor", "v2.10.0")
    assert resolve_products(
        "registry",
        {"is_harbor": True, "harbor_info": {"harbor_version": "v2.11.1-6b7ecba1"}},
    )[0] == DetectedProduct("harbor", "Harbor", "v2.11.1")


@pytest.mark.parametrize(
    ("module", "payload", "expected"),
    [
        ("airflow", {"version": "2.11.1"}, "apache_airflow"),
        ("clickhouse", {"server_version": "24.3.4.146"}, "clickhouse"),
        ("consul", {"version": "1.20.0"}, "hashicorp_consul"),
        ("docker", {"server_version": "27.1.0"}, "docker_engine"),
        ("elastic", {"vendor": "elasticsearch", "server_version": "8.15.0"}, "elasticsearch"),
        ("elastic", {"vendor": "opensearch", "server_version": "2.15.0"}, "opensearch"),
        ("etcd", {"server_version": "3.5.15"}, "etcd"),
        ("gitlab", {"version": "17.3.1-ee"}, "gitlab"),
        ("grafana", {"server_version": "11.2.0"}, "grafana"),
        ("kubeapi", {"version": "v1.31.0"}, "kubernetes"),
        ("minio", {"version": "RELEASE.2024-08-17T01-24-54Z"}, "minio"),
        ("mongodb", {"server_version": "7.0.14"}, "mongodb"),
        ("oracle", {"server_version": "19.0.0.0.0"}, "oracle_database"),
        ("postgres", {"server_version": "16.4"}, "postgresql"),
        ("proxmox", {"version": "8.2.4"}, "proxmox_ve"),
        ("qdrant", {"version": "1.15.6"}, "qdrant"),
        ("rabbitmq", {"version": "3.13.7"}, "rabbitmq"),
        ("redis", {"implementation": "redis", "server_version": "7.4.0"}, "redis"),
        ("redis", {"implementation": "valkey", "server_version": "8.0.0"}, "valkey"),
        ("zookeeper", {"version": "3.9.2"}, "apache_zookeeper"),
        ("keeper", {"version": "24.8.1.2684"}, "clickhouse_keeper"),
        ("registry", {"is_harbor": True, "harbor_info": {"harbor_version": "v2.11.1"}}, "harbor"),
        ("registry", {"is_nexus": True, "nexus_info": {"version": "3.72.0-04"}}, "nexus_repository"),
        ("registry", {"is_gitlab": True, "gitlab_info": {"version": "17.3.1-ee"}}, "gitlab"),
    ],
)
def test_all_supported_product_resolvers(module: str, payload: dict[str, object], expected: str) -> None:
    products = resolve_products(module, payload)
    assert [product.product_key for product in products] == [expected]
    assert products[0].version
    product_json = products[0].to_dict()
    assert product_json["normalized_version"]


def test_enumeration_performs_no_dns_or_external_http(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("offline CVE enumeration attempted network I/O")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    result = enumerate_record("grafana", {"server_version": "8.2.6"}, catalog=load_catalog(), confirmed=True)
    assert result["status"] == "matched"
    assert "CVE-2021-43798" in {finding["id"] for finding in result["findings"]}


def test_clickhouse_version_probe_is_read_only() -> None:
    from redposture_core.modules.clickhouse import actions

    queries: list[str] = []

    class Client:
        def execute(self, query: str) -> list[tuple[str]]:
            queries.append(query)
            return [("24.3.4.146",)]

    session = actions._ChSession("native", Client(), "default", "", "default")
    assert actions._read_clickhouse_version(session) == "24.3.4.146"
    assert queries == ["SELECT version()"]


def test_redis_version_probe_distinguishes_valkey() -> None:
    from redposture_core.modules.redis import actions

    assert actions._redis_server_identity("bulk", b"# Server\r\nredis_version:7.2.4\r\n") == ("redis", "7.2.4")
    assert actions._redis_server_identity("bulk", b"# Server\r\nvalkey_version:8.0.1\r\n") == ("valkey", "8.0.1")
    assert actions._redis_server_identity("error", b"NOAUTH") == (None, None)


def test_proxmox_version_probe_uses_resolved_read_only_auth(monkeypatch: pytest.MonkeyPatch) -> None:
    from redposture_core.modules.proxmox import stage

    calls: list[tuple[str, dict[str, str]]] = []

    def request(_host: str, _port: int, path: str, *_args: object, auth_headers: dict[str, str], **_kwargs: object):
        calls.append((path, auth_headers))
        return 200, b'{"data":{"version":"8.2.4"}}', {}, None

    monkeypatch.setattr(stage.actions, "_proxmox_request", request)
    state = stage._ProxmoxLifecycleState(resolved_auth=({"Authorization": "PVE token"}, "token", None, None, []))
    ctx = SimpleNamespace(
        args=SimpleNamespace(enum_cve=True, timeout=1.0, retries=0, insecure=True, proxy=None, https=True),
        host="10.0.0.1",
        port=8006,
        target=None,
        lifecycle_state=state,
    )
    assert stage._proxmox_version_for_context(ctx, state) == "8.2.4"
    assert calls == [("/version", {"Authorization": "PVE token"})]


@pytest.mark.parametrize(
    ("status", "body", "error"),
    [
        (401, b'{"data":{"version":"8.2.4"}}', None),
        (200, b'{"data":{"version":"8.2.4"}}', "connection failed"),
        (200, b"not JSON", None),
        (200, b'{"data":[]}', None),
        (200, b'{"data":{"version":null}}', None),
    ],
)
def test_proxmox_version_probe_rejects_unusable_response(
    monkeypatch: pytest.MonkeyPatch, status: int, body: bytes, error: str | None
) -> None:
    from redposture_core.modules.proxmox import stage

    monkeypatch.setattr(
        stage.actions,
        "_proxmox_request",
        lambda *_args, **_kwargs: (status, body, {}, error),
    )
    state = stage._ProxmoxLifecycleState(resolved_auth=({"Authorization": "PVE token"}, "token", None, None, []))
    ctx = SimpleNamespace(
        args=SimpleNamespace(enum_cve=True, timeout=1.0, retries=0, insecure=True, proxy=None, https=True),
        host="10.0.0.1",
        port=8006,
        target=None,
        lifecycle_state=state,
    )
    assert stage._proxmox_version_for_context(ctx, state) is None


def test_registry_enum_cve_enables_vendor_fingerprints(monkeypatch: pytest.MonkeyPatch) -> None:
    from redposture_core.modules.registry import actions, stage

    seen: dict[str, object] = {}

    def detect(ctx: Any, options: dict[str, object]) -> dict[str, object]:
        seen.update(options)
        return {"host": ctx.host, "port": ctx.port, "status": "not_registry"}

    monkeypatch.setattr(actions, "detect_registry", detect)
    args = parse_args(["harbor", "-t", "127.0.0.1", "--enum-cve"])
    spec = stage.build_registry_spec(args, product="harbor")
    assert spec.detect is not None
    spec.detect(SimpleNamespace(host="127.0.0.1", port=5000, target=None))
    assert seen["harbor"] is True
    assert seen["gitlab"] is True
    assert seen["nexus"] is True


@pytest.mark.parametrize("module", AUDIT_MODULE_NAMES)
def test_enum_cve_flag_is_available_for_every_audit_module(module: str) -> None:
    args = parse_args([module, "-t", "127.0.0.1", "--enum-cve"])
    assert args.enum_cve is True


@pytest.mark.parametrize(
    "argv",
    [
        ["exporters", "collect", "-t", "127.0.0.1", "--enum-cve"],
        ["exporters", "collect", "-t", "127.0.0.1", "--enum-cve"],
        ["exporters", "trigger", "-t", "127.0.0.1", "--enum-cve"],
        ["--selfcert", "--enum-cve"],
    ],
)
def test_enum_cve_flag_is_rejected_outside_audit_modules(argv: list[str]) -> None:
    with pytest.raises(SystemExit):
        parse_args(argv)


def _grafana_spec(callbacks: list[dict[str, object]] | None = None) -> tuple[ModuleAuditSpec, SimpleNamespace]:
    def detect(ctx: object) -> AuditRecord:
        return AuditRecord.from_mapping(
            {
                "host": ctx.host,
                "port": ctx.port,
                "service": "grafana",
                "status": "open_no_auth",
                "is_grafana": True,
                "server_version": "8.2.6",
            },
            module="grafana",
            service="grafana",
        )

    spec = ModuleAuditSpec(
        module="grafana",
        label="GRAFANA",
        default_port=3000,
        detect=detect,
        render=lambda record: [f"GRAFANA\t{record.host}\t{record.port}\t[*] Grafana Service"],
    )
    args = SimpleNamespace(
        enum_cve=True,
        debug=False,
        record_callback=(callbacks.append if callbacks is not None else None),
    )
    return spec, args


def test_runtime_inserts_cve_after_service_line_and_enriches_callbacks() -> None:
    emitted: list[str] = []
    callbacks: list[dict[str, object]] = []
    spec, args = _grafana_spec(callbacks)
    result = AuditCommandRunner(args=args, spec=spec, emit_line=emitted.append).run_plan(
        AuditCommandPlan(targets_by_port={3000: ("10.0.0.1",)}, output_format="txt")
    )
    assert emitted[0].endswith("[*] Grafana Service")
    assert emitted[1].endswith("[*] CVE's Enumeration")
    assert any("CVE-2021-43798 potentially affected (HIGH 7.5)" in line for line in emitted[1:])
    cve_line = next(line for line in emitted if "CVE-2021-43798" in line)
    assert cve_line.startswith("GRAFANA\t10.0.0.1\t3000\t [!]")
    assert result.records[0]["cve_enumeration"]["status"] == "matched"
    assert "CVE-2021-43798" in {finding["id"] for finding in callbacks[0]["cve_enumeration"]["findings"]}


def test_runtime_json_contains_structured_result_and_no_extra_lines() -> None:
    emitted: list[str] = []
    spec, args = _grafana_spec()
    AuditCommandRunner(args=args, spec=spec, emit_line=emitted.append).run_plan(
        AuditCommandPlan(targets_by_port={3000: ("10.0.0.1",)}, output_format="json")
    )
    assert len(emitted) == 1
    payload = json.loads(emitted[0])
    assert payload["cve_enumeration"]["status"] == "matched"
    assert payload["cve_enumeration"]["products"][0]["normalized_version"] == "8.2.6"
    findings = {finding["id"]: finding for finding in payload["cve_enumeration"]["findings"]}
    assert findings["CVE-2021-43798"]["fixed_version"] == "8.2.7"


def test_runtime_enables_low_privilege_findings_for_explicit_credentials() -> None:
    def detect(ctx: object) -> AuditRecord:
        return AuditRecord.from_mapping(
            {
                "host": ctx.host,
                "port": ctx.port,
                "service": "grafana",
                "status": "auth_required",
                "auth_required": True,
                "is_grafana": True,
                "server_version": "11.0.0",
            },
            module="grafana",
            service="grafana",
        )

    def auth(ctx: Any, record: AuditRecord) -> AuditRecord:
        payload = record.to_dict()
        payload["provided_credentials_ok"] = ctx.credential.username == "user" and ctx.credential.password == "pass"
        payload["status"] = "auth_valid" if payload["provided_credentials_ok"] else "auth_required"
        return AuditRecord.from_mapping(payload, module="grafana", service="grafana")

    spec = ModuleAuditSpec(
        module="grafana",
        label="GRAFANA",
        default_port=3000,
        detect=detect,
        auth=auth,
        render=lambda record: [f"GRAFANA\t{record.host}\t{record.port}\t[*] Grafana Service"],
    )
    args = SimpleNamespace(enum_cve=True, debug=False, username="user", password="pass")
    result = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _line: None).run_plan(
        AuditCommandPlan(
            targets_by_port={3000: ("10.0.0.1",)},
            output_format="json",
            credential_runs=(AuditCredentialRun(username="user", password="pass", source="cli"),),
        )
    )
    findings = {finding["id"]: finding for finding in result.records[0]["cve_enumeration"]["findings"]}
    assert findings["CVE-2024-9264"]["access_basis"] == "provided_credentials"


def test_runtime_rejects_low_privilege_findings_when_explicit_credentials_are_invalid() -> None:
    def detect(ctx: Any) -> AuditRecord:
        return AuditRecord.from_mapping(
            {
                "host": ctx.host,
                "port": ctx.port,
                "service": "grafana",
                "status": "auth_required",
                "auth_required": True,
                "is_grafana": True,
                "server_version": "11.0.0",
            },
            module="grafana",
            service="grafana",
        )

    def auth(ctx: Any, record: AuditRecord) -> AuditRecord:
        payload = record.to_dict()
        accepted = ctx.credential.source == "default"
        payload.update(
            {
                "provided_credentials_ok": accepted,
                "status": "auth_valid" if accepted else "auth_required",
            }
        )
        return AuditRecord.from_mapping(payload, module="grafana", service="grafana")

    spec = ModuleAuditSpec(
        module="grafana",
        label="GRAFANA",
        default_port=3000,
        detect=detect,
        auth=auth,
        render=lambda record: [f"GRAFANA\t{record.host}\t{record.port}\t[*] Grafana Service"],
    )
    args = SimpleNamespace(enum_cve=True, debug=False, username="user", password="wrong")
    result = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _line: None).run_plan(
        AuditCommandPlan(
            targets_by_port={3000: ("10.0.0.1",)},
            output_format="json",
            credential_runs=(
                AuditCredentialRun(username="user", password="wrong", source="cli"),
                AuditCredentialRun(username="admin", password="admin", source="default"),
            ),
        )
    )

    findings = {finding["id"] for finding in result.records[0]["cve_enumeration"]["findings"]}
    assert "CVE-2024-9264" not in findings


def test_default_credential_sweep_alone_does_not_enable_low_privilege_findings() -> None:
    spec = ModuleAuditSpec(
        module="grafana",
        label="GRAFANA",
        default_port=3000,
        detect=lambda ctx: AuditRecord.from_mapping(
            {
                "host": ctx.host,
                "port": ctx.port,
                "service": "grafana",
                "status": "auth_required",
                "auth_required": True,
                "is_grafana": True,
                "server_version": "11.0.0",
            },
            module="grafana",
            service="grafana",
        ),
        render=lambda record: [f"GRAFANA\t{record.host}\t{record.port}\t[*] Grafana Service"],
    )
    args = SimpleNamespace(enum_cve=True, debug=False, defcreds=True)
    result = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _line: None).run_plan(
        AuditCommandPlan(targets_by_port={3000: ("10.0.0.1",)}, output_format="json")
    )
    findings = {finding["id"] for finding in result.records[0]["cve_enumeration"]["findings"]}
    assert "CVE-2024-9264" not in findings


def test_runtime_without_flag_preserves_record_and_text() -> None:
    emitted: list[str] = []
    spec, args = _grafana_spec()
    args.enum_cve = False
    result = AuditCommandRunner(args=args, spec=spec, emit_line=emitted.append).run_plan(
        AuditCommandPlan(targets_by_port={3000: ("10.0.0.1",)}, output_format="txt")
    )
    assert emitted == ["GRAFANA\t10.0.0.1\t3000\t[*] Grafana Service"]
    assert "cve_enumeration" not in result.records[0]
    assert "_cve_credentials_verified" not in result.records[0]


def test_debug_reports_unknown_version_with_speculative_txt_findings() -> None:
    emitted: list[str] = []
    debug: list[str] = []
    spec = ModuleAuditSpec(
        module="grafana",
        label="GRAFANA",
        default_port=3000,
        detect=lambda ctx: AuditRecord.from_mapping(
            {"host": ctx.host, "port": ctx.port, "status": "detected", "is_grafana": True},
            module="grafana",
            service="grafana",
        ),
        render=lambda _record: ["service"],
    )
    args = SimpleNamespace(enum_cve=True, debug=True, debug_emit=debug.append)
    AuditCommandRunner(args=args, spec=spec, emit_line=emitted.append).run_plan(
        AuditCommandPlan(targets_by_port={3000: ("host",)}, output_format="txt")
    )
    assert emitted[0] == "service"
    assert emitted[1].endswith("[*] CVE's Enumeration")
    assert all("[!] Possibly CVE-" in line and "version unknown" not in line for line in emitted[2:])
    assert any("status=version_unknown" in line for line in debug)


def test_invalid_catalog_fails_closed(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text('{"schema_version": 1, "entries": []}', encoding="utf-8")
    import redposture_core.cve as cve

    cve.load_catalog.cache_clear()
    monkeypatch.setattr(cve, "_catalog_path", lambda: broken)
    with pytest.raises(CveCatalogError, match="catalog_version"):
        cve.load_catalog()
    cve.load_catalog.cache_clear()


def test_invalid_catalog_ranges_fail_closed(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    import redposture_core.cve as cve

    base_entry = {
        "id": "CVE-2099-10000",
        "product": "example",
        "title": "Example remote command execution",
        "severity": "CRITICAL",
        "score": 9.8,
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "impact": "rce",
        "affected": [
            {"introduced": "1.0.0", "fixed": "2.0.0"},
            {"introduced": "1.0.0", "fixed": "2.0.0"},
        ],
        "references": ["https://example.invalid/advisory"],
        "verified_at": "2026-09-20",
    }
    path = tmp_path / "duplicate.json"
    path.write_text(
        json.dumps({"schema_version": 1, "catalog_version": "test", "entries": [base_entry]}),
        encoding="utf-8",
    )
    cve.load_catalog.cache_clear()
    monkeypatch.setattr(cve, "_catalog_path", lambda: path)
    with pytest.raises(CveCatalogError, match="duplicate affected range"):
        cve.load_catalog()

    base_entry["affected"] = [{"introduced": "major-only", "fixed": "2.0.0"}]
    path.write_text(
        json.dumps({"schema_version": 1, "catalog_version": "test", "entries": [base_entry]}),
        encoding="utf-8",
    )
    cve.load_catalog.cache_clear()
    with pytest.raises(CveCatalogError, match="invalid introduced version"):
        cve.load_catalog()

    base_entry["affected"] = [
        {"introduced": "1.0.0", "fixed": "3.0.0"},
        {"introduced": "2.0.0", "fixed": "4.0.0"},
    ]
    path.write_text(
        json.dumps({"schema_version": 1, "catalog_version": "test", "entries": [base_entry]}),
        encoding="utf-8",
    )
    cve.load_catalog.cache_clear()
    with pytest.raises(CveCatalogError, match="affected ranges must not overlap"):
        cve.load_catalog()
    cve.load_catalog.cache_clear()


def test_catalog_rejects_high_privilege_entries(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    import redposture_core.cve as cve

    path = tmp_path / "high-privilege.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "catalog_version": "test",
                "entries": [
                    {
                        "id": "CVE-2099-10000",
                        "product": "example",
                        "title": "Example remote command execution",
                        "severity": "HIGH",
                        "score": 8.0,
                        "vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
                        "impact": "rce",
                        "affected": [{"fixed": "2.0.0"}],
                        "references": ["https://example.invalid/advisory"],
                        "verified_at": "2026-09-20",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    cve.load_catalog.cache_clear()
    monkeypatch.setattr(cve, "_catalog_path", lambda: path)
    with pytest.raises(CveCatalogError, match="unsupported privilege requirement"):
        cve.load_catalog()
    cve.load_catalog.cache_clear()


@pytest.mark.parametrize("version", ["2023-03-20T20:16:18Z", "RELEASE.2023-03-20T20-16-18Z", "2023-03-20t20-16-18z"])
def test_minio_admin_iso_timestamp_keeps_time_and_excludes_fixed_release(version: str) -> None:
    assert normalize_version(version, "minio_release") == (2023, 3, 20, 20, 16, 18)
    assert version_in_range(version, {"fixed": "RELEASE.2023-03-20T20-16-18Z", "scheme": "minio_release"}) is False
    assert version_in_range("2023-03-20T20:16:17Z", {"fixed": version, "scheme": "minio_release"}) is True


@pytest.mark.parametrize(
    "version",
    [
        "2023-03-20",
        "2023-03-20T20:16",
        "2023-02-29T20:16:18Z",
        "2023-03-20T24:16:18Z",
        "2023-03-20T20:60:18Z",
        "junk RELEASE.2023-03-20T20-16-18Z",
        "RELEASE.2023-03-20T20-16-18Z junk",
    ],
)
def test_minio_cve_version_requires_complete_valid_release_timestamp(version: str) -> None:
    assert normalize_version(version, "minio_release") is None
