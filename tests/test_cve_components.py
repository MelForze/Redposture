"""Component identity and inventory completeness are independent of core versions."""

from __future__ import annotations

import pytest

from redposture_core.cve import enumerate_record, load_catalog
from redposture_core.cve_components import component_inventory
from redposture_core.module_registry import AUDIT_MODULE_NAMES


def test_jenkins_records_all_plugins_without_borrowing_controller_version():
    result = component_inventory(
        "jenkins",
        {
            "version": "2.555.2",
            "plugins_access": "allowed",
            "plugins_count": 2,
            "plugins": [
                {"short_name": "wso2id-oauth", "version": "1.0", "active": True},
                {"short_name": "unmapped-plugin", "version": None, "active": False},
            ],
        },
    )
    assert result["status"] == "complete"
    plugin, other = sorted(result["components"], key=lambda x: x["id"], reverse=True)
    assert (plugin["id"], plugin["version"], plugin["enabled"]) == ("wso2id-oauth", "1.0", True)
    assert plugin["product_key"] == "jenkins_plugin_wso2id_oauth"
    assert other["version"] is None and other["enabled"] is False
    assert other["product_key"] is None
    assert all(c["parent_product"] == "jenkins" for c in result["components"])


@pytest.mark.parametrize("count", [3, None, True, "2"])
def test_capped_or_unproven_inventory_cannot_prove_a_plugin_absent(count):
    result = component_inventory(
        "jenkins",
        {"plugins_access": "allowed", "plugins_count": count, "plugins": [{"short_name": "other"}]},
    )
    assert result["status"] == "partial"
    assert result["complete"] is False


@pytest.mark.parametrize("access,status", [("denied", "denied"), ("unknown", "unavailable")])
def test_denied_or_unknown_inventory_is_not_an_empty_success(access, status):
    result = component_inventory("jenkins", {"plugins_access": access})
    assert result["status"] == status and result["complete"] is False
    assert result["components"] == []


def test_duplicate_components_are_deduplicated_but_conflicting_versions_remain_visible():
    rows = [
        {"node": "node-a", "component": "analysis-icu", "version": "8.6.0"},
        {"node": "node-a", "component": "analysis-icu", "version": "8.6.0"},
        {"node": "node-b", "component": "analysis-icu", "version": "8.7.0"},
    ]
    result = component_inventory("elastic", {"vendor": "elasticsearch", "plugins": rows, "plugins_access": "allowed"})
    assert result["status"] == "complete"
    assert {(c["scope"], c["version"]) for c in result["components"]} == {
        ("node-a", "8.6.0"),
        ("node-b", "8.7.0"),
    }


def test_grafana_uses_real_plugin_versions_and_preserves_unknown_enablement():
    result = component_inventory(
        "grafana",
        {
            "server_version": "13.0.0",
            "cve_plugin_inventory": {
                "status": "complete",
                "components": [
                    {"id": "grafana-image-renderer", "info": {"version": "4.0.16"}, "enabled": True},
                    {"id": "custom-app", "info": {}},
                ],
            },
        },
    )
    assert result["complete"] is True
    by_id = {c["id"]: c for c in result["components"]}
    assert by_id["grafana-image-renderer"]["version"] == "4.0.16"
    assert by_id["custom-app"]["version"] is None
    assert by_id["custom-app"]["enabled"] is None


def test_malformed_row_preserves_valid_components_but_invalidates_completeness():
    result = component_inventory(
        "jenkins",
        {"plugins_access": "allowed", "plugins_count": 2, "plugins": [{"short_name": "ok"}, "not a plugin"]},
    )
    assert [x["id"] for x in result["components"]] == ["ok"]
    assert result["status"] == "partial"


@pytest.mark.parametrize("module", AUDIT_MODULE_NAMES)
def test_missing_inventory_always_has_an_explicit_reason(module):
    result = component_inventory(module, {})
    assert result["complete"] is False and result["reason"]
    assert result["status"] in {"not_requested", "unavailable", "unsupported"}


def test_renderer_only_metadata_does_not_imply_full_inventory():
    result = component_inventory("grafana", {"renderer_plugin_version": "4.0.16"})
    assert result["complete"] is False
    assert result["components"][0]["version"] == "4.0.16"


@pytest.mark.parametrize(
    "inventory",
    [
        {"status": "partial", "components": []},
        {"status": "partial", "components": [{"id": "grafana-image-renderer", "info": {}}]},
        {"status": "complete", "components": []},
        {"status": "complete", "components": [{"id": "grafana-image-renderer", "info": {"version": "unknown"}}]},
        {"status": "denied", "components": []},
    ],
)
def test_renderer_metadata_survives_empty_or_versionless_inventory(inventory):
    result = component_inventory("grafana", {"cve_plugin_inventory": inventory, "renderer_plugin_version": "4.0.16"})
    renderer = next(item for item in result["components"] if item["id"] == "grafana-image-renderer")
    assert renderer["version"] == "4.0.16"
    assert renderer["raw_version"] == "4.0.16"
    assert renderer["source"] == "renderer_plugin_version"
    if inventory["status"] == "complete" and not any(
        row.get("id") == "grafana-image-renderer" for row in inventory["components"]
    ):
        assert result["status"] == "partial"


def test_unknown_renderer_metadata_is_not_treated_as_an_observed_version():
    result = component_inventory("grafana", {"renderer_plugin_version": "unknown"})
    assert result["components"] == []


def test_conflicting_renderer_versions_remain_unknown_and_mark_inventory_partial():
    payload = {
        "cve_plugin_inventory": {
            "status": "complete",
            "components": [{"id": "grafana-image-renderer", "info": {"version": "4.0.15"}}],
        },
        "renderer_plugin_version": "4.0.16",
    }
    result = component_inventory(
        "grafana",
        payload,
    )
    renderer = next(item for item in result["components"] if item["id"] == "grafana-image-renderer")
    assert renderer["version"] is None
    assert renderer["conflict"] is True
    assert result["complete"] is False
    report = enumerate_record("grafana", payload, catalog=load_catalog(), confirmed=True)
    product = next(item for item in report["products"] if item["product_key"] == "grafana_image_renderer")
    assert product["version"] is None


def test_version_candidate_is_never_reported_as_confirmed_without_checker_evidence():
    report = enumerate_record(
        "grafana",
        {
            "server_version": "8.2.6",
            "auth_required": False,
            "cve_plugin_inventory": {
                "status": "complete",
                "components": [{"id": "alertlist", "info": {}}],
            },
        },
        catalog=load_catalog(),
        confirmed=True,
    )
    row = next(r for r in report["findings"] if r["id"] == "CVE-2021-43798")
    assert row["assessment"] == "version_candidate"
    assert row["verification"]["status"] == "not_checked"
    assert row["verification"]["reason"]
    assert "component_inventory" in report


def test_a_valid_login_does_not_establish_the_renderer_token_or_reachability():
    report = enumerate_record(
        "grafana",
        {"server_version": "12.0.0", "renderer_plugin_version": "4.0.16", "auth_required": True},
        catalog=load_catalog(),
        confirmed=True,
        credentials_provided=True,
    )
    row = next(r for r in report["findings"] if r["id"] == "CVE-2025-11539")
    assert row["verification"]["status"] == "not_checked"
    requirements = {item["id"]: item["status"] for item in row["applicability"]["requirements"]}
    assert requirements["grafana.renderer_reachable"] == "unknown"
    assert requirements["grafana.renderer_token_known"] == "unknown"
    assert row["applicability"]["vulnerability_confirmed"] is False


def test_fixed_version_is_not_a_successful_dynamic_negative_check():
    report = enumerate_record(
        "grafana", {"server_version": "8.2.7", "auth_required": False}, catalog=load_catalog(), confirmed=True
    )
    check = next(r for r in report["assessments"] if r["id"] == "CVE-2021-43798")
    assert check["version_status"] == "outside_affected_range"
    assert check["verification"]["status"] == "not_checked"
    assert check["assessment"] != "not_vulnerable"
