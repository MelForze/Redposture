"""Catalog components are matched by identity, never by the owning server age."""

from __future__ import annotations

import copy

import pytest

from redposture_core.cve import CveCatalog, CveCatalogError, _validate_entry, enumerate_record, load_catalog


def entry():
    value = copy.deepcopy(next(e for e in load_catalog().entries if e["product"] == "grafana_image_renderer"))
    # A synthetic test-only component record; no real advisory is being added.
    value.update(
        id="CVE-2099-90001",
        product="qa_postgres_extension",
        affected=[{"introduced": "1.0", "fixed": "3.0"}],
        component={"parent_product": "postgresql", "id": "qa_extension", "kind": "extension"},
    )
    return value


@pytest.mark.parametrize(
    "cve_id,version", [("CVE-2021-43798", "8.0.0-beta1"), ("CVE-2023-28432", "RELEASE.2019-12-17T23-16-33Z")]
)
def test_vendor_advisory_earliest_affected_release_is_included(cve_id, version):
    from redposture_core.cve import version_in_range

    e = next(e for e in load_catalog().entries if e["id"] == cve_id)
    assert any(version_in_range(version, r) is True for r in e["affected"])


def test_component_catalog_matching_is_generic_and_uses_the_extension_version():
    catalog = CveCatalog(version="qa-only", entries=(entry(),))
    payload = {
        "server_version": "16.4",
        "auth_required": False,
        "extensions": [{"name": "qa_extension", "version": "2.1"}],
        "extensions_complete": True,
    }
    result = enumerate_record("postgres", payload, catalog=catalog, confirmed=True, credentials_provided=True)
    (finding,) = result["findings"]
    assert finding["product"] == "qa_postgres_extension"
    assert finding["detected_version"] == "2.1"
    assert finding["assessment"] == "version_candidate"
    assert result["component_inventory"]["components"][0]["catalog_entries"] == 1


@pytest.mark.parametrize("fault", ["version", "parent", "id", "kind"])
def test_fixed_or_different_components_are_not_mapped_to_the_advisory(fault):
    cve = entry()
    payload = {
        "server_version": "2.1",
        "auth_required": False,
        "extensions": [{"name": "qa_extension", "version": "3.0"}],
        "extensions_complete": True,
    }
    if fault != "version":
        payload["extensions"][0]["version"] = "2.1"
        cve["component"][{"parent": "parent_product", "id": "id", "kind": "kind"}[fault]] = {
            "parent": "jenkins",
            "id": "other",
            "kind": "plugin",
        }[fault]
    result = enumerate_record(
        "postgres", payload, catalog=CveCatalog(version="qa-only", entries=(cve,)), confirmed=True
    )
    assert not result["findings"]


@pytest.mark.parametrize(
    "component",
    [
        None,
        {},
        [],
        {"parent_product": "postgresql", "id": "qa", "kind": "unknown"},
        {"parent_product": "postgresql", "id": "bad\nidentifier", "kind": "extension"},
    ],
)
def test_malformed_component_metadata_is_rejected(component):
    value = entry()
    value["component"] = component
    with pytest.raises(CveCatalogError, match="component"):
        _validate_entry(value, set())


def test_supported_component_schema_does_not_require_a_code_change_per_plugin():
    normalized = _validate_entry(entry(), set())
    assert normalized["component"] == entry()["component"]


def test_heterogeneous_nodes_keep_each_component_version_and_assessment_separate():
    value = entry()
    value["component"] = {"parent_product": "elasticsearch", "id": "qa-plugin", "kind": "plugin"}
    payload = {
        "vendor": "elasticsearch",
        "server_version": "8.6.0",
        "auth_required": False,
        "plugins_access": "allowed",
        "plugins": [
            {"node": "node-a", "component": "qa-plugin", "version": "2.1"},
            {"node": "node-b", "component": "qa-plugin", "version": "3.0"},
        ],
    }
    result = enumerate_record(
        "elastic", payload, catalog=CveCatalog(version="qa-only", entries=(value,)), confirmed=True
    )
    assert [(x["scope"], x["detected_version"]) for x in result["findings"]] == [("node-a", "2.1")]
    assert {(x["scope"], x["version_status"]) for x in result["assessments"]} == {
        ("node-a", "affected_range"),
        ("node-b", "outside_affected_range"),
    }


def test_conflicting_versions_on_one_scope_are_not_resolved_by_choosing_a_row():
    value = entry()
    value["component"] = {"parent_product": "elasticsearch", "id": "qa-plugin", "kind": "plugin"}
    payload = {
        "vendor": "elasticsearch",
        "server_version": "8.6.0",
        "plugins_access": "allowed",
        "auth_required": False,
        "plugins": [
            {"node": "node-a", "component": "qa-plugin", "version": "2.1"},
            {"node": "node-a", "component": "qa-plugin", "version": "3.0"},
        ],
    }
    result = enumerate_record(
        "elastic", payload, catalog=CveCatalog(version="qa-only", entries=(value,)), confirmed=True
    )
    assert result["component_inventory"]["complete"] is False
    products = [p for p in result["products"] if p["product_key"] == "qa_postgres_extension"]
    assert len(products) == 1 and products[0]["version"] is None
    assert all(x.get("version_status") != "affected_range" for x in result["assessments"])


def test_complete_jenkins_inventory_excludes_absent_plugin_advisories():
    result = enumerate_record(
        "jenkins",
        {"version": "2.555.2", "plugins_access": "allowed", "plugins_count": 0, "plugins": []},
        catalog=load_catalog(),
        confirmed=True,
    )
    row = next(x for x in result["assessments"] if x["id"] == "CVE-2025-47889")
    assert row["assessment"] == "not_applicable"
    assert row["applicability"]["requirements"][0]["status"] == "not_met"
    assert not any(x["id"] == "CVE-2025-47889" for x in result["findings"])


def test_partial_jenkins_inventory_cannot_exclude_a_missing_plugin():
    result = enumerate_record(
        "jenkins",
        {
            "version": "2.555.2",
            "plugins_access": "allowed",
            "plugins_count": 20,
            "plugins": [{"short_name": "some-plugin", "version": "1.0", "active": True}],
        },
        catalog=load_catalog(),
        confirmed=True,
    )
    row = next(x for x in result["assessments"] if x["id"] == "CVE-2025-47889")
    assert row["assessment"] == "applicability_unknown"
    assert row["applicability"]["requirements"][0]["status"] == "unknown"


@pytest.mark.parametrize(
    ("realm_active", "expected_assessment", "expected_requirement"),
    [
        (True, "version_candidate", "met"),
        (False, "not_applicable", "not_met"),
    ],
)
def test_jenkins_wso2_candidate_uses_only_observed_active_realm(
    realm_active, expected_assessment, expected_requirement
):
    result = enumerate_record(
        "jenkins",
        {
            "host": "qa.invalid",
            "port": 8080,
            "version": "2.555.2",
            "plugins_access": "allowed",
            "plugins_count": 1,
            "plugins": [{"short_name": "wso2id-oauth", "version": "1.0", "active": True}],
            "cve_condition_observations": {
                "jenkins.wso2_security_realm_active": {
                    "value": realm_active,
                    "source": "GET /config.xml securityRealm.class",
                    "module": "jenkins",
                    "host": "qa.invalid",
                    "port": 8080,
                    "scope": "selected_jenkins_controller",
                }
            },
        },
        catalog=load_catalog(),
        confirmed=True,
    )
    row = next(item for item in result["assessments"] if item["id"] == "CVE-2025-47889")
    assert row["assessment"] == expected_assessment
    assert row["applicability"]["requirements"][1]["status"] == expected_requirement
    assert row["verification"]["status"] == "not_checked"


def test_minio_distributed_prerequisite_is_read_only_and_never_confirms_exploitation():
    base = {
        "host": "192.0.2.7",
        "port": 9000,
        "version": "RELEASE.2023-03-13T19-46-17Z",
        "is_minio": True,
    }
    catalog = load_catalog()
    unknown = enumerate_record("minio", base, catalog=catalog, confirmed=True)
    unknown_row = next(x for x in unknown["assessments"] if x["id"] == "CVE-2023-28432")
    assert unknown_row["applicability"]["status"] == "unknown"

    observed = {
        **base,
        "cve_condition_observations": {
            "minio.distributed_deployment": {
                "value": True,
                "source": "/minio/admin/v3/info",
                "module": "minio",
                "host": "192.0.2.7",
                "port": 9000,
                "scope": "selected_endpoint",
            }
        },
    }
    matched = enumerate_record("minio", observed, catalog=catalog, confirmed=True)
    matched_row = next(x for x in matched["assessments"] if x["id"] == "CVE-2023-28432")
    assert matched_row["applicability"]["status"] == "conditions_met"
    assert matched_row["applicability"]["vulnerability_confirmed"] is False
    assert any(x["id"] == "CVE-2023-28432" for x in matched["findings"])

    observed["cve_condition_observations"]["minio.distributed_deployment"]["value"] = False
    excluded = enumerate_record("minio", observed, catalog=catalog, confirmed=True)
    excluded_row = next(x for x in excluded["assessments"] if x["id"] == "CVE-2023-28432")
    assert excluded_row["assessment"] == "not_applicable"
    assert not any(x["id"] == "CVE-2023-28432" for x in excluded["findings"])


def test_condition_observation_from_different_target_is_unknown():
    result = enumerate_record(
        "minio",
        {
            "host": "192.0.2.7",
            "port": 9000,
            "version": "RELEASE.2023-03-13T19-46-17Z",
            "cve_condition_observations": {
                "minio.distributed_deployment": {
                    "value": False,
                    "source": "/minio/admin/v3/info",
                    "module": "minio",
                    "host": "192.0.2.8",
                    "port": 9000,
                }
            },
        },
        catalog=load_catalog(),
        confirmed=True,
    )
    row = next(x for x in result["assessments"] if x["id"] == "CVE-2023-28432")
    assert row["applicability"]["status"] == "unknown"
    assert row["applicability"]["requirements"][0]["reason"] == "condition_not_observed_with_target_bound_evidence"


def test_every_catalog_entry_gets_a_read_only_applicability_assessment():
    from redposture_core.cve_checks import assess_record

    catalog = load_catalog()
    products = [
        {"product_key": key, "version": "1.0.0"} for key in sorted({entry["product"] for entry in catalog.entries})
    ]
    result = assess_record(
        "unknown_module",
        {"host": "192.0.2.1", "port": 443},
        entries=catalog.entries,
        products=products,
        findings=[],
        credentials_provided=False,
    )
    assessed = {(row["id"], row["product"]) for row in result["assessments"]}
    expected = {(entry["id"], entry["product"]) for entry in catalog.entries}
    assert assessed == expected
    assert all(row["applicability"]["vulnerability_confirmed"] is False for row in result["assessments"])


def test_grafana_empty_visible_plugin_inventory_cannot_exclude_path_traversal_candidate():
    result = enumerate_record(
        "grafana",
        {
            "server_version": "8.2.6",
            "cve_plugin_inventory": {"status": "complete", "components": []},
        },
        catalog=load_catalog(),
        confirmed=True,
    )
    row = next(item for item in result["assessments"] if item["id"] == "CVE-2021-43798")
    requirement = next(x for x in row["applicability"]["requirements"] if x["id"] == "grafana.installed_plugin_present")
    assert requirement["status"] == "unknown"
    assert row["assessment"] == "applicability_unknown"
    assert any(item["id"] == "CVE-2021-43798" for item in result["findings"])


def test_grafana_positive_target_bound_plugin_assets_satisfy_presence_requirement():
    result = enumerate_record(
        "grafana",
        {
            "host": "192.0.2.1",
            "port": 3000,
            "server_version": "8.2.6",
            "cve_plugin_inventory": {"status": "partial", "components": []},
            "cve_condition_observations": {
                "grafana.public_plugin_assets": {
                    "module": "grafana",
                    "host": "192.0.2.1",
                    "port": 3000,
                    "source": "/public/plugins",
                    "scope": "selected_endpoint",
                    "value": True,
                }
            },
        },
        catalog=load_catalog(),
        confirmed=True,
    )
    row = next(item for item in result["assessments"] if item["id"] == "CVE-2021-43798")
    requirement = next(x for x in row["applicability"]["requirements"] if x["id"] == "grafana.installed_plugin_present")
    assert requirement["status"] == "met"
    assert requirement["source"] == "/public/plugins"
    assert requirement["scope"] == "selected_endpoint"


def test_grafana_partial_plugin_inventory_keeps_path_traversal_applicability_unknown():
    result = enumerate_record(
        "grafana",
        {
            "server_version": "8.2.6",
            "cve_plugin_inventory": {"status": "partial", "components": []},
        },
        catalog=load_catalog(),
        confirmed=True,
    )
    row = next(item for item in result["assessments"] if item["id"] == "CVE-2021-43798")
    requirement = next(x for x in row["applicability"]["requirements"] if x["id"] == "grafana.installed_plugin_present")
    assert requirement["status"] == "unknown"
    assert row["assessment"] == "applicability_unknown"
    assert any(item["id"] == "CVE-2021-43798" for item in result["findings"])
