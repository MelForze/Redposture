"""Wazuh CVE identity and applicability contracts."""

from __future__ import annotations

from redposture_core.cve import enumerate_record, load_catalog, resolve_products

_EXPECTED = {
    "CVE-2024-32038": (
        "wazuh_manager",
        "3.8.0",
        "4.7.2",
        9.8,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rce",
    ),
    "CVE-2026-112340": (
        "wazuh_dashboard",
        "4.9.0",
        "4.14.9",
        8.2,
        "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:N",
        "auth_bypass",
    ),
}


def test_wazuh_entries_match_official_advisory_metadata():
    catalog = load_catalog()
    entries = {entry["id"]: entry for entry in catalog.entries}
    for cve_id, (product, introduced, fixed, score, vector, impact) in _EXPECTED.items():
        entry = entries[cve_id]
        assert entry["product"] == product
        assert entry["affected"] == [{"introduced": introduced, "fixed": fixed, "scheme": "numeric"}]
        assert entry["score"] == score
        assert entry["vector"] == vector
        assert entry["impact"] == impact
        assert entry["references"] and entry["references"][0].startswith(
            "https://github.com/wazuh/wazuh/security/advisories/GHSA-"
        )


def test_wazuh_product_resolution_keeps_manager_dashboard_and_opensearch_versions_separate():
    manager = resolve_products(
        "wazuh", {"product": "wazuh.manager", "product_version": "4.14.7", "opensearch_version": "2.19.7"}
    )
    dashboard = resolve_products(
        "wazuh", {"product": "wazuh.dashboard", "product_version": "4.14.8", "opensearch_version": "2.19.7"}
    )
    indexer = resolve_products(
        "wazuh", {"product": "opensearch", "product_version": "4.14.8", "opensearch_version": "2.19.7"}
    )
    assert [(p.product_key, p.version) for p in manager] == [("wazuh_manager", "4.14.7")]
    assert [(p.product_key, p.version) for p in dashboard] == [("wazuh_dashboard", "4.14.8")]
    assert [(p.product_key, p.version) for p in indexer] == [("opensearch", "2.19.7")]


def test_wazuh_cve_version_boundaries_and_component_identity():
    catalog = load_catalog()
    for cve_id, (product, introduced, fixed, *_rest) in _EXPECTED.items():
        wrong_product = "wazuh.dashboard" if product == "wazuh_manager" else "wazuh.manager"

        def assess(version: str, selected: str = "wazuh.manager"):
            return enumerate_record(
                "wazuh",
                {"product": selected, "product_version": version},
                catalog=catalog,
                confirmed=True,
                credentials_provided=True,
            )

        at_start = assess(introduced, "wazuh.manager" if product == "wazuh_manager" else "wazuh.dashboard")
        at_fixed = assess(fixed, "wazuh.manager" if product == "wazuh_manager" else "wazuh.dashboard")
        assert any(row["id"] == cve_id for row in at_start["findings"])
        assert not any(row["id"] == cve_id for row in at_fixed["findings"])
        wrong = assess(introduced, wrong_product)
        assert not any(row["id"] == cve_id for row in wrong["findings"])

    unknown = enumerate_record(
        "wazuh", {"product": "wazuh.manager"}, catalog=catalog, confirmed=True, credentials_provided=True
    )
    assert unknown["status"] == "version_unknown"
    assert all(row["version_assessment"] == "unknown" for row in unknown["findings"])


def test_wazuh_configuration_prerequisites_remain_unknown_without_observations():
    catalog = load_catalog()
    cases = [
        ("CVE-2026-112340", "wazuh.dashboard", "4.14.8", "wazuh.manager_proxy_authorization_override"),
    ]
    for cve_id, product, version, condition_key in cases:
        result = enumerate_record(
            "wazuh",
            {"product": product, "product_version": version},
            catalog=catalog,
            confirmed=True,
            credentials_provided=True,
        )
        assessment = next(row for row in result["assessments"] if row["id"] == cve_id)
        requirement = next(item for item in assessment["applicability"]["requirements"] if item["id"] == condition_key)
        assert assessment["assessment"] == "applicability_unknown"
        assert assessment["applicability"]["status"] == "unknown"
        assert requirement["status"] == "unknown"
        assert assessment["verification"]["status"] == "not_checked"
        assert not any(row["id"] == cve_id and row.get("assessment") == "confirmed" for row in result["findings"])
