from __future__ import annotations

import pytest

from redposture_core.vmware_advisories import assess_vmware_advisories


def _assessment(product: str, version: str | None, build: str | None = None, **extra: str) -> dict:
    return {"asset": "test-asset", "product": product, "version": version, "build": build, **extra}


def test_vcenter_only_reports_version_below_documented_fixed_release() -> None:
    result = assess_vmware_advisories(
        [
            _assessment("vmware.vcenter_server", "9.1.0.0"),
            _assessment("vmware.vcenter_server", "9.1.1.0200", "25500000"),
            _assessment("vmware.vcenter_server", "8.0.3", "24022515"),
        ]
    )
    rows = result["assessments"]
    assert [row["status"] for row in rows] == ["possible", "not_candidate", "unknown"]
    assert rows[0]["vmsa"] == "VMSA-2026-0009.1"
    assert rows[0]["cves"] == ["CVE-2026-123890"]
    assert rows[0]["fixed_version"] == "9.1.1.0200"
    assert rows[1]["reason"] == "version_matches_vendor_fixed_version"
    assert rows[2]["reason"] == "version_branch_not_explicitly_covered"


def test_esxi_requires_numeric_build_and_uses_branch_specific_boundary() -> None:
    result = assess_vmware_advisories(
        [
            _assessment("vmware.esxi", "8.0.3", "24585382"),
            _assessment("vmware.esxi", "8.0.3", "24585383"),
            _assessment("vmware.esxi", "8.0.3"),
            _assessment("vmware.esxi", "8.0.2", "24585301"),
            _assessment("vmware.esxi", "8.0.1", "20000000"),
        ]
    )
    rows = result["assessments"]
    assert [row["status"] for row in rows] == ["possible", "not_candidate", "unknown", "not_candidate", "unknown"]
    assert rows[0]["fixed_version"] == "ESXi 8.0 U3d build 24585383"
    assert rows[0]["cves"] == ["CVE-2025-22224", "CVE-2025-22225", "CVE-2025-22226"]


def test_nsx_uses_only_explicitly_scoped_patch_lines() -> None:
    result = assess_vmware_advisories(
        [
            _assessment("vmware.nsx", "4.2.1.3.0.24533884"),
            _assessment("vmware.nsx", "4.2.1.4.0.25000000"),
            _assessment("vmware.nsx", "4.2.0"),
            _assessment("vmware.nsx", "4.1.2.5"),
            _assessment("vmware.nsx", "4.0.4"),
            _assessment("vmware.nsx", "3.2.3.0.24000000"),
        ]
    )
    rows = result["assessments"]
    assert [row["status"] for row in rows] == [
        "possible",
        "not_candidate",
        "possible",
        "possible",
        "possible",
        "possible",
    ]
    assert rows[0]["fixed_version"] == "4.2.1.4"
    assert rows[2]["fixed_version"] == "4.2.2.1"
    assert rows[3]["fixed_version"] == "4.1.2.6"
    assert rows[4]["fixed_version"] == "4.1.2.6"
    assert rows[5]["fixed_version"] == "3.2.4.2"


def test_sddc_manager_uses_distinct_version_lines_and_unknown_for_missing_version() -> None:
    result = assess_vmware_advisories(
        [
            _assessment("vmware.sddc_manager", "5.2.4"),
            _assessment("vmware.sddc_manager", "5.2.1.0-00123"),
            _assessment("vmware.sddc_manager", "9.0.2.0100"),
            _assessment("vmware.sddc_manager", None),
        ]
    )
    rows = result["assessments"]
    assert [row["status"] for row in rows] == ["possible", "possible", "not_candidate", "unknown"]
    assert rows[0]["fixed_version"] == "5.2.5"
    assert rows[1]["fixed_version"] == "5.2.5"
    assert rows[2]["fixed_version"] == "9.0.2.0100"
    assert rows[3]["reason"] == "version_missing_or_unparseable"


def test_tools_requires_windows_platform_and_reports_missing_platform_unknown() -> None:
    result = assess_vmware_advisories(
        [
            _assessment("vmware.tools", "12.5.4", platform="Windows"),
            _assessment("vmware.tools", "12.5.4"),
            _assessment("vmware.tools", "12.5.5", platform="Windows"),
        ]
    )
    rows = result["assessments"]
    assert [row["status"] for row in rows] == ["possible", "unknown", "not_candidate"]
    assert rows[0]["fixed_version"] == "12.5.5"
    assert rows[1]["reason"] == "windows_guest_platform_not_established"


def test_unknown_product_has_no_invented_advisory_match() -> None:
    result = assess_vmware_advisories([_assessment("vmware.tanzu_mysql", "3.0.0")])
    assert result["assessments"] == []
    assert "absence from this selected advisory set does not mean unaffected" in result["limitations"]


def test_rejects_non_list_inventory() -> None:
    with pytest.raises(TypeError, match="inventory must be a list"):
        assess_vmware_advisories({"product": "vmware.vcenter_server"})


@pytest.mark.parametrize(
    "product,version,extra",
    [
        ("vmware.vcenter_server", "9.1.1.0200-rc1", {}),
        ("vmware.nsx", "4.2.2.1-rc1", {}),
        ("vmware.sddc_manager", "5.2.5-rc1", {}),
        ("vmware.tools", "13.1.5.0-rc1", {"platform": "Windows"}),
        ("vmware.vcenter_server", "9.1.1.0200+unqualified", {}),
    ],
)
def test_unqualified_suffix_never_proves_vendor_fixed_release(product, version, extra):
    result = assess_vmware_advisories([_assessment(product, version, **extra)])
    assert result["assessments"]
    assert all(r["status"] == "unknown" for r in result["assessments"])
