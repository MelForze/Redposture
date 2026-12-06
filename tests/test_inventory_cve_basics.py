"""New product CVEs require the correct release and independent prerequisites."""

from __future__ import annotations

from datetime import date
from typing import Any

import pytest

from redposture_core import inventory_live
from redposture_core.cve import load_catalog, render_finding_lines, version_in_range
from redposture_core.inventory_live import _cves

_NETBOX_CVE = "CVE-2026-29514"
_PERMISSION = "netbox.template_author_permission"


@pytest.fixture(autouse=True)
def _stable_catalog_review_date(monkeypatch: pytest.MonkeyPatch) -> None:
    original = inventory_live.enumerate_record

    def enumerate_as_of_review(*args: Any, **kwargs: Any) -> dict[str, Any]:
        return original(*args, **{**kwargs, "as_of": date(2026, 12, 3)})

    monkeypatch.setattr(inventory_live, "enumerate_record", enumerate_as_of_review)


def _netbox(version: str | None = "4.5.4", *, accepted: bool = True) -> dict[str, Any]:
    return {
        "host": "netbox.invalid",
        "port": 443,
        "product": "netbox",
        "status": "identified",
        "product_version": version,
        "auth_required": True,
        "auth": {"status": "accepted" if accepted else "unknown"},
    }


@pytest.mark.parametrize(
    ("version", "affected"),
    [("4.3.4", False), ("4.3.5", True), ("4.4.0", True), ("4.5.4", True), ("4.6.0", True), ("4.6.1", False)],
)
def test_netbox_cna_affected_versions_remain_bounded(version: str, affected: bool) -> None:
    entry = next(item for item in load_catalog().entries if item["id"] == _NETBOX_CVE)
    assert any(version_in_range(version, item) is True for item in entry["affected"]) is affected
    result = _cves("netbox", _netbox(version))
    assert bool(result["findings"]) is affected


def test_netbox_verified_login_does_not_prove_template_author_permissions() -> None:
    result = _cves("netbox", _netbox())
    (finding,) = result["findings"]
    assert finding["id"] == _NETBOX_CVE
    assert finding["assessment"] == "applicability_unknown"
    assert finding["applicability"]["vulnerability_confirmed"] is False
    requirements = {item["id"]: item for item in finding["applicability"]["requirements"]}
    assert requirements[_PERMISSION]["status"] == "unknown"
    assert requirements["low_privilege_access"]["status"] == "met"
    assert finding["verification"]["status"] == "not_checked"
    text = "\n".join(render_finding_lines({"cve_enumeration": result}, label="NETBOX", host="netbox.invalid", port=443))
    assert "potentially affected" in text and "confirmed" not in text


@pytest.mark.parametrize("value", [True, False])
def test_netbox_only_target_bound_template_permission_observations_are_used(value: bool) -> None:
    payload = _netbox()
    payload["cve_condition_observations"] = {
        _PERMISSION: {
            "module": "netbox",
            "host": payload["host"],
            "port": payload["port"],
            "source": "read-only current identity permission observation",
            "scope": "current_identity_template_author",
            "value": value,
        }
    }
    assessment = _cves("netbox", payload)["assessments"][0]
    assert assessment["applicability"]["status"] == ("conditions_met" if value else "not_applicable")
    assert assessment["applicability"]["vulnerability_confirmed"] is False
    payload["cve_condition_observations"][_PERMISSION]["host"] = "another.invalid"
    assert _cves("netbox", payload)["assessments"][0]["applicability"]["status"] == "unknown"


@pytest.mark.parametrize("version", [None, "not-a-version"])
def test_netbox_unknown_release_is_not_guessed_from_cve_or_authentication(version: str | None) -> None:
    result = _cves("netbox", _netbox(version))
    assert result["status"] == "version_unknown"
    (finding,) = result["findings"]
    assert finding["id"] == _NETBOX_CVE
    assert finding["detected_version"] is None
    assert finding["version_assessment"] == "unknown"
    assert finding["assessment"] == "applicability_unknown"
    assert result["assessments"][0]["version_status"] == "unknown"
    assert result["assessments"][0]["applicability"]["vulnerability_confirmed"] is False
    text = "\n".join(render_finding_lines({"cve_enumeration": result}, label="NETBOX", host="netbox.invalid", port=443))
    assert "Possibly " + _NETBOX_CVE in text


def test_netbox_unverified_credentials_do_not_supply_required_low_privilege_access() -> None:
    result = _cves("netbox", _netbox(accepted=False))
    assert not result["findings"]
    assert result["status"] == "version_match_unverified"
    requirements = {item["id"]: item for item in result["assessments"][0]["applicability"]["requirements"]}
    assert requirements["low_privilege_access"]["status"] == "unknown"


@pytest.mark.parametrize(("module", "version"), [("awx", "24.6.0"), ("ksc", "16.1.0.6517")])
def test_unreviewed_releases_and_missing_component_versions_are_not_proven_safe(module: str, version: str) -> None:
    payload = _netbox(version)
    payload["product"] = module
    result = _cves(module, payload)
    assert result["status"] == "coverage_incomplete"
    assert any(row["version_status"] == "unknown" for row in result["assessments"])
    assert not result["findings"]
    assert result["products"][0]["product_key"] == module
    assert result["products"][0]["version"] == version
