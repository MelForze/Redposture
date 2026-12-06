"""Product advisory scope must not inherit unrelated versions or API privileges."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.cve import CveCatalogError, _validate_entry, load_catalog
from redposture_core.inventory_adapters import ksc
from redposture_core.inventory_live import _cves


def payload(module: str, version: str | None, *, accepted: bool = True) -> dict[str, Any]:
    return {
        "product": module,
        "status": "identified",
        "product_version": version,
        "host": "service.invalid",
        "port": 443,
        "auth_required": True,
        "auth": {"status": "accepted" if accepted else "unknown"},
    }


def observations(row: dict[str, Any], **facts: bool) -> None:
    row["cve_condition_observations"] = {
        key: {
            "module": row["product"],
            "host": row["host"],
            "port": row["port"],
            "source": "read-only QA observation",
            "scope": "selected_endpoint",
            "value": value,
        }
        for key, value in facts.items()
    }


def assessment(result: dict[str, Any], cve: str, product: str) -> dict[str, Any]:
    return next(r for r in result["assessments"] if r["id"] == cve and r["product"] == product)


def test_extended_advisories_are_separate_from_the_existing_network_policy() -> None:
    catalog = load_catalog()
    assert len(catalog.entries) == 226
    assert len(catalog.product_advisories) == 7
    assert all("/AV:N/" in e["vector"] and e["score"] >= 7 for e in catalog.entries)
    for entry in catalog.product_advisories:
        with pytest.raises(CveCatalogError):
            _validate_entry(entry, set())
        assert _validate_entry(entry, set(), product_advisory=True)["advisory_scope"]


@pytest.mark.parametrize("fault", ["product", "scope", "score", "severity", "vector"])
def test_product_scope_is_not_a_global_validation_escape_hatch(fault: str) -> None:
    entry = copy.deepcopy(next(e for e in load_catalog().product_advisories if e["id"] == "CVE-2026-88941"))
    if fault == "product":
        entry["product"] = "apache_airflow"
    elif fault == "scope":
        entry["advisory_scope"] = "anything"
    elif fault == "score":
        entry["score"] = float("nan")
    elif fault == "severity":
        entry["severity"] = "CRITICAL"
    else:
        entry["vector"] = entry["vector"].replace("AV:L", "AV:N")
    with pytest.raises(CveCatalogError):
        _validate_entry(entry, set(), product_advisory=True)


def test_awx_exact_upstream_release_is_supported_without_controller_mapping() -> None:
    result = _cves("awx", payload("awx", "24.6.1"))
    assert result["status"] == "matched"
    assert {r["id"] for r in result["findings"]} == {"CVE-2026-71366", "CVE-2026-16544"}
    for row in result["assessments"]:
        assert row["applicability"]["vulnerability_confirmed"] is False
        assert row["verification"]["status"] == "not_checked"
    conditions = assessment(result, "CVE-2026-71366", "awx")["applicability"]["requirements"]
    assert next(r for r in conditions if r["id"] == "awx.notification_template_author")["status"] == "unknown"


@pytest.mark.parametrize("version", ["24.6.0", "25.0.0", "4.6.32-1.el8ap", None])
def test_unreviewed_awx_release_is_unknown_instead_of_fixed(version: str | None) -> None:
    result = _cves("awx", payload("awx", version))
    assert not result["findings"]
    assert result["status"] == "coverage_incomplete"
    assert {r["version_status"] for r in result["assessments"]} == {"unknown"}


def test_unknown_credentials_do_not_supply_awx_privileges() -> None:
    result = _cves("awx", payload("awx", "24.6.1", accepted=False))
    assert not result["findings"]
    assert result["status"] == "version_match_unverified"


@pytest.mark.parametrize(
    ("version", "candidate"),
    [("15.1.0.20748", True), ("15.1.0.22239", True), ("15.1.0.28509", False), ("17.0.0.3992", False)],
)
def test_ksc_cna_server_builds_are_exact_and_local_access_is_independent(version: str, candidate: bool) -> None:
    result = _cves("ksc", payload("ksc", version))
    rows = [r for r in result["findings"] if r["id"] == "CVE-2026-88941" and r["product"] == "ksc"]
    assert bool(rows) is candidate
    if candidate:
        requirements = {r["id"]: r for r in rows[0]["applicability"]["requirements"]}
        assert requirements["ksc.local_os_access"]["status"] == "unknown"
        assert requirements["ksc.windows_server"]["status"] == "unknown"
        assert rows[0]["access_basis"] == "local_access_required"


@pytest.mark.parametrize("accepted", [True, False])
def test_installer_candidate_neither_proves_network_rce_nor_requires_api_login(accepted: bool) -> None:
    row = payload("ksc", "11.0.0.1131", accepted=accepted)
    assert not _cves("ksc", row)["findings"], "A running server does not identify an installer artifact"
    row["cve_component_inventory"] = {
        "module": "ksc",
        "host": row["host"],
        "port": row["port"],
        "status": "partial",
        "source": "read-only installer artifact version",
        "components": [
            {
                "id": "administration-server-installer",
                "kind": "application",
                "version": "11.0.0.1131",
                "scope": "selected_endpoint",
            }
        ],
    }
    result = _cves("ksc", row)
    item = next(
        r for r in result["findings"] if r["id"] == "CVE-2020-25045" and r["product"] == "ksc_windows_installer"
    )
    assert item["advisory_scope"] == "installer" and "/AV:L/" in item["vector"]
    assert item["applicability"]["status"] == "unknown"
    observations(row, **{"ksc.server_installer_execution_context": False})
    row["cve_condition_observations"]["ksc.server_installer_execution_context"]["component_id"] = (
        "administration-server-installer"
    )
    assert not any(
        r["id"] == item["id"] and r["product"] == "ksc_windows_installer" for r in _cves("ksc", row)["findings"]
    )


def test_server_build_is_never_used_as_console_or_network_agent_version() -> None:
    result = _cves("ksc", payload("ksc", "17.0.14522"))
    assert not result["findings"]
    for product in ("ksc_web_console", "ksc_network_agent_windows", "ksc_windows_installer"):
        rows = [r for r in result["assessments"] if r["product"] == product]
        assert rows and all(r["detected_version"] is None and r["version_status"] == "unknown" for r in rows)


def test_local_conditions_are_target_bound_and_clean_linux_evidence_excludes_windows_issue() -> None:
    row = payload("ksc", "15.1.0.22239")
    observations(row, **{"ksc.windows_server": False})
    result = _cves("ksc", row)
    assert not any(r["id"] == "CVE-2026-88941" for r in result["findings"])
    row["cve_condition_observations"]["ksc.windows_server"]["host"] = "other.invalid"
    result = _cves("ksc", row)
    assert any(r["id"] == "CVE-2026-88941" and r["product"] == "ksc" for r in result["findings"])


def test_unconfirmed_service_cannot_borrow_catalog_or_authenticated_facts() -> None:
    row = payload("awx", "24.6.1")
    row["status"] = "unverified"
    result = _cves("awx", row)
    assert result["reason"] == "service_not_confirmed" and not result["findings"]


@pytest.mark.parametrize(
    ("name", "linux", "expected"),
    [
        ("Kaspersky Security Center", False, True),
        ("Kaspersky Security Center Linux", True, False),
        ("Kaspersky Security Center Linux", None, False),
        ("Kaspersky Security Center", None, None),
        ("Kaspersky Security Center Linux", False, None),
    ],
)
def test_ksc_platform_uses_clean_explicit_server_metadata_only(
    name: str, linux: bool | None, expected: bool | None
) -> None:
    class Pool:
        def request_once(self, *_args: Any, **_kwargs: Any) -> HttpResponse:
            info: dict[str, Any] = {
                "KLADMSRV_PRODUCT_NAME": name,
                "KLADMSRV_PRODUCT_FULL_VERSION": "15.1.0.22239",
                "KLADMSRV_SERVER_VERSION_ID": 100,
            }
            if linux is not None:
                info["KLADMSRV_LINUX_EDITION"] = linux
            return HttpResponse(status=200, headers={}, body=json.dumps({"PxgRetVal": info}).encode())

    pool: Any = Pool()
    row, _response = ksc._metadata("https://service.invalid", pool, token=None)
    observed = row.get("cve_condition_observations", {}).get("ksc.windows_server", {}).get("value")
    assert observed is expected
    result = _cves("ksc", {**payload("ksc", "15.1.0.22239"), **row, "host": "service.invalid", "port": 443})
    item = assessment(result, "CVE-2026-88941", "ksc")
    assert item["applicability"]["status"] == ("not_applicable" if expected is False else "unknown")


@pytest.mark.parametrize(
    ("version", "candidate"), [("17.0.14522", True), ("17.0.14734", False), ("15.1.1593", True), ("15.1.1597", False)]
)
def test_console_package_has_its_own_version_and_requires_target_bound_inventory(version: str, candidate: bool) -> None:
    row = payload("ksc", "17.0.0.3992")
    row["cve_component_inventory"] = {
        "module": "ksc",
        "host": row["host"],
        "port": row["port"],
        "status": "partial",
        "source": "read-only package inventory",
        "components": [{"id": "web-console", "kind": "application", "version": version, "scope": "selected_endpoint"}],
    }
    result = _cves("ksc", row)
    findings = [r for r in result["findings"] if r["id"] == "CVE-2026-111497"]
    assert bool(findings) is candidate
    if candidate:
        assert findings[0]["detected_version"] == version
        assert findings[0]["impact"] == "denial_of_service"
        assert findings[0]["score_scope"] == "upstream_component"
        assert findings[0]["applicability"]["vulnerability_confirmed"] is False
    row["cve_component_inventory"]["host"] = "foreign.invalid"
    assert not any(r["id"] == "CVE-2026-111497" for r in _cves("ksc", row)["findings"])


def test_console_fixed_package_is_distinct_from_an_unreviewed_future_release() -> None:
    row = payload("ksc", "17.0.0.3992")
    inventory: dict[str, Any] = {
        "module": "ksc",
        "host": row["host"],
        "port": row["port"],
        "status": "partial",
        "source": "package observation",
        "components": [
            {"id": "web-console", "kind": "application", "version": "17.0.14734", "scope": "selected_endpoint"}
        ],
    }
    row["cve_component_inventory"] = inventory
    result = _cves("ksc", row)
    assert assessment(result, "CVE-2026-111497", "ksc_web_console")["version_status"] == "outside_affected_range"
    inventory["components"][0]["version"] = "18.0.0"
    result = _cves("ksc", row)
    assert assessment(result, "CVE-2026-111497", "ksc_web_console")["version_status"] == "unknown"


@pytest.mark.parametrize("foreign", ["scope", "component_id"])
def test_console_condition_cannot_borrow_a_server_or_different_host_fact(foreign: str) -> None:
    row = payload("ksc", "17.0.0.3992")
    row["cve_component_inventory"] = {
        "module": "ksc",
        "host": row["host"],
        "port": row["port"],
        "status": "partial",
        "source": "package observation",
        "components": [
            {"id": "web-console", "kind": "application", "version": "17.0.14522", "scope": "selected_endpoint"}
        ],
    }
    observations(row, **{"ksc.web_console_brotli_traffic_path": False})
    fact = row["cve_condition_observations"]["ksc.web_console_brotli_traffic_path"]
    fact["component_id"] = "web-console"
    fact[foreign] = "different-component-or-machine"
    result = _cves("ksc", row)
    assert any(r["id"] == "CVE-2026-111497" for r in result["findings"])
    fact.update(component_id="web-console", scope="selected_endpoint")
    result = _cves("ksc", row)
    assert not any(r["id"] == "CVE-2026-111497" for r in result["findings"])


def test_unknown_local_release_does_not_inherit_the_api_account_as_local_access() -> None:
    result = _cves("ksc", payload("ksc", None))
    assert result["status"] == "coverage_incomplete"
    assert not result["findings"]


def test_installer_patch_a_is_not_guessed_from_the_numeric_12_version() -> None:
    row = payload("ksc", "17.0.0.3992")
    row["cve_component_inventory"] = {
        "module": "ksc",
        "host": row["host"],
        "port": row["port"],
        "status": "partial",
        "source": "package observation",
        "components": [{"id": "web-console", "kind": "application", "version": "12.0", "scope": "selected_endpoint"}],
    }
    result = _cves("ksc", row)
    assert assessment(result, "CVE-2020-25045", "ksc_web_console")["version_status"] == "unknown"


@pytest.mark.parametrize(
    "field,value", [("host", "foreign.invalid"), ("port", True), ("port", None), ("source", ""), ("module", "netbox")]
)
def test_component_inventory_rejects_unbound_or_invalid_identity(field: str, value: Any) -> None:
    row = payload("ksc", "17.0.0.3992")
    row["cve_component_inventory"] = {
        "module": "ksc",
        "host": row["host"],
        "port": row["port"],
        "status": "complete",
        "scope": "selected_endpoint",
        "source": "package observation",
        "components": [],
    }
    row["cve_component_inventory"][field] = value
    result = _cves("ksc", row)
    assert result["component_inventory"]["status"] == "unavailable"
    assert assessment(result, "CVE-2026-111497", "ksc_web_console")["applicability"]["status"] == "unknown"
