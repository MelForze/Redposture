"""An exact, actor-bound CVE permission proof must not be lost or widened."""

from __future__ import annotations

import pytest

from redposture_core.cve import enumerate_record, load_catalog

CASES = (
    ("CVE-2026-10748", "nexus.nx_licensing_create_permission", "nx-licensing-create"),
    ("CVE-2026-77124", "nexus.script_run_permission", "nexus:script:*:run"),
)


def _assessment(cve_id, key, permission, *, observed=True, host="nexus.example", generic=None):
    def fact(value):
        return {
            "value": value,
            "source": "POST read-only access-check (current identity)",
            "module": "nexus",
            "host": host,
            "port": 8081,
            "scope": "selected_nexus_identity",
        }

    payload = {
        "host": "nexus.example",
        "port": 8081,
        "is_nexus": True,
        "is_registry": True,
        "nexus_info": {"version": "3.90.0"},
        "provided_credentials_ok": True,
        "auth_required": True,
        "cve_condition_observations": {
            key: fact(observed),
            "nexus.script_execution_disabled": fact(True),
        },
    }
    if generic is not None:
        payload["permissions"] = {permission: generic}
    result = enumerate_record("nexus", payload, catalog=load_catalog(), confirmed=True, credentials_provided=True)
    return next(row for row in result["assessments"] if row["id"] == cve_id)["applicability"]


@pytest.mark.parametrize("cve_id,key,permission", CASES)
def test_exact_target_condition_also_satisfies_its_duplicate_permission_requirement(cve_id, key, permission):
    assessment = _assessment(cve_id, key, permission)
    assert assessment["status"] == "conditions_met"
    assert assessment["vulnerability_confirmed"] is False
    assert next(r for r in assessment["requirements"] if r["id"] == "required_privileged_permission")["status"] == "met"


@pytest.mark.parametrize("cve_id,key,permission", CASES)
def test_other_target_permission_proof_stays_unknown(cve_id, key, permission):
    assert _assessment(cve_id, key, permission, host="other.example")["status"] == "unknown"


@pytest.mark.parametrize("cve_id,key,permission", CASES)
@pytest.mark.parametrize("observed,generic", [(True, False), (False, True)])
def test_conflicting_permission_sources_are_unknown_instead_of_confirmed_or_excluded(
    cve_id, key, permission, observed, generic
):
    assessment = _assessment(cve_id, key, permission, observed=observed, generic=generic)
    assert assessment["status"] == "unknown"
    relevant = [r for r in assessment["requirements"] if r["id"] in {key, "required_privileged_permission"}]
    assert len(relevant) == 2 and all(r["status"] == "unknown" for r in relevant)


@pytest.mark.parametrize("cve_id,key,permission", CASES)
def test_exact_permission_denial_remains_a_proven_prerequisite_failure(cve_id, key, permission):
    assert _assessment(cve_id, key, permission, observed=False)["status"] == "not_applicable"
