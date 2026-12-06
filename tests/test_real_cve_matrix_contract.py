from __future__ import annotations

import runpy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_real_cve_matrix_has_vulnerable_and_fixed_vendor_versions() -> None:
    namespace = runpy.run_path(
        str(ROOT / "scripts/verify_real_cve_matrix.py"),
        run_name="redposture_real_cve_matrix",
    )
    cases = namespace["CASES"]
    compose = (ROOT / "tests/fixtures/cve_version_matrix/docker-compose.yml").read_text(encoding="utf-8")

    by_module: dict[str, list[object]] = {}
    for case in cases:
        by_module.setdefault(case.module, []).append(case)
        assert f":{case.version}" in compose
    assert set(by_module) == {"redis", "grafana", "postgres"}
    for module_cases in by_module.values():
        for cve in {case.cve for case in module_cases}:
            boundary_cases = [case for case in module_cases if case.cve == cve]
            assert {case.affected for case in boundary_cases} == {False, True}, cve
            assert len({case.version for case in boundary_cases}) >= 2, cve
    assert all(case.username and case.password for case in by_module["postgres"])


@pytest.mark.parametrize("version_affected", [True, False])
@pytest.mark.parametrize("fault", [None, "range", "unknown", "present", "missing", "finding"])
def test_postgres_matrix_checks_version_and_proved_component_absence(version_affected, fault):
    from scripts import verify_real_cve_matrix as matrix

    case = next(c for c in matrix.CASES if c.module == "postgres" and c.affected is version_affected)
    condition = {"id": "postgres.plperl_extension_present", "status": "not_met"}
    applicability = {
        "status": "not_applicable",
        "reason": "required_condition_not_met" if version_affected else "version_outside_range",
        "requirements": [condition],
    }
    assessment = {
        "id": case.cve,
        "version_status": "affected_range" if version_affected else "outside_affected_range",
        "applicability": applicability,
    }
    record = {
        "server_version": case.version,
        "cve_enumeration": {"assessments": [assessment], "findings": []},
    }
    if fault == "range":
        assessment["version_status"] = "unknown"
    elif fault == "unknown":
        condition["status"] = "unknown"
    elif fault == "present":
        condition["status"] = "met"
    elif fault == "missing":
        applicability["requirements"] = []
    elif fault == "finding":
        record["cve_enumeration"]["findings"] = [{"id": case.cve}]
    if fault is not None:
        with pytest.raises(AssertionError):
            matrix._verify_case(case, record)
    else:
        assert "component absent" in matrix._verify_case(case, record)
