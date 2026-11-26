"""New manual API flags require their own executed CLI evidence, never a health check."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from scripts import matrix_flag_coverage as matrix

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/run_lab_matrix_sequential.sh"
CLASS = "tests.test_elastic_manual_endpoint_cli_runtime"
CASES = (
    "test_real_cli_manual_dump_discover_uses_single_response_and_never_accepts_rejected_pair[False-json]",
    "test_real_cli_manual_dump_discover_uses_single_response_and_never_accepts_rejected_pair[False-txt]",
    "test_real_cli_manual_dump_discover_uses_single_response_and_never_accepts_rejected_pair[True-json]",
    "test_real_cli_manual_dump_discover_uses_single_response_and_never_accepts_rejected_pair[True-txt]",
    "test_real_cli_anonymous_show_capabilities_is_explicit_and_owned",
    "test_large_manual_secret_is_emitted_once_before_final_footer_with_full_value[json]",
    "test_large_manual_secret_is_emitted_once_before_final_footer_with_full_value[txt]",
)
DESTS = {"show_capabilities", "endpoint", "dump"}


def _evidence(tmp_path, *, names=CASES, classname=CLASS, bad=None):
    status = tmp_path / "matrix-status.tsv"
    status.write_text(
        "module\tlabel\texpected_exit\texit_code\n"
        + "".join(f"{c.module}\t{c.label}\t0\t0\n" for c in matrix.parse_matrix_cases(SCRIPT.read_text()))
    )
    suite = ET.Element("testsuite")
    for name in names:
        case = ET.SubElement(suite, "testcase", {"classname": classname, "name": name})
        if bad and name == names[0]:
            ET.SubElement(case, bad)
    ET.ElementTree(suite).write(tmp_path / "focused-token-apis.xml")
    return matrix.build_coverage_report(SCRIPT, status_file=status)


def _missing(report):
    return {row["dest"] for row in report["missing_actions"].get("elastic", [])}


def test_manual_flags_are_planned_from_their_real_cli_suite():
    report = matrix.build_coverage_report(SCRIPT)
    assert not (_missing(report) & DESTS)
    rows = {row["dest"]: row for row in report["focused_actions"]["elastic"]}
    assert DESTS <= rows.keys()
    assert all(
        rows[dest]["status"] == "planned" and CLASS.replace(".", "/") + ".py" == rows[dest]["tests"] for dest in DESTS
    )


def test_complete_exact_cli_evidence_covers_all_three_flags(tmp_path):
    report = _evidence(tmp_path)
    assert not (_missing(report) & DESTS)
    rows = {row["dest"]: row for row in report["focused_actions"]["elastic"]}
    assert all(rows[dest]["status"] == "passed" for dest in DESTS)


@pytest.mark.parametrize("missing", CASES)
def test_one_missing_cli_scenario_cannot_grant_manual_flag_coverage(tmp_path, missing):
    assert _missing(_evidence(tmp_path, names=tuple(n for n in CASES if n != missing))) >= DESTS


@pytest.mark.parametrize("bad", ["failure", "error", "skipped"])
def test_failed_or_skipped_cli_scenario_cannot_grant_coverage(tmp_path, bad):
    assert _missing(_evidence(tmp_path, bad=bad)) >= DESTS


def test_generic_elastic_http_health_test_is_not_a_manual_api_proof(tmp_path):
    report = _evidence(tmp_path, names=("test_real_http_runner_prefix_tls_token_inventory_and_discovery[elastic]",))
    assert _missing(report) >= DESTS


def test_identical_case_names_in_another_module_are_not_evidence(tmp_path):
    assert _missing(_evidence(tmp_path, classname="tests.unrelated_fixture")) >= DESTS
