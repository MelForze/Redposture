#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"
export REDPOSTURE_QA_PROJECT_PREFIX="${REDPOSTURE_QA_PROJECT_PREFIX:-redpostureqa$$}"
ARTIFACT_DIR="${1:-/tmp/redposture_versions_$(date -u +%Y%m%d_%H%M%S)}"
if [ -d "${ARTIFACT_DIR}" ] && [ -n "$(ls -A "${ARTIFACT_DIR}")" ]; then
  echo "[error] version QA output directory is not empty: ${ARTIFACT_DIR}" >&2
  exit 2
fi
mkdir -p "${ARTIFACT_DIR}"
PYTHON_BIN="${PYTHON_BIN:-${ROOT_DIR}/.venv/bin/python}"
if [ ! -x "${PYTHON_BIN}" ]; then
  PYTHON_BIN=python3
fi

echo "== Redis, Grafana and PostgreSQL CVE boundaries =="
set +e
PYTHON="${PYTHON_BIN}" ./scripts/run_real_cve_matrix.sh 2>&1 | tee "${ARTIFACT_DIR}/cve-boundaries.log"
pipeline_status=("${PIPESTATUS[@]}")
boundary_rc=${pipeline_status[0]}
if [[ "${boundary_rc}" -eq 0 ]]; then boundary_rc=${pipeline_status[1]}; fi
echo "== Airflow and Elasticsearch release detection =="
"${PYTHON_BIN}" scripts/run_extended_version_matrix.py "${ARTIFACT_DIR}/extended" 2>&1 | tee "${ARTIFACT_DIR}/extended.log"
pipeline_status=("${PIPESTATUS[@]}")
extended_rc=${pipeline_status[0]}
if [[ "${extended_rc}" -eq 0 ]]; then extended_rc=${pipeline_status[1]}; fi
echo "== Other real-service release pairs and module actions =="
"${PYTHON_BIN}" scripts/run_service_version_matrix.py "${ARTIFACT_DIR}/compatibility" 2>&1 | tee "${ARTIFACT_DIR}/compatibility.log"
pipeline_status=("${PIPESTATUS[@]}")
compatibility_rc=${pipeline_status[0]}
if [[ "${compatibility_rc}" -eq 0 ]]; then compatibility_rc=${pipeline_status[1]}; fi
set -e

"${PYTHON_BIN}" - "${ARTIFACT_DIR}" "${boundary_rc}" "${extended_rc}" "${compatibility_rc}" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
checkout = Path.cwd()
boundary_rc, extended_rc, compatibility_rc = map(int, sys.argv[2:])
errors = []

def read_json(path, section, expected_type, fallback):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        errors.append({"section": section, "path": str(path), "error": f"cannot read valid JSON: {exc}"})
        return fallback
    if not isinstance(value, expected_type):
        errors.append({
            "section": section,
            "path": str(path),
            "error": f"expected JSON {expected_type.__name__}, got {type(value).__name__}",
        })
        return fallback
    return value

extended_path = root / "extended" / "results.json"
extended = read_json(extended_path, "extended", list, [])
if any(not isinstance(item, dict) or not isinstance(item.get("status"), str) for item in extended):
    errors.append({"section": "extended", "path": str(extended_path), "error": "results must contain status records"})
    extended = [item for item in extended if isinstance(item, dict)]
    extended_rc = extended_rc or 1
if len(extended) != 5 or any(item.get("status") != "passed" for item in extended):
    extended_rc = extended_rc or 1

compatibility_path = root / "compatibility" / "report.json"
compatibility = read_json(compatibility_path, "compatibility", dict, {})
compatibility_cases_path = checkout / "lab/services/version_matrix.json"
manifest = read_json(compatibility_cases_path, "compatibility manifest", dict, {})
if "cases" not in manifest:
    errors.append({
        "section": "compatibility manifest",
        "path": str(compatibility_cases_path),
        "error": "cases field is missing",
    })
compatibility_cases = manifest.get("cases", [])
if not isinstance(compatibility_cases, list):
    errors.append({
        "section": "compatibility manifest",
        "path": str(compatibility_cases_path),
        "error": "cases must be a JSON array",
    })
    compatibility_cases = []
if "results" not in compatibility:
    errors.append({"section": "compatibility", "path": str(compatibility_path), "error": "results field is missing"})
results = compatibility.get("results", [])
if not isinstance(results, list):
    errors.append({
        "section": "compatibility",
        "path": str(compatibility_path),
        "error": "results must be a JSON array",
    })
    results = []
else:
    for index, item in enumerate(results):
        case = item.get("case") if isinstance(item, dict) else None
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("status"), str)
            or not isinstance(case, dict)
            or not all(isinstance(case.get(key), str) for key in ("module", "expected_version", "fixture"))
        ):
            errors.append({
                "section": "compatibility",
                "path": str(compatibility_path),
                "error": f"result {index} must contain status and a complete case record",
            })
            break
if not isinstance(compatibility.get("interrupted"), bool):
    errors.append({
        "section": "compatibility",
        "path": str(compatibility_path),
        "error": "interrupted must be boolean",
    })
if (
    len(results) != len(compatibility_cases)
    or compatibility.get("interrupted")
    or any(not isinstance(item, dict) or item.get("status") != "passed" for item in results)
    or any(not isinstance(case, dict) for case in compatibility_cases)
):
    compatibility_rc = compatibility_rc or 1
if any(error["section"] == "compatibility" for error in errors):
    compatibility_rc = compatibility_rc or 1

coverage_path = checkout / "lab/services/coverage.json"
coverage = read_json(coverage_path, "coverage manifest", dict, {})
if "modules" not in coverage:
    errors.append({"section": "coverage manifest", "path": str(coverage_path), "error": "modules field is missing"})
modules = coverage.get("modules", {})
if not isinstance(modules, dict) or any(
    not isinstance(info, dict) or not isinstance(info.get("fidelity"), str) for info in modules.values()
):
    errors.append({
        "section": "coverage manifest",
        "path": str(coverage_path),
        "error": "modules must map names to fidelity records",
    })
    modules = {}
tested_releases = {
    "airflow": ["2.9.2", "2.9.3", "2.10.5"],
    "elastic": ["Elasticsearch 8.13.4", "Elasticsearch 8.15.0"],
    "grafana": ["11.0.0", "11.0.5", "11.1.5", "11.1.6"],
    "postgres": ["16.4", "16.5"],
    "redis": ["7.0.3", "7.0.4", "7.0.5"],
}
for result in results:
    if (
        not isinstance(result, dict)
        or not isinstance(result.get("case"), dict)
        or not isinstance(result.get("status"), str)
    ):
        continue
    case = result["case"]
    if not all(isinstance(case.get(key), str) for key in ("module", "expected_version", "fixture")):
        continue
    tested_releases.setdefault(case["module"], []).append({
        "release": case["expected_version"], "fixture": case["fixture"], "status": result["status"],
    })
remaining_modules = sorted(
    module for module, info in modules.items()
    if info["fidelity"] in {"real", "mixed"} and module not in tested_releases
)
report = {
    "status": "passed" if boundary_rc == extended_rc == compatibility_rc == 0 and not errors else "failed",
    "cve_boundary_exit_code": boundary_rc,
    "extended_exit_code": extended_rc,
    "compatibility_exit_code": compatibility_rc,
    "cve_boundary_cases": 10,
    "extended_cases": len(extended),
    "extended_results": extended,
    "compatibility_results": compatibility,
    "tested_releases": tested_releases,
    "remaining_real_or_mixed_modules": remaining_modules,
    "release_boundary_cases": sum(
        isinstance(item, dict)
        and isinstance(item.get("case"), dict)
        and item["case"].get("validation_kind") == "cve_boundary"
        for item in results
    ),
    "total_cases": 10 + len(extended) + len(results),
}
if errors:
    report["section_errors"] = errors
(root / "report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
lines = [
    "# Real-version QA",
    "",
    f"Status: **{report['status']}**",
    "",
    f"- Redis/Grafana/PostgreSQL CVE boundaries: {boundary_rc=}, ten cases; see `cve-boundaries.log`.",
    f"- Airflow/Elasticsearch version and CVE checks: {extended_rc=}, {len(extended)} cases; see `extended/report.md`.",
    f"- Other release checks: {compatibility_rc=}, {len(compatibility_cases)} cases; see `compatibility/report.md`.",
    "- Boundary assertions are saved per case; release compatibility alone is not proof of an affected/fixed transition.",
    "- Artifacts use only local targets. Each lab stack is stopped after its cases.",
    "- Real/mixed modules still missing multi-release coverage:",
    "  " + ", ".join(remaining_modules) + ".",
]
if errors:
    lines.extend(["", "## Artifact errors", ""])
    lines.extend(
        f"- {error['section']} (`{error['path']}`): {error['error']}"
        for error in errors
    )
(root / "report.md").write_text("\n".join(lines) + "\n")
print(root / "report.md")
raise SystemExit(0 if report["status"] == "passed" else 1)
PY

if [ "${boundary_rc}" -ne 0 ] || [ "${extended_rc}" -ne 0 ] || [ "${compatibility_rc}" -ne 0 ]; then
  exit 1
fi
