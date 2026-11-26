"""Score independently labelled state evidence without hiding unknowns/errors."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from itertools import zip_longest
from pathlib import Path
from typing import Any


def compare_observations(left: dict[str, Any], right: dict[str, Any]) -> list[dict[str, str]]:
    """Report type, presence and value differences without copying payloads."""
    missing = object()
    changes: list[dict[str, str]] = []

    def compare(a: Any, b: Any, path: str) -> None:
        if a is missing or b is missing:
            difference = "missing_left" if a is missing else "missing_right"
        elif type(a) is not type(b):
            difference = "type"
        elif isinstance(a, dict):
            for key in sorted(a.keys() | b.keys()):
                escaped = key.replace("~", "~0").replace("/", "~1")
                compare(a.get(key, missing), b.get(key, missing), f"{path}/{escaped}")
            return
        elif isinstance(a, list):
            for index, (first, second) in enumerate(zip_longest(a, b, fillvalue=missing)):
                compare(first, second, f"{path}/{index}")
            return
        elif a == b:
            return
        else:
            difference = "value"
        changes.append(
            {
                "path": path,
                "difference": difference,
                "left_type": "missing" if a is missing else type(a).__name__,
                "right_type": "missing" if b is missing else type(b).__name__,
            }
        )

    compare(left, right, "")
    return changes


def summarize_observations(
    records_by_scope: dict[str, list[dict[str, Any]]],
) -> dict[str, dict[str, dict[str, Any]]]:
    """Describe presence and values across scopes without inventing truth labels."""
    fields = sorted({key for records in records_by_scope.values() for record in records for key in record})
    result: dict[str, dict[str, dict[str, Any]]] = {}
    for scope, records in records_by_scope.items():
        result[scope] = counts = {}
        for field in fields:
            values = [record[field] for record in records if field in record]
            missing = len(records) - len(values)
            # JSON serialisation distinguishes booleans from numeric zero/one.
            distinct = {json.dumps(value, sort_keys=True, ensure_ascii=False) for value in values}
            counts[field] = {
                "present": len(values),
                "missing": missing,
                "explicit_null": sum(value is None for value in values),
                "distinct_values": len(distinct),
                "observed_values": [json.loads(value) for value in sorted(distinct)] if len(distinct) <= 4 else [],
                "values_omitted": len(distinct) > 4,
                "varies_by_target": len(distinct) > 1 or bool(values and missing),
            }
    return result


def _evidence_state(row: dict[str, Any], side: str, kind: str) -> str:
    value = row[side]
    state = row.get(f"{side}_state", "unknown" if value is None else "known")
    if state not in ("known", "unknown", "not_requested", "not_applicable"):
        raise ValueError("unsupported evidence state")
    if (state == "known") != (value is not None):
        raise ValueError("only a known state has a non-null value")
    if value is None:
        if not row.get(f"{side}_reason"):
            raise ValueError(f"a null {side} value requires a reason")
    elif kind == "count":
        if type(value) is not int or value < 0:
            raise ValueError("counts must be nonnegative integers or null")
    elif type(value) is not bool:
        raise ValueError("boolean/service decisions must be true, false or null")
    return str(state)


def summarize(rows: list[dict[str, Any]], required_ids: set[str] | None = None) -> dict[str, Any]:
    """Metrics refer only to these labelled cases, never to Internet accuracy.

    Detection FP/FN, erroneous booleans and unknowns are separate views of a
    decision. Their counters can overlap and must not be summed as case counts.
    Exceptions are errors, not negative product evidence or correct unknowns.
    Classification and scope cases are partitioned by the expected label, so
    correctly skipping a case doesn't inflate accuracy on applicable cases.
    """
    totals: Counter[str] = Counter()
    modules: dict[str, Counter[str]] = {}
    field_totals: dict[str, dict[str, Counter[str]]] = {}
    seen: set[str] = set()
    duplicates: list[str] = []
    missing_actual: list[str] = []
    for row in rows:
        identity = row.get("id")
        module = row.get("module")
        field = row.get("field")
        if (
            not isinstance(identity, str)
            or not identity
            or not isinstance(module, str)
            or not module
            or not isinstance(field, str)
            or not field
        ):
            raise ValueError("every case requires a nonempty id, module and field")
        if identity in seen:
            duplicates.append(identity)
            continue
        seen.add(identity)
        kind = row.get("kind")
        if kind not in {"service", "boolean", "count"}:
            raise ValueError(f"unsupported state kind: {kind!r}")
        if "expected" not in row:
            raise ValueError(f"missing expected label for case {identity!r}")
        expected_state = _evidence_state(row, "expected", kind)
        group = "classification" if expected_state in {"known", "unknown"} else "scope"
        counts = modules.setdefault(module, Counter())
        field_counts = field_totals.setdefault(module, {}).setdefault(field, Counter())
        targets = (totals, counts, field_counts)
        for target in targets:
            target["cases"] += 1
            target[f"{group}_cases"] += 1
        if row.get("error"):
            for target in targets:
                target["errors"] += 1
            continue
        if "actual" not in row:
            missing_actual.append(identity)
            for target in targets:
                target["missing_actual"] += 1
            continue
        expected, actual = row["expected"], row["actual"]
        actual_state = _evidence_state(row, "actual", kind)
        correct = expected == actual and expected_state == actual_state
        metrics = {"decisions": 1, "correct" if correct else "wrong": 1}
        if correct:
            metrics[f"{group}_correct"] = 1
        if actual_state == "unknown":
            metrics["justified_unknown" if expected_state == "unknown" else "unjustified_unknown"] = 1
        if actual_state in {"not_requested", "not_applicable"}:
            metrics[actual_state] = 1
        if actual_state != expected_state:
            metrics["state_mismatch"] = 1
        if kind != "count":
            if actual is True and expected is not True:
                metrics["false_true"] = 1
            if actual is False and expected is not False:
                metrics["false_false"] = 1
            if kind == "service":
                if expected is False and actual is True:
                    metrics["detection_fp"] = 1
                elif expected is True and actual is not True:
                    metrics["detection_fn"] = 1
        elif actual != expected:
            metrics["count_mismatch"] = 1
        for target in targets:
            target.update(metrics)
    fields = (
        "cases",
        "decisions",
        "correct",
        "wrong",
        "errors",
        "missing_actual",
        "classification_cases",
        "classification_correct",
        "scope_cases",
        "scope_correct",
        "detection_fp",
        "detection_fn",
        "false_true",
        "false_false",
        "justified_unknown",
        "unjustified_unknown",
        "count_mismatch",
        "not_requested",
        "not_applicable",
        "state_mismatch",
    )
    missing = sorted(required_ids - seen) if required_ids is not None else []
    extra = sorted(seen - required_ids) if required_ids is not None else []
    failed = not rows or bool(totals["wrong"] or totals["errors"] or duplicates or missing or extra or missing_actual)
    return {
        "status": "FAIL" if failed else "PASS",
        "scope": "labelled controlled corpus only; not a real-network accuracy estimate",
        "totals": {field: totals[field] for field in fields},
        "modules": {module: {field: counts[field] for field in fields} for module, counts in sorted(modules.items())},
        "fields": {
            module: {name: {metric: counts[metric] for metric in fields} for name, counts in sorted(entries.items())}
            for module, entries in sorted(field_totals.items())
        },
        "duplicate_ids": duplicates,
        "missing_actual_ids": sorted(missing_actual),
        "missing_ids": missing,
        "extra_ids": extra,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    data = json.loads(options.input.read_text())
    result = summarize(data["rows"], set(data["required_ids"]))
    options.output.write_text(json.dumps(result, indent=2) + "\n")
    return int(result["status"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
