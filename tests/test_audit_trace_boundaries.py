"""Opt-in regression cases for legacy stage metadata in an otherwise valid report."""

from __future__ import annotations

import json
import os

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run stage metadata cases", allow_module_level=True)

from redposture_core.audit_models import AuditRecord, StageTrace  # noqa: E402


@pytest.mark.parametrize(
    ("numbers", "attempt", "duration"),
    [
        ({"attempt": 2, "duration_ms": 19}, 2, 19),
        ({"attempt": "2", "duration_ms": "19"}, 2, 19),
        ({"attempt": 2.0, "duration_ms": 19.0}, 2, 19),
        ({"attempt": None, "duration_ms": None}, 1, 0),
    ],
    ids=["integers", "legacy-strings", "integral-floats", "nulls"],
)
def test_stage_trace_accepts_supported_number_representations(
    numbers: dict[str, object], attempt: int, duration: int
) -> None:
    trace = StageTrace.from_mapping({"stage_name": "export", "result": "partial", **numbers})
    payload = json.loads(json.dumps(trace.to_dict()))

    assert payload == {
        "stage_name": "export",
        "result": "partial",
        "attempt": attempt,
        "duration_ms": duration,
        "error": None,
    }
    assert StageTrace.from_mapping(payload) == trace


@pytest.mark.parametrize(
    ("field", "invalid"),
    [("duration_ms", "unknown"), ("duration_ms", [7]), ("attempt", "unavailable"), ("attempt", {"index": 2})],
    ids=["duration-string", "duration-list", "attempt-string", "attempt-object"],
)
def test_invalid_stage_number_preserves_other_report_evidence(field: str, invalid: object) -> None:
    valid_stage = StageTrace("prepare", duration_ms=13).to_dict()
    issue = "fixture operation incomplete"
    raw = {
        "host": "fixture.invalid",
        "port": 1234,
        "status": "partial",
        "note": "evidence from another stage",
        "stages": [
            valid_stage,
            {
                "stage_name": "export",
                "result": "partial",
                "error": issue,
                "attempt": 2,
                "duration_ms": 9,
                field: invalid,
            },
        ],
    }

    record = AuditRecord.from_mapping(json.loads(json.dumps(raw)))
    published = record.to_dict()

    assert published["host"] == raw["host"] and published["status"] == "partial"
    assert published["note"] == raw["note"]
    assert published["stages"][0] == valid_stage
    partial_stage = published["stages"][1]
    assert partial_stage["stage_name"] == "export" and partial_stage["result"] == "partial"
    assert issue in partial_stage["error"]
    assert f"stage_trace.{field}:" in partial_stage["error"]
    assert partial_stage["attempt"] == (1 if field == "attempt" else 2)
    assert partial_stage["duration_ms"] == (0 if field == "duration_ms" else 9)
    assert AuditRecord.from_mapping(published).to_dict() == published


@pytest.mark.parametrize(
    ("field", "invalid", "default"),
    [("duration_ms", True, 0), ("duration_ms", 12.5, 0), ("attempt", -2, 1), ("attempt", "0", 1)],
    ids=["boolean-duration", "fractional-duration", "negative-attempt", "zero-attempt-string"],
)
def test_invalid_stage_number_is_not_published_as_a_measurement(field: str, invalid: object, default: int) -> None:
    trace = StageTrace.from_mapping({"stage_name": "export", "result": "partial", field: invalid})
    published = trace.to_dict()

    assert type(published[field]) is int and published[field] == default
    assert f"stage_trace.{field}:" in published["error"]
