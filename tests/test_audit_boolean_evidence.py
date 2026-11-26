"""The shared public model must not invent verdicts from Python truthiness."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord, CredentialAttempt
from redposture_core.module_registry import AUDIT_MODULE_NAMES
from redposture_core.stage_runtime import AuditCommandPlan, AuditCommandRunner, ModuleAuditSpec


class Unverified:
    def __bool__(self):
        raise AssertionError("a verdict must never call arbitrary __bool__")


UNSUPPORTED = [
    0,
    1,
    -1,
    2,
    0.0,
    1.0,
    float("nan"),
    float("inf"),
    [],
    [False],
    {},
    {"allowed": False},
    "unknown",
    "unverified",
    "",
    "partial",
    "denied",
    "not_requested",
    b"true",
    Unverified(),
]


@pytest.mark.parametrize("value", UNSUPPORTED)
def test_public_model_unknown_never_becomes_boolean_for_any_module(value):
    # One common decoder exercised across every consumer, not 32 independent
    # claims that a vendor API has been tested for each malformed Python value.
    for module in AUDIT_MODULE_NAMES:
        payload = {
            "module": module,
            "host": "qa.invalid",
            "port": 49123,
            "status": "unknown_auth",
            "auth_required": value,
            "credential_attempts": [{"username": "reader", "password": "secret", "ok": value}],
            "neighbor_capability": True,
        }
        record = AuditRecord.from_mapping(payload, module=module)
        result = record.to_dict()
        assert record.auth_required is None and result["auth_required"] is None, module
        assert result["credential_attempts"][0]["ok"] is None, module
        assert result["neighbor_capability"] is True and payload["auth_required"] is value
        encoded = json.dumps(result)
        assert "\x1b" not in encoded and "object at" not in encoded
        assert AuditRecord.from_mapping(json.loads(encoded), module=module).to_dict() == result


@pytest.mark.parametrize(
    "value,expected",
    [
        (None, None),
        (True, True),
        (False, False),
        ("true", True),
        ("false", False),
        ("yes", True),
        ("no", False),
        ("1", True),
        ("0", False),
        (" TRUE ", True),
        ("No", False),
    ],
)
def test_documented_legacy_boolean_strings_remain_compatible(value, expected):
    for module in AUDIT_MODULE_NAMES:
        record = AuditRecord.from_mapping(
            {"host": "qa.invalid", "port": 49123, "status": "detected", "auth_required": value}, module=module
        )
        assert record.auth_required is expected
        attempt = CredentialAttempt.from_mapping({"username": "reader", "ok": value})
        assert attempt.ok is expected


def test_invalid_boolean_keeps_full_existing_reason_and_adds_validation_diagnostic():
    reason = "backend identity verifier unavailable: " + "full-reason-" * 50
    record = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 49123,
            "status": "unknown_auth",
            "auth_required": "unknown",
            "error": reason,
            "credential_attempts": [{"username": "reader", "ok": "unverified", "error": reason}],
        },
        module="grafana",
    ).to_dict()
    assert record["error"] == reason
    assert reason in record["credential_attempts"][0]["error"]
    assert "auth_required" in record["state_validation_errors"][0]
    assert "ok" in record["credential_attempts"][0]["error"]
    assert "str" in record["state_validation_errors"][0]
    assert "str" in record["credential_attempts"][0]["error"]


def test_valid_or_missing_boolean_does_not_get_a_new_validation_error():
    for value in [None, True, False, "false"]:
        result = AuditRecord.from_mapping(
            {"host": "qa.invalid", "port": 49123, "status": "detected", "auth_required": value}
        ).to_dict()
        assert "state_validation_errors" not in result
        assert CredentialAttempt.from_mapping({"ok": value}).error is None
    missing = AuditRecord.from_mapping({"host": "qa.invalid", "port": 49123, "status": "detected"}).to_dict()
    assert missing["auth_required"] is None and "credential_attempts" not in missing


def test_all32_runner_json_and_callbacks_keep_unverified_values_unknown():
    for module in AUDIT_MODULE_NAMES:
        callbacks = []
        lines = []

        def detect(ctx, active_module=module):
            return AuditRecord.from_mapping(
                {
                    "host": ctx.host,
                    "port": ctx.port,
                    "status": "unknown_auth",
                    "auth_required": "unknown",
                    "credential_attempts": [{"username": "reader", "password": "secret", "ok": "unverified"}],
                },
                module=active_module,
            )

        spec = ModuleAuditSpec(
            module=module,
            label=module.upper(),
            default_port=49123,
            detect=detect,
            is_detected=lambda _record: True,
            deep_gate=lambda _record: (False, "model-only fixture; no product API"),
        )
        runner = AuditCommandRunner(
            args=SimpleNamespace(debug=False, record_callback=callbacks.append), spec=spec, emit_line=lines.append
        )
        result = runner.run_plan(
            AuditCommandPlan(targets_by_port={49123: ("127.0.0.1",)}, workers=1, output_format="json")
        )
        records = [json.loads(line) for line in lines if json.loads(line).get("type") != "summary"]
        assert len(records) == 1 and records == callbacks == result.records
        assert records[0]["status"] == "unknown_auth" and records[0]["auth_required"] is None
        assert records[0]["credential_attempts"][0]["ok"] is None
        assert records[0]["state_validation_errors"] and "ok" in records[0]["credential_attempts"][0]["error"]
        assert not any("\x1b" in line for line in lines)
