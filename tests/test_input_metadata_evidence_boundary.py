"""Supplied-input/display metadata must never stand in for API evidence."""

from __future__ import annotations

import json

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.module_registry import AUDIT_MODULE_NAMES
from redposture_core.stage_runtime import AuditCredentialRun
from tests.test_state_evidence_runtime_lifecycle import make_runner


@pytest.mark.parametrize("module", AUDIT_MODULE_NAMES)
@pytest.mark.parametrize("source", ["provided", "default"])
def test_actual_module_gates_do_not_accept_input_metadata_as_product_or_identity(module, source):
    runner = make_runner(module, 1234)
    record = AuditRecord.from_mapping(
        {
            "module": module,
            "service": module,
            "host": "owned.invalid",
            "port": 1234,
            "status": "detected",
            "auth_required": True,
            "provided_credentials": True,
            "provided_username": "display-user",
            "provided_password": "display-secret",
            "token_provided": True,
            "defcreds_enabled": True,
            "debug_events_streamed": True,
        },
        module=module,
    )
    credential = AuditCredentialRun(username="display-user", password="display-secret", source=source)
    assert runner._is_detected(record) is False
    assert runner._credential_gate(credential, record)[0] is False
    public = json.loads(
        json.dumps(runner._with_attempted_credentials(record, [(credential, record)], force=True).to_dict())
    )
    attempt = public["attempted_credentials"][0]
    assert attempt["status"] == "detected"
    assert attempt.get("provided_credentials_ok") is None
    assert attempt.get("credential_state") not in {"valid", "invalid", "rejected"}
    assert "invalid_credentials" not in attempt["status"]
