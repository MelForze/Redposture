"""Request observations survive typed output without becoming identity grants."""

from __future__ import annotations

import json

import pytest

from redposture_core.audit_models import AuditRecord, CredentialAttempt
from redposture_core.module_registry import AUDIT_MODULE_NAMES


@pytest.mark.parametrize("module", AUDIT_MODULE_NAMES)
@pytest.mark.parametrize("verdict", [None, False, True])
def test_typed_attempt_keeps_request_observations_separate_for_all_module_tags(module, verdict):
    observed = {"count": 0, "access": True, "error": None}
    other = {"count": 7, "access": False, "error": "own request denied"}
    raw = {
        "host": "qa.invalid",
        "port": 1234,
        "status": "detected",
        "credential_attempts": [
            {"username": "one", "password": "first", "ok": verdict, "request_capabilities": observed},
            {"username": "two", "password": "second", "ok": None, "request_capabilities": other},
        ],
    }
    typed = AuditRecord.from_mapping(raw, module=module)
    encoded = json.dumps(typed.to_dict())
    first, second = json.loads(encoded)["credential_attempts"]
    assert first["ok"] is verdict and second["ok"] is None
    assert first["request_capabilities"] == observed
    assert second["request_capabilities"] == other
    assert "credential_capabilities" not in first and "credential_capabilities" not in second
    assert "\x1b" not in encoded
    observed["count"] = 99
    first["request_capabilities"]["count"] = 55
    assert typed.to_dict()["credential_attempts"][0]["request_capabilities"]["count"] == 0
    assert typed.to_dict()["credential_attempts"][1]["request_capabilities"]["count"] == 7


@pytest.mark.parametrize("value", [None, "", [], [{"read": True}], True, 0])
def test_invalid_request_metadata_does_not_change_legacy_attempt_shape(value):
    raw = {"username": "qa", "password": "fixture", "ok": None, "request_capabilities": value}
    result = CredentialAttempt.from_mapping(raw).to_dict()
    assert result == {"username": "qa", "password": "fixture", "token": None, "ok": None, "error": None}


def test_explicit_empty_request_metadata_stays_requested_empty():
    result = CredentialAttempt.from_mapping({"ok": None, "request_capabilities": {}}).to_dict()
    assert result["request_capabilities"] == {} and result["ok"] is None
    assert "credential_capabilities" not in result
