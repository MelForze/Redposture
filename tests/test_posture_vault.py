"""Vault health/default-catalogue hints are not proven actor grants or dev mode."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.modules.vault import actions, render
from tests.test_token_audit_modules import HEALTH, context


@pytest.mark.parametrize(
    "initialized,sealed,standby,status",
    [(True, False, False, 200), (True, False, True, 429), (True, True, False, 503), (False, True, False, 501)],
)
def test_actual_health_flags_and_initialization_hint_reach_public_json(tmp_path, initialized, sealed, standby, status):
    health = {**HEALTH, "initialized": initialized, "sealed": sealed, "standby": standby}
    ctx = context({"/v1/sys/health": (status, health), "/v1/sys/mounts": (403, {"errors": ["permission denied"]})})
    record = actions.detect_record(ctx)
    public = AuditRecord.from_mapping(record, module="vault").to_dict()
    file = tmp_path / "result.json"
    file.write_text(json.dumps(public))
    saved = json.loads(file.read_text())
    assert saved["initialized"] is initialized and saved["sealed"] is sealed and saved["standby"] is standby
    assert saved["init_takeover_possible"] is (initialized is False)
    assert saved.get("provided_credentials_ok") is not True
    assert saved.get("anonymous_access") is not True
    paths = [path for _method, path, _kwargs in ctx.lifecycle_state.http.calls]
    assert not any("/sys/init" in path for path in paths)
    assert sum("/sys/mounts" in path for path in paths) == int(initialized and not sealed)
    assert "\x1b" not in file.read_text()


def test_invalid_health_boolean_does_not_synthesize_false_posture():
    ctx = context({"/v1/sys/health": (200, {**HEALTH, "sealed": "false"})})
    public = AuditRecord.from_mapping(actions.detect_record(ctx), module="vault").to_dict()
    assert public["is_vault"] is False
    assert all(field not in public for field in ["initialized", "sealed", "standby", "init_takeover_possible"])


@pytest.mark.parametrize("case", ["default", "provided", "rejected", "unavailable", "not_requested"])
def test_default_catalogue_acceptance_flag_is_own_source_not_token_strength(tmp_path, case):
    token = "owned-qa-token"
    status = 403 if case == "rejected" else 503 if case == "unavailable" else 200
    payload = (
        {"errors": ["invalid token"]}
        if case == "rejected"
        else {"errors": ["upstream unavailable"]}
        if case == "unavailable"
        else {"data": {"id": token, "policies": ["reader"], "ttl": 60, "renewable": False}}
    )
    ctx = context({"/v1/auth/token/lookup-self": (status, payload)})
    ctx.credential = SimpleNamespace(
        token=None if case == "not_requested" else token, source="provided" if case == "provided" else "default"
    )
    result = actions.auth_record(ctx, {"api_endpoint": "http://127.0.0.1", "status": "auth_required"})
    public = AuditRecord.from_mapping(result, module="vault").to_dict()
    file = tmp_path / "result.json"
    file.write_text(json.dumps(public))
    saved = json.loads(file.read_text())
    if case in {"default", "provided"}:
        assert saved["weak_token_accepted"] is (case == "default")
        assert saved["provided_credentials_ok"] is True
    else:
        assert "weak_token_accepted" not in saved
        assert saved.get("provided_credentials_ok") is (False if case == "rejected" else None)
    text = "\n".join(render._format_inventory_records(saved, "txt"))
    assert ("dev mode unverified" in text) is (case == "default")
    assert len(ctx.lifecycle_state.http.calls) == int(case != "not_requested")
    assert "\x1b" not in text + file.read_text()
