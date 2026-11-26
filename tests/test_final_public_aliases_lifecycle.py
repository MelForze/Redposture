"""Local lifecycle status projection from actual current token producers.

The API models reuse existing native-state fixtures. These checks bind status
and the configured attempt ledger; they do not invent new permission proof.
"""

from __future__ import annotations

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun
from tests.test_token_audit_modules import context


@pytest.mark.parametrize("module", ["nomad", "vault"])
@pytest.mark.parametrize(
    "outcome,status,credential_ok",
    [
        ("valid", "valid_credentials", True),
        ("invalid", "invalid_credentials", False),
        ("unavailable", "auth_required", None),
        ("rate_limited", "rate_limited", None),
    ],
)
def test_actual_token_status_and_attempt_alias_keep_separate_state_domains(
    module: str, outcome: str, status: str, credential_ok: bool | None
) -> None:
    from importlib import import_module

    token = "0560539f-7f46-4e4c-bd76-761f6d80f07c"
    path = "/v1/acl/token/self" if module == "nomad" else "/v1/auth/token/lookup-self"
    models = {
        "nomad": {"SecretID": token, "AccessorID": "reader-accessor", "Type": "client"},
        "vault": {"data": {"id": token, "policies": ["reader"]}},
    }
    code = {"valid": 200, "invalid": 403, "unavailable": 503, "rate_limited": 429}[outcome]
    body = (
        models[module]
        if outcome == "valid"
        else "Permission denied"
        if module == "nomad" and outcome == "invalid"
        else {"errors": ["invalid token" if outcome == "invalid" else "verifier unavailable"]}
    )
    reply = HttpResponse(403, b"Permission denied", {}) if module == "nomad" and outcome == "invalid" else (code, body)
    ctx = context({path: reply})
    ctx.credential = AuditCredentialRun(token=token, source="provided")
    prior = {
        "host": "qa.invalid",
        "port": 1234,
        "api_endpoint": "http://127.0.0.1",
        f"is_{module}": True,
        "auth_required": True,
        "status": "auth_required",
        "can_write": None,
    }
    actions = import_module(f"redposture_core.modules.{module}.actions")
    result = actions.auth_record(ctx, prior)
    assert result["status"] == status and result["provided_credentials_ok"] is credential_ok
    assert result["can_write"] is None and result["auth_required"] is True
    assert prior["status"] == "auth_required" and "token_valid" not in prior
    args = parse_args([module, "-t", "qa.invalid:1234"])
    stage = import_module(f"redposture_core.modules.{module}.stage")
    spec = getattr(stage, f"build_{module}_spec")(args)
    typed = AuditRecord.from_mapping(result, module=module, service=module)
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _line: None)
    carried = runner._with_attempted_credentials(typed, [(ctx.credential, typed)], force=True).to_dict()
    assert carried["status"] == status
    assert carried["attempted_credentials"][0]["status"] == status
    assert carried["attempted_credentials"][0]["source"] == "provided"
    assert carried["provided_credentials_ok"] is credential_ok and carried["can_write"] is None
    assert all(method == "GET" for method, _path, _headers in ctx.lifecycle_state.http.calls)
