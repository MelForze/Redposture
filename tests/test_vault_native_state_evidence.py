"""Native Vault state proofs, independent of the retired custom header CLI."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.vault import actions, render
from tests.test_token_audit_modules import HEALTH, context


@pytest.mark.parametrize("phase", ["detect", "mounts", "auth"])
@pytest.mark.parametrize(
    "body",
    [
        {},
        {"data": {"secret/": True}},
        {"data": {"secret/": {}}},
        {"data": {"secret/": {"type": 1}}},
        {"data": {"secret/": {"type": ""}}},
        {"data": {"request_id": "proxy-envelope"}},
        {"data": {"secret": {"type": "kv"}}},
    ],
)
def test_vault_malformed_catalogue_does_not_prove_access_or_zero(phase: str, body: Any) -> None:
    path = "/v1/sys/auth" if phase == "auth" else "/v1/sys/mounts"
    ctx = context({"/v1/sys/health": (200, HEALTH), path: (200, body)})
    if phase == "detect":
        result = actions.detect_record(ctx)
        assert result["is_vault"] is True
        assert result["auth_required"] is None and result["anonymous_access"] is None
        assert result.get("mounts_count") is None
    else:
        setattr(ctx.args, "show_auth" if phase == "auth" else "show_mounts", True)
        result = actions.data_record(ctx, {"api_endpoint": "http://127.0.0.1", "token_valid": True})
        field = "auth_methods" if phase == "auth" else "mounts"
        assert result[field + "_access"] == "unknown"
        assert result.get(field + "_count") is None and result.get(field) is None
        assert result["inventory_status"] == "unavailable"


@pytest.mark.parametrize("phase", ["detect", "mounts", "auth"])
@pytest.mark.parametrize("entries", [{}, {"secret/": {"type": "kv"}}])
def test_vault_complete_native_catalogue_has_exact_count(phase: str, entries: dict[str, Any]) -> None:
    path = "/v1/sys/auth" if phase == "auth" else "/v1/sys/mounts"
    ctx = context({"/v1/sys/health": (200, HEALTH), path: (200, {"data": entries})})
    if phase == "detect":
        result = actions.detect_record(ctx)
        assert result["auth_required"] is False and result["anonymous_access"] is True
        assert result["mounts_count"] == len(entries)
        assert result["mounts_observation_phase"] == "detect"
        assert result["inventory_source"] == "anonymous"
    else:
        setattr(ctx.args, "show_auth" if phase == "auth" else "show_mounts", True)
        result = actions.data_record(ctx, {"api_endpoint": "http://127.0.0.1"})
        field = "auth_methods" if phase == "auth" else "mounts"
        assert result[field + "_access"] == "allowed" and len(result[field]) == len(entries)
        assert result["inventory_status"] == "complete"


@pytest.mark.parametrize("later_status", [403, 429, 503])
def test_vault_completed_anonymous_catalogue_survives_later_read_failure(later_status: int) -> None:
    ctx = context(
        {"/v1/sys/health": (200, HEALTH), "/v1/sys/mounts": (200, {"data": {"secret/": {"type": "kv"}}})},
        show_mounts=True,
    )
    prior = actions.detect_record(ctx)
    ctx.lifecycle_state.http.replies["/v1/sys/mounts"] = (later_status, {"errors": ["later catalogue unavailable"]})
    result = actions.data_record(ctx, prior)
    assert result["auth_required"] is False and result["anonymous_access"] is True
    assert result["mounts_access"] == "allowed" and result["mounts_count"] == 1
    assert result["mounts"][0]["path"] == "secret/"
    assert result["mounts_latest_access"] == (
        "denied" if later_status == 403 else "rate_limited" if later_status == 429 else "unknown"
    )
    assert result["mounts_snapshot_partial"] is True and result["inventory_status"] == "partial"
    assert result["inventory_source"] == "anonymous" and result["mounts_observation_phase"] == "detect"


@pytest.mark.parametrize("status", [0, 403, 429, 503])
def test_vault_native_verifier_unknown_keeps_full_diagnostics(status: int) -> None:
    detail = "verifier-cause-" + "x" * 600
    response = HttpResponse(
        status, json.dumps({"errors": [detail]}).encode(), {}, error=detail if status == 0 else None
    )
    ctx = context({"/v1/auth/token/lookup-self": response})
    ctx.credential = SimpleNamespace(token="candidate", source="provided")
    debug_lines: list[str] = []
    ctx.debug_emit = debug_lines.append
    result = actions.auth_record(ctx, {"api_endpoint": "http://127.0.0.1", "status": "auth_required"})
    assert result["token_valid"] is None and result["provided_credentials_ok"] is None
    assert result["credential_state"] == "unverified"
    assert detail in result["credential_verification_reason"]
    assert f"status={status}" in result["credential_verification_reason"]
    assert any(detail in item for item in result["debug_events"])
    assert any(detail in item and f"status={status}" in item for item in debug_lines)
    line = render._format_record(result, "txt")
    assert "[*] Vault token verification unavailable" in line and detail not in line
    assert "\x1b" not in line + json.dumps(result)


def test_vault_malformed_policies_cannot_verify_token_identity() -> None:
    ctx = context({"/v1/auth/token/lookup-self": (200, {"data": {"id": "candidate", "policies": [True]}})})
    ctx.credential = SimpleNamespace(token="candidate", source="provided")
    result = actions.auth_record(ctx, {"api_endpoint": "http://127.0.0.1", "status": "auth_required"})
    assert result["token_valid"] is None and result["provided_credentials_ok"] is None
    assert result.get("token_policies") is None


@pytest.mark.parametrize("phase", ["detect", "mounts", "auth"])
@pytest.mark.parametrize("incomplete", ["transport", "truncated"])
def test_vault_incomplete_denial_does_not_prove_auth_or_resource_policy(phase: str, incomplete: str) -> None:
    path = "/v1/sys/auth" if phase == "auth" else "/v1/sys/mounts"
    response = HttpResponse(
        403,
        b'{"errors":["permission denied"]}',
        {},
        error="incomplete transport" if incomplete == "transport" else None,
        truncated=incomplete == "truncated",
    )
    ctx = context({"/v1/sys/health": (200, HEALTH), path: response})
    if phase == "detect":
        result = actions.detect_record(ctx)
        assert result["is_vault"] is True
        assert result["auth_required"] is None and result["anonymous_access"] is None
    else:
        setattr(ctx.args, "show_auth" if phase == "auth" else "show_mounts", True)
        result = actions.data_record(ctx, {"api_endpoint": "http://127.0.0.1"})
        field = "auth_methods" if phase == "auth" else "mounts"
        assert result[field + "_access"] == "unknown"


@pytest.mark.parametrize("latest_status", [403, 503])
def test_vault_native_http_lifecycle_preserves_completed_anonymous_read(latest_status: int) -> None:
    import ipaddress

    from redposture_core.cli_args import parse_args
    from redposture_core.console import Console
    from redposture_core.modules.vault import stage
    from redposture_core.stage_runtime import AuditCommandRunner
    from scripts.performance_http_fixtures import response
    from scripts.profile_module_performance import BASE_IP, Fixture

    class LateFailure(Fixture):
        after_catalogue = False

        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            if path == "/v1/auth/token/lookup-self":
                self.after_catalogue = True
                assert headers.get(b"x-vault-token") == b"candidate"
                return response(503, {"errors": ["native verifier unavailable"]})
            if path == "/v1/sys/mounts":
                if self.after_catalogue:
                    return response(latest_status, {"errors": ["later native catalogue unavailable"]})
                assert b"x-vault-token" not in headers
                return response(200, {"data": {"secret/": {"type": "kv"}}})
            return super()._http_reply(method, path, headers, body, host)

    peer = LateFailure(
        "vault",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    runner = None
    try:
        args = parse_args(
            [
                "vault",
                "-t",
                f"http://127.0.0.1:{peer.port}",
                "--token",
                "candidate",
                "--show-mounts",
                "--workers",
                "1",
                "--timeout",
                "1",
            ]
        )
        assert stage.policy.validate_args(args, Console(no_color=True)) is None
        runner = AuditCommandRunner(args=args, spec=stage.build_vault_spec(args), emit_line=lambda _: None)
        result = runner.run_plan(stage.build_vault_plan(args))
        assert result.detected_count == len(result.records) == 1
        record = result.records[0]
        assert record["provided_credentials_ok"] is None and record["token_valid"] is None
        assert record["mounts_access"] == "allowed" and record["mounts_count"] == 1
        assert record["mounts_latest_access"] == ("denied" if latest_status == 403 else "unknown")
        assert record["inventory_source"] == "anonymous" and record["mounts_observation_phase"] == "detect"
        assert record["inventory_status"] == "partial"
        assert "native verifier unavailable" in record["credential_verification_reason"]
        assert "http_auth_context" not in record
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        peer.close()
