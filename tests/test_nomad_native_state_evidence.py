"""Nomad native verdicts must require complete responses and retain reads."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.nomad import actions
from tests.test_token_audit_modules import NOMAD, context

TOKEN = "0560539f-7f46-4e4c-bd76-761f6d80f07c"


@pytest.mark.parametrize("incomplete", [None, "transport", "truncated"])
@pytest.mark.parametrize(
    "status,body",
    [
        (403, "Permission denied"),
        (404, "ACL token not found"),
        (500, "failed to parse signed token: compact JWS format must have three parts"),
    ],
)
def test_nomad_native_rejection_requires_complete_verifier(status: int, body: str, incomplete: str | None) -> None:
    ctx = context(
        {
            "/v1/acl/token/self": HttpResponse(
                status,
                body.encode(),
                {},
                error="socket read failed" if incomplete == "transport" else None,
                truncated=incomplete == "truncated",
            )
        }
    )
    ctx.credential = SimpleNamespace(token=TOKEN)
    result = actions.auth_record(ctx, {"api_endpoint": "http://127.0.0.1", "status": "auth_required"})
    assert result["token_valid"] is (False if incomplete is None else None)
    assert result["provided_credentials_ok"] is (False if incomplete is None else None)
    assert result["credential_state"] == ("invalid" if incomplete is None else "unverified")


@pytest.mark.parametrize("incomplete", ["transport", "truncated"])
def test_nomad_incomplete_anonymous_denial_is_unknown(incomplete: str) -> None:
    ctx = context(
        {
            "/v1/agent/self": (200, NOMAD),
            "/v1/status/leader": (200, "127.0.0.1:4647"),
            "/v1/jobs?namespace=default": HttpResponse(
                403,
                b"Permission denied",
                {},
                error="socket read failed" if incomplete == "transport" else None,
                truncated=incomplete == "truncated",
            ),
        }
    )
    result = actions.detect_record(ctx)
    assert result["is_nomad"] is True and result["acl_enabled"] is False
    assert result["auth_required"] is None and result["anonymous_access"] is None
    assert result["anonymous_jobs_access"] is None


@pytest.mark.parametrize("status", [403, 429, 503])
@pytest.mark.parametrize("entries", [[], [{"ID": "completed-job"}]])
def test_nomad_completed_anonymous_jobs_survive_later_failure(status: int, entries: list[dict[str, str]]) -> None:
    ctx = context(
        {
            "/v1/agent/self": (200, NOMAD),
            "/v1/status/leader": (200, "127.0.0.1:4647"),
            "/v1/jobs?namespace=default": (200, entries),
        },
        show_jobs=True,
    )
    ctx.credential = SimpleNamespace(token=None)
    prior = actions.detect_record(ctx)
    assert prior["jobs"] == entries and prior["inventory_source"] == "anonymous"
    ctx.lifecycle_state.http.replies["/v1/jobs?namespace=default"] = HttpResponse(status, b"later failed", {})
    result = actions.data_record(ctx, prior)
    assert result["jobs"] == entries and result["jobs_access"] == "allowed"
    assert result["jobs_partial"] is True and result["inventory_status"] == "partial"
    assert result["jobs_latest_access"] == (
        "denied" if status == 403 else "rate_limited" if status == 429 else "unknown"
    )
    assert result["jobs_observation_phase"] == "detect" and result["inventory_source"] == "anonymous"
    assert result["auth_required"] is False and result["anonymous_access"] is True


@pytest.mark.parametrize("token_type", [[], {}, ["client"]])
def test_nomad_unhashable_identity_type_is_unverified(token_type: Any) -> None:
    ctx = context({"/v1/acl/token/self": (200, {"SecretID": TOKEN, "AccessorID": "accessor", "Type": token_type})})
    ctx.credential = SimpleNamespace(token=TOKEN)
    result = actions.auth_record(ctx, {"api_endpoint": "http://127.0.0.1", "status": "auth_required"})
    assert result["token_valid"] is None and result["provided_credentials_ok"] is None
    assert result.get("token_type") is None


@pytest.mark.parametrize("status", [0, 429, 503])
def test_nomad_native_unknown_keeps_full_json_and_debug_cause(status: int) -> None:
    detail = "nomad-native-verifier-" + "x" * 600
    ctx = context(
        {"/v1/acl/token/self": HttpResponse(status, detail.encode(), {}, error=detail if status == 0 else None)}
    )
    ctx.credential = SimpleNamespace(token=TOKEN)
    debug: list[str] = []
    ctx.debug_emit = debug.append
    result = actions.auth_record(ctx, {"api_endpoint": "http://127.0.0.1", "status": "auth_required"})
    assert result["token_valid"] is None and result["provided_credentials_ok"] is None
    assert detail in result["credential_verification_reason"]
    assert f"status={status}" in result["credential_verification_reason"]
    assert any(detail in line for line in debug)
    assert "\x1b" not in json.dumps(result)


def _native_run(peers: list[Any]) -> list[dict[str, Any]]:
    from redposture_core.cli_args import parse_args
    from redposture_core.console import Console
    from redposture_core.modules.nomad import stage
    from redposture_core.stage_runtime import AuditCommandRunner
    from scripts.performance_http_fixtures import profile_token

    args = parse_args(
        [
            "nomad",
            "-t",
            ",".join(f"http://127.0.0.1:{peer.port}" for peer in peers),
            "--token",
            profile_token("nomad", "valid"),
            "--show-jobs",
            "--show-nodes",
            "--workers",
            "2",
            "--timeout",
            "1",
        ]
    )
    assert stage.policy.validate_args(args, Console(no_color=True)) is None
    runner = AuditCommandRunner(args=args, spec=stage.build_nomad_spec(args), emit_line=lambda _: None)
    try:
        result = runner.run_plan(stage.build_nomad_plan(args))
        assert result.detected_count == len(result.records) == len(peers)
        return list(result.records)
    finally:
        runner._close_all_lifecycle_states()


@pytest.mark.parametrize("allowed_first", [True, False])
def test_nomad_native_token_rights_are_local_to_each_target(allowed_first: bool) -> None:
    import ipaddress

    from scripts.profile_module_performance import BASE_IP, Fixture

    peers = [
        Fixture(
            "nomad",
            {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
            0,
            False,
            mode="credentials",
            auth_case=kind,
            bind_host="127.0.0.1",
        )
        for kind in ("valid", "limited")
    ]
    try:
        records = {r["port"]: r for r in _native_run(peers if allowed_first else list(reversed(peers)))}
        assert all(r["token_valid"] is True and r["provided_credentials_ok"] is True for r in records.values())
        assert records[peers[0].port]["jobs_access"] == "allowed" and len(records[peers[0].port]["jobs"]) == 3
        assert records[peers[1].port]["jobs_access"] == "denied" and records[peers[1].port].get("jobs") is None
        assert all("http_auth_context" not in r for r in records.values())
    finally:
        for peer in reversed(peers):
            peer.close()


@pytest.mark.parametrize("latest_status", [403, 503])
def test_nomad_native_http_lifecycle_retains_anonymous_jobs(latest_status: int) -> None:
    import ipaddress

    from scripts.performance_http_fixtures import response
    from scripts.profile_module_performance import BASE_IP, Fixture

    class LateFailure(Fixture):
        after_catalogue = False

        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            if path == "/v1/acl/token/self":
                self.after_catalogue = True
                return response(503, "native verifier unavailable")
            if path.startswith("/v1/jobs"):
                if self.after_catalogue:
                    return response(latest_status, "later catalogue unavailable")
                assert b"x-nomad-token" not in headers
                return response(200, [{"ID": "completed-job"}])
            return super()._http_reply(method, path, headers, body, host)

    peer = LateFailure(
        "nomad",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        record = _native_run([peer])[0]
        assert record["token_valid"] is None and record["provided_credentials_ok"] is None
        assert record["auth_required"] is False and record["anonymous_access"] is True
        assert record["jobs_access"] == "allowed" and record["jobs"] == [{"ID": "completed-job"}]
        assert record["jobs_partial"] is True and record["inventory_status"] == "partial"
        assert record["jobs_observation_phase"] == "detect" and record["inventory_source"] == "anonymous"
        assert record["jobs_latest_access"] == ("denied" if latest_status == 403 else "unknown")
        assert "native verifier unavailable" in record["credential_verification_reason"]
        assert "http_auth_context" not in record
    finally:
        peer.close()
