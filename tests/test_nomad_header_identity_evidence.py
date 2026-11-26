"""Nomad ACL configuration, request access and candidate identity are separate."""

from __future__ import annotations

import ipaddress
import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.console import Console
from redposture_core.http_headers import custom_http_headers
from redposture_core.modules.nomad import actions, stage
from redposture_core.stage_runtime import AuditCommandRunner
from scripts.performance_http_fixtures import profile_token, response
from scripts.profile_module_performance import BASE_IP, Fixture
from tests.test_token_audit_modules import NOMAD, context


@pytest.mark.parametrize("status,body,expected", [(200, [], "allowed"), (403, {}, "denied"), (503, {}, "unknown")])
def test_nomad_fixed_token_does_not_prove_anonymous_jobs(status: int, body: Any, expected: str) -> None:
    ctx = context(
        {
            "/v1/agent/self": (200, NOMAD),
            "/v1/status/leader": (200, "127.0.0.1:4647"),
            "/v1/jobs?namespace=default": (status, body),
        }
    )
    with custom_http_headers([("X-Nomad-Token", "fixed-token")]):
        record = actions.detect_record(ctx)
    assert record["is_nomad"] is True
    assert record["auth_required"] is None and record["anonymous_access"] is None
    assert record["anonymous_jobs_access"] is None
    assert record["http_auth_context"]["request_access"] == expected
    assert record["acl_enabled"] is False, "reported configuration is independent of the authenticated jobs request"
    assert "fixed-token" not in json.dumps(record)


@pytest.mark.parametrize("status", [429, 500, 503])
def test_nomad_unavailable_anonymous_jobs_are_not_proven_denied(status: int) -> None:
    ctx = context(
        {
            "/v1/agent/self": (200, NOMAD),
            "/v1/status/leader": (200, "127.0.0.1:4647"),
            "/v1/jobs?namespace=default": (status, {}),
        }
    )
    record = actions.detect_record(ctx)
    assert record["is_nomad"] is True
    assert record["auth_required"] is None and record["anonymous_access"] is None
    assert record["anonymous_jobs_access"] is None
    assert str(status) in record["auth_inference_error"]


@pytest.mark.parametrize("same_value", [True, False])
@pytest.mark.parametrize(
    "candidate,status,body,request_access",
    [
        ("candidate", 403, "ACL token not found", "denied"),
        ("0560539f-7f46-4e4c-bd76-761f6d80f07c", 403, "Permission denied", "denied"),
        ("candidate", 500, "failed to parse signed token: compact JWS format must have three parts", "unknown"),
    ],
)
def test_nomad_invalid_token_verdict_requires_the_actual_candidate(
    same_value: bool, candidate: str, status: int, body: str, request_access: str
) -> None:
    ctx = context({"/v1/acl/token/self": HttpResponse(status, body.encode(), {"Content-Type": "text/plain"})})
    ctx.credential = SimpleNamespace(token=candidate)
    with custom_http_headers([("X-Nomad-Token", candidate if same_value else "other")]):
        record = actions.auth_record(ctx, {"api_endpoint": "http://127.0.0.1", "status": "detected"})
    assert record["token_valid"] is (False if same_value else None)
    assert record["provided_credentials_ok"] is (False if same_value else None)
    assert record["http_auth_context"]["request_access"] == request_access


@pytest.mark.parametrize("same_value", [True, False])
def test_nomad_token_self_identity_matches_only_its_owner(same_value: bool) -> None:
    effective = "candidate" if same_value else "other"
    ctx = context(
        {
            "/v1/acl/token/self": (
                200,
                {"AccessorID": "accessor", "SecretID": effective, "Type": "client", "Policies": ["reader"]},
            )
        }
    )
    ctx.credential = SimpleNamespace(token="candidate")
    with custom_http_headers([("X-Nomad-Token", effective)]):
        record = actions.auth_record(ctx, {"api_endpoint": "http://127.0.0.1", "status": "detected"})
    assert record["token_valid"] is (True if same_value else None)
    assert record.get("token_policies") == (["reader"] if same_value else None)
    assert record["http_auth_context"]["request_access"] == "allowed"
    assert effective not in json.dumps(record)


def _run(peers: list[Fixture], *, header: bool = True, candidate: bool = True) -> list[dict[str, Any]]:
    options = [
        "nomad",
        "-t",
        ",".join(f"http://127.0.0.1:{peer.port}" for peer in peers),
        "--show-jobs",
        "--show-nodes",
        "--workers",
        "2",
        "--timeout",
        "1",
    ]
    if candidate:
        options += ["--token", profile_token("nomad", "invalid")]
    args = parse_args(options)
    assert stage.policy.validate_args(args, Console(no_color=True)) is None
    runner = AuditCommandRunner(args=args, spec=stage.build_nomad_spec(args), emit_line=lambda _: None)
    try:
        with custom_http_headers([("X-Nomad-Token", profile_token("nomad", "valid"))] if header else []):
            result = runner.run_plan(stage.build_nomad_plan(args))
        assert result.detected_count == len(result.records) == len(peers)
        return list(result.records)
    finally:
        runner._close_all_lifecycle_states()


@pytest.mark.parametrize("candidate", [True, False])
def test_nomad_header_inventory_does_not_require_accepting_replaced_candidate(candidate: bool) -> None:
    peer = Fixture(
        "nomad",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        record = _run([peer], candidate=candidate)[0]
        assert record.get("token_valid") is None and record.get("provided_credentials_ok") is None
        assert record["auth_required"] is None and record["anonymous_jobs_access"] is None
        assert record["jobs_access"] == "allowed" and len(record["jobs"]) == 3
        assert record["nodes_access"] == "allowed" and record["inventory_source"] == "custom_headers"
    finally:
        peer.close()


@pytest.mark.parametrize("allowed_first", [True, False])
def test_nomad_header_context_is_isolated_across_targets(allowed_first: bool) -> None:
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
        for kind in ["valid", "invalid"]
    ]
    try:
        records = {record["port"]: record for record in _run(peers if allowed_first else list(reversed(peers)))}
        assert records[peers[0].port]["jobs_access"] == "allowed"
        assert len(records[peers[0].port]["jobs"]) == 3
        assert records[peers[1].port]["jobs_access"] == "denied"
        assert not records[peers[1].port].get("jobs")
        assert all(record.get("token_valid") is None for record in records.values())
    finally:
        for peer in reversed(peers):
            peer.close()


def test_nomad_late_failure_keeps_completed_header_catalogue() -> None:
    class LateFault(Fixture):
        after_catalogue = False

        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            if path == "/v1/acl/token/self":
                self.after_catalogue = True
                return response(503, {"error": "verifier unavailable"})
            if path.startswith("/v1/jobs") and self.after_catalogue:
                return response(503, {"error": "catalogue unavailable"})
            return super()._http_reply(method, path, headers, body, host)

    peer = LateFault(
        "nomad",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        record = _run([peer])[0]
        assert record.get("token_valid") is None
        assert record["jobs_access"] == "allowed" and len(record["jobs"]) == 3
        assert record["jobs_latest_access"] == "unknown" and record["jobs_partial"] is True
        assert record["jobs_observation_phase"] == "detect" and "503" in record["jobs_error"]
        assert record["inventory_status"] == "partial"
    finally:
        peer.close()


def test_nomad_neutral_header_keeps_normal_verified_identity() -> None:
    ctx = context({"/v1/acl/token/self": (200, {"AccessorID": "accessor", "SecretID": "candidate", "Type": "client"})})
    ctx.credential = SimpleNamespace(token="candidate")
    with custom_http_headers([("X-Tenant", "qa")]):
        record = actions.auth_record(ctx, {"api_endpoint": "http://127.0.0.1", "status": "auth_required"})
    assert record["token_valid"] is True and "http_auth_context" not in record


def test_nomad_partial_catalogue_palette_and_plain_output(capsys: pytest.CaptureFixture[str]) -> None:
    from redposture_core.modules.nomad import render

    class Painter:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str]] = []

        def _paint(self, text: str, color: str, _stream: Any) -> str:
            self.calls.append((text, color))
            return text

        def plain(self, _line: str) -> None:
            pass

    record = {
        "host": "localhost",
        "port": 4646,
        "inventory_requested": ["jobs"],
        "jobs": [{"ID": "retained"}],
        "jobs_access": "allowed",
        "jobs_partial": True,
        "jobs_error": "HTTP 503; full diagnostic " * 100,
    }
    lines = render._format_inventory_records(record, "txt")
    assert "(jobs:1+)" in lines[0]
    assert any(record["jobs_error"] in line for line in lines), "coverage reason must stay complete"
    painter = Painter()
    assert render._render_colored_nomad_line(painter, lines[0])
    assert any("Jobs Enumeration" in text and color == "white" for text, color in painter.calls)
    assert any("jobs:1+" in text and color == "true_red" for text, color in painter.calls)
    assert render._render_colored_nomad_line(painter, lines[-1])
    assert any("status:partial" in text and color == "orange" for text, color in painter.calls)
    for line in lines:
        assert render._render_colored_nomad_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    assert "\x1b" not in "\n".join(lines) + json.dumps(record)
