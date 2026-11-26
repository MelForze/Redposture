"""Vault header credentials and supplied tokens have independent evidence."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.http_headers import custom_http_headers
from redposture_core.modules.vault import actions, render
from tests.test_token_audit_modules import HEALTH, context


@pytest.mark.parametrize(
    "status,body,expected",
    [
        (200, {"data": {}}, "allowed"),
        (403, {"errors": ["permission denied"]}, "denied"),
        (503, {"errors": ["service unavailable"]}, "unknown"),
    ],
)
def test_vault_custom_header_detection_does_not_prove_anonymous_policy(status: int, body: Any, expected: str) -> None:
    ctx = context({"/v1/sys/health": (200, HEALTH), "/v1/sys/mounts": (status, body)})
    with custom_http_headers([("X-Vault-Token", "fixed-token")]):
        record = actions.detect_record(ctx)
    assert record["is_vault"] is True
    assert record["auth_required"] is None and record["anonymous_access"] is None
    assert record["http_auth_context"]["request_access"] == expected
    assert "fixed-token" not in json.dumps(record)
    assert "X-Vault-Token".lower() in record["auth_inference_error"].lower()


@pytest.mark.parametrize("same_value", [True, False])
def test_vault_explicit_invalid_token_belongs_only_to_transmitted_candidate(same_value: bool) -> None:
    ctx = context({"/v1/auth/token/lookup-self": (403, {"errors": ["invalid token"]})})
    ctx.credential = SimpleNamespace(token="candidate", source="provided")
    with custom_http_headers([("X-Vault-Token", "candidate" if same_value else "other")]):
        result = actions.auth_record(ctx, {"api_endpoint": "http://127.0.0.1", "status": "detected"})
    assert result["token_valid"] is (False if same_value else None)
    assert result["provided_credentials_ok"] is (False if same_value else None)
    assert result["http_auth_context"]["request_access"] == "denied"
    assert result["credential_state"] == ("invalid" if same_value else "unverified")


@pytest.mark.parametrize("same_value", [True, False])
def test_vault_lookup_identity_belongs_to_effective_token(same_value: bool) -> None:
    effective = "candidate" if same_value else "other"
    ctx = context({"/v1/auth/token/lookup-self": (200, {"data": {"id": effective, "policies": ["reader"]}})})
    ctx.credential = SimpleNamespace(token="candidate", source="provided")
    with custom_http_headers([("X-Vault-Token", effective)]):
        result = actions.auth_record(ctx, {"api_endpoint": "http://127.0.0.1", "status": "detected"})
    assert result["token_valid"] is (True if same_value else None)
    assert result.get("token_policies") == (["reader"] if same_value else None)
    assert result["http_auth_context"]["request_access"] == "allowed"
    assert effective not in json.dumps(result)


def test_vault_header_inventory_is_preserved_without_claiming_supplied_token() -> None:
    ctx = context({"/v1/sys/mounts": (200, {"data": {"secret/": {"type": "kv"}}})}, show_mounts=True)
    ctx.credential = SimpleNamespace(token="wrong", source="provided")
    with custom_http_headers([("X-Vault-Token", "fixed-token")]):
        result = actions.data_record(
            ctx, {"api_endpoint": "http://127.0.0.1", "status": "detected", "token_valid": None}
        )
    assert result["token_valid"] is None
    assert result["mounts_access"] == "allowed" and result["mounts_count"] == 1
    assert result["inventory_source"] == "custom_headers"
    assert result["mounts"][0]["path"] == "secret/"


def test_vault_late_verifier_failure_keeps_completed_custom_header_read() -> None:
    ctx = context({"/v1/auth/token/lookup-self": (503, {"errors": ["unavailable"]})})
    ctx.credential = SimpleNamespace(token="candidate", source="provided")
    prior = {
        "api_endpoint": "http://127.0.0.1",
        "status": "detected",
        "mounts_access": "allowed",
        "mounts_count": 3,
        "inventory_source": "custom_headers",
    }
    with custom_http_headers([("X-Vault-Token", "other")]):
        result = actions.auth_record(ctx, prior)
    assert result["token_valid"] is None and result["mounts_count"] == 3
    assert result["mounts_access"] == "allowed" and result["inventory_source"] == "custom_headers"
    assert result["http_auth_context"]["request_access"] == "unknown"
    assert "503" in result["credential_verification_reason"]


def test_vault_neutral_header_does_not_change_token_evidence() -> None:
    ctx = context({"/v1/auth/token/lookup-self": (200, {"data": {"id": "candidate", "policies": []}})})
    ctx.credential = SimpleNamespace(token="candidate", source="provided")
    with custom_http_headers([("X-Tenant", "qa")]):
        result = actions.auth_record(ctx, {"api_endpoint": "http://127.0.0.1", "status": "auth_required"})
    assert result["token_valid"] is True and "http_auth_context" not in result


def test_vault_unverified_header_output_keeps_short_neutral_verdict() -> None:
    result = {"host": "localhost", "port": 8200, "credential_state": "unverified", "token_valid": None}
    line = render._format_record(result, "txt")
    assert "[*] Vault token verification unavailable" in line
    assert "[+]" not in line and "[-]" not in line and "\x1b" not in line


@pytest.mark.parametrize("with_candidate", [True, False])
def test_vault_lifecycle_reads_inventory_under_header_without_accepting_wrong_candidate(with_candidate: bool) -> None:
    import ipaddress

    from redposture_core.cli_args import parse_args
    from redposture_core.console import Console
    from redposture_core.modules.vault import stage
    from redposture_core.stage_runtime import AuditCommandRunner
    from scripts.performance_http_fixtures import profile_token
    from scripts.profile_module_performance import BASE_IP, Fixture

    peer = Fixture(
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
        options = ["vault", "-t", f"http://127.0.0.1:{peer.port}", "--show-mounts", "--workers", "1", "--timeout", "1"]
        if with_candidate:
            options += ["--token", profile_token("vault", "invalid")]
        args = parse_args(options)
        assert stage.policy.validate_args(args, Console(no_color=True)) is None
        runner = AuditCommandRunner(args=args, spec=stage.build_vault_spec(args), emit_line=lambda _: None)
        with custom_http_headers([("X-Vault-Token", profile_token("vault", "valid"))]):
            result = runner.run_plan(stage.build_vault_plan(args))
        assert result.detected_count == 1 and len(result.records) == 1
        record = result.records[0]
        assert record.get("token_valid") is None and record.get("provided_credentials_ok") is None
        assert record["auth_required"] is None and record["anonymous_access"] is None
        assert record["mounts_access"] == "allowed" and record["mounts_count"] == 3
        assert record["inventory_source"] == "custom_headers"
        if with_candidate:
            assert record["credential_state"] == "unverified"
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        peer.close()


@pytest.mark.parametrize("allowed_first", [True, False])
def test_vault_header_read_evidence_is_local_to_each_target(allowed_first: bool) -> None:
    import ipaddress

    from redposture_core.cli_args import parse_args
    from redposture_core.console import Console
    from redposture_core.modules.vault import stage
    from redposture_core.stage_runtime import AuditCommandRunner
    from scripts.performance_http_fixtures import profile_token
    from scripts.profile_module_performance import BASE_IP, Fixture

    index = int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP
    peers = [
        Fixture("vault", {index: "positive"}, 0, False, mode="credentials", auth_case=kind, bind_host="127.0.0.1")
        for kind in ("valid", "invalid")
    ]
    runner = None
    try:
        ordered = peers if allowed_first else list(reversed(peers))
        targets = ",".join(f"http://127.0.0.1:{peer.port}" for peer in ordered)
        args = parse_args(
            [
                "vault",
                "-t",
                targets,
                "--token",
                profile_token("vault", "invalid"),
                "--show-mounts",
                "--workers",
                "2",
                "--timeout",
                "1",
            ]
        )
        assert stage.policy.validate_args(args, Console(no_color=True)) is None
        runner = AuditCommandRunner(args=args, spec=stage.build_vault_spec(args), emit_line=lambda _: None)
        with custom_http_headers([("X-Vault-Token", profile_token("vault", "valid"))]):
            result = runner.run_plan(stage.build_vault_plan(args))
        assert result.detected_count == len(result.records) == 2
        records = {record["port"]: record for record in result.records}
        assert records[peers[0].port]["mounts_access"] == "allowed"
        assert records[peers[0].port]["mounts_count"] == 3
        assert records[peers[1].port]["mounts_access"] == "denied"
        assert records[peers[1].port].get("mounts_count") is None
        assert all(
            record.get("token_valid") is None and record["anonymous_access"] is None for record in records.values()
        )
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        for peer in reversed(peers):
            peer.close()


def test_vault_lifecycle_late_fault_keeps_detect_catalogue_evidence() -> None:
    import ipaddress

    from redposture_core.cli_args import parse_args
    from redposture_core.console import Console
    from redposture_core.modules.vault import stage
    from redposture_core.stage_runtime import AuditCommandRunner
    from scripts.performance_http_fixtures import profile_token, response
    from scripts.profile_module_performance import BASE_IP, Fixture

    class LateFault(Fixture):
        after_catalogue = False

        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            if path == "/v1/auth/token/lookup-self":
                self.after_catalogue = True
                return response(503, {"errors": ["verifier unavailable"]})
            if path == "/v1/sys/mounts" and self.after_catalogue:
                return response(503, {"errors": ["catalogue unavailable"]})
            return super()._http_reply(method, path, headers, body, host)

    peer = LateFault(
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
                "replaced-token",
                "--show-mounts",
                "--workers",
                "1",
                "--timeout",
                "1",
            ]
        )
        assert stage.policy.validate_args(args, Console(no_color=True)) is None
        runner = AuditCommandRunner(args=args, spec=stage.build_vault_spec(args), emit_line=lambda _: None)
        with custom_http_headers([("X-Vault-Token", profile_token("vault", "valid"))]):
            result = runner.run_plan(stage.build_vault_plan(args))
        assert result.detected_count == len(result.records) == 1
        record = result.records[0]
        assert record.get("token_valid") is None
        assert record.get("mounts_count") == 3
        assert record["mounts_access"] == "allowed"
        assert record["mounts_latest_access"] == "unknown"
        assert record["inventory_status"] == "partial"
        assert "503" in record["mounts_error"]
        assert record["http_auth_context"]["request_access"] == "unknown"
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        peer.close()


def test_vault_retained_catalogue_partial_palette_and_plain_output(capsys: pytest.CaptureFixture[str]) -> None:
    from redposture_core.console import Console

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
        "port": 8200,
        "inventory_requested": ["mounts"],
        "mounts_access": "allowed",
        "mounts_count": 3,
        "mounts_snapshot_partial": True,
    }
    lines = render._format_inventory_records(record, "txt")
    assert len(lines) == 1 and "(status:partial)" in lines[0]
    painter = Painter()
    assert render._render_colored_vault_line(painter, lines[0])
    assert any("Secret Engines" in text and color == "white" for text, color in painter.calls)
    assert any("mounts:3" in text and color == "true_red" for text, color in painter.calls)
    assert any("status:partial" in text and color == "orange" for text, color in painter.calls)
    assert render._render_colored_vault_line(Console(no_color=True), lines[0])
    assert "\x1b" not in capsys.readouterr().out
    assert "\x1b" not in "\n".join(lines) and "\x1b" not in json.dumps(record)


@pytest.mark.parametrize("status", [429, 500, 503])
def test_vault_unavailable_anonymous_catalogue_is_not_proven_denied(status: int) -> None:
    ctx = context({"/v1/sys/health": (200, HEALTH), "/v1/sys/mounts": (status, {"errors": ["unavailable"]})})
    record = actions.detect_record(ctx)
    assert record["is_vault"] is True
    assert record["auth_required"] is None and record["anonymous_access"] is None
    assert str(status) in record["auth_inference_error"]
