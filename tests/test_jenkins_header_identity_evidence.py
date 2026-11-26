"""Jenkins input credentials and actual HTTP access have separate evidence."""

from __future__ import annotations

import ipaddress
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.http_headers import custom_http_headers
from redposture_core.modules.jenkins import actions, render, stage
from redposture_core.stage_runtime import AuditCommandRunner
from scripts.performance_http_fixtures import profile_pair
from scripts.profile_module_performance import BASE_IP, Fixture, module_options


def _peer(limited: bool = False) -> Fixture:
    return Fixture(
        "jenkins",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="limited" if limited else "valid",
        bind_host="127.0.0.1",
    )


def _run(peer: Fixture, pair: tuple[str, str] | None, headers: list[tuple[str, str]]) -> dict[str, Any]:
    opts = module_options("jenkins", "credentials", f"http://127.0.0.1:{peer.port}", 0.5, auth_case="valid")
    if pair is None:
        for flag in ["-u", "-p"]:
            i = opts.index(flag)
            del opts[i : i + 2]
    else:
        opts[opts.index("-u") + 1], opts[opts.index("-p") + 1] = pair
    args = parse_args(opts + ["--show-jobs", "--workers", "1", "--format", "json"])
    runner = AuditCommandRunner(args=args, spec=stage.build_jenkins_spec(args), emit_line=lambda _: None)
    try:
        with custom_http_headers(headers):
            result = runner.run_plan(stage.build_jenkins_plan(args))
        assert result.detected_count == 1 and len(result.records) == 1
        return result.records[0]
    finally:
        runner._close_all_lifecycle_states()


@pytest.mark.parametrize("valid_header", [True, False])
@pytest.mark.parametrize("matching", [True, False])
def test_jenkins_fixed_basic_is_neither_anonymous_nor_candidate_proof(valid_header: bool, matching: bool) -> None:
    peer = _peer()
    good = profile_pair("jenkins", "credentials", "valid")
    bad = (good[0], "wrong-input!")
    actual = good if valid_header else bad
    candidate = actual if matching else bad if valid_header else good
    try:
        row = _run(peer, candidate, [("Authorization", actions._basic(*actual))])
        assert row["provided_credentials_ok"] is None
        assert row["auth_required"] is None and row["anonymous_jobs_access"] is None
        assert row["credential_state"] == "unknown"
        assert row["http_auth_context"]["source"] == "custom_headers"
        assert row["request_capabilities"]["jobs"]["access"] == ("allowed" if valid_header else "denied")
        assert row["request_capabilities"]["jobs"]["count"] == (3 if valid_header else None)
        assert row.get("jobs_count") == (3 if valid_header else None)
        assert row["credential_results"] == [{"username": candidate[0]}]
        assert row["credential_password"] == candidate[1]
        assert row["auth_error_detail"] and not row.get("credential_jobs_count")
    finally:
        peer.close()


@pytest.mark.parametrize("valid", [True, False])
def test_jenkins_header_only_keeps_actual_read_without_anonymous_claim(valid: bool) -> None:
    peer = _peer()
    pair = profile_pair("jenkins", "credentials", "valid")
    if not valid:
        pair = (pair[0], "wrong-input!")
    try:
        row = _run(peer, None, [("Authorization", actions._basic(*pair))])
        assert row["auth_required"] is None and row["anonymous_jobs_access"] is None
        assert row.get("provided_credentials_ok") is not True
        assert row["request_capabilities"]["jobs"]["count"] == (3 if valid else None)
        assert row.get("jobs_count") == (3 if valid else None)
    finally:
        peer.close()


def test_jenkins_additional_cookie_preserves_selected_basic_for_read() -> None:
    peer = _peer()
    try:
        row = _run(peer, profile_pair("jenkins", "credentials", "valid"), [("Cookie", "session=qa")])
        assert row["provided_credentials_ok"] is None and row["auth_required"] is None
        assert row["jobs_count"] == 3 and row["request_capabilities"]["jobs"]["count"] == 3
    finally:
        peer.close()


def test_jenkins_neutral_header_keeps_independent_native_verdict() -> None:
    peer = _peer()
    try:
        row = _run(peer, profile_pair("jenkins", "credentials", "valid"), [("X-QA", "neutral")])
        assert row["provided_credentials_ok"] is True and row["credential_jobs_count"] == 3
    finally:
        peer.close()


@pytest.mark.parametrize("status", [429, 503])
def test_jenkins_fixed_actor_fault_preserves_full_reason_without_candidate_rejection(
    monkeypatch: Any, status: int
) -> None:
    reason = "gateway diagnostic " + "details " * 100
    monkeypatch.setattr(actions, "_get", lambda *_a, **_kw: HttpResponse(status, reason.encode(), {}))
    ctx = SimpleNamespace(
        host="127.0.0.1",
        port=8080,
        args=SimpleNamespace(timeout=1, retries=0),
        credential=SimpleNamespace(username="admin", password="input", source="provided"),
    )
    with custom_http_headers([("Authorization", "Bearer fixed")]):
        row = actions.auth_record(ctx, {"is_jenkins": True, "api_endpoint": "http://127.0.0.1:8080"})
    assert row["provided_credentials_ok"] is None
    assert reason in row["auth_error_detail"]
    assert row["request_capabilities"]["jobs"]["access"] == "unknown"
    assert row["request_capabilities"]["jobs"]["count"] is None


def test_jenkins_anonymous_cache_cannot_cross_header_policy() -> None:
    state = actions.JenkinsLifecycleState(None)
    base = "http://127.0.0.1:8080"
    response = HttpResponse(
        200,
        b'{"authenticated":false,"name":"anonymous","authorities":[]}',
        {},
        request_url=base + "/whoAmI/api/json",
        final_url=base + "/whoAmI/api/json",
    )
    try:
        state.remember_anonymous(base, response)
        assert state.anonymous_control(base) is not None
        with custom_http_headers([("Authorization", "Bearer fixed")]):
            assert state.anonymous_control(base) is None
            state.remember_anonymous(
                base, replace(response, body=b'{"authenticated":true,"name":"proxy","authorities":[]}')
            )
        assert state.anonymous_control(base) is None
    finally:
        state.close()


def test_jenkins_custom_header_unknown_text_is_compact() -> None:
    row = {
        "host": "127.0.0.1",
        "port": 8080,
        "attempted_credentials": [
            {
                "username": "admin",
                "password": "input",
                "status": "detected",
                "ok": None,
                "http_auth_context": {"source": "custom_headers"},
                "credential_verification_reason": "long detail " * 100,
            }
        ],
    }
    lines = render._format_credential_attempts_records(row, "txt")
    assert len(lines) == 1 and "[*] admin:input (unverified: custom HTTP headers)" in lines[0]
    assert "long detail" not in lines[0]


def test_jenkins_new_header_observation_does_not_inherit_previous_identity(monkeypatch: Any) -> None:
    monkeypatch.setattr(actions, "_get", lambda *_a, **_kw: HttpResponse(403, b"current denied", {}))
    ctx = SimpleNamespace(
        args=SimpleNamespace(timeout=1, retries=0),
        credential=SimpleNamespace(username="next", password="input", source="provided"),
    )
    prior = {
        "api_endpoint": "http://qa.invalid",
        "authenticated_identity": "previous",
        "observed_identity": "previous",
        "credential_jobs_count": 9,
        "credential_jobs_access": "allowed",
    }
    with custom_http_headers([("Authorization", "Bearer fixed")]):
        row = actions.auth_record(ctx, prior)
    assert row["provided_credentials_ok"] is None and row.get("authenticated_identity") is None
    assert row.get("observed_identity") is None and row.get("credential_jobs_count") is None
    assert row["request_capabilities"]["jobs"]["count"] is None


@pytest.mark.parametrize("reverse", [False, True])
def test_jenkins_fixed_actor_does_not_cross_target_job_rights(reverse: bool) -> None:
    peers = [_peer(), _peer(True)]
    allowed, denied = peers[0].port, peers[1].port
    targets = ",".join(f"http://127.0.0.1:{p.port}" for p in (peers[::-1] if reverse else peers))
    opts = module_options("jenkins", "credentials", targets, 0.5, auth_case="invalid")
    args = parse_args(opts + ["--show-jobs", "--workers", "2", "--format", "json"])
    runner = AuditCommandRunner(args=args, spec=stage.build_jenkins_spec(args), emit_line=lambda _: None)
    try:
        with custom_http_headers([("Authorization", actions._basic(*profile_pair("jenkins", "credentials", "valid")))]):
            result = runner.run_plan(stage.build_jenkins_plan(args))
        rows = {r["port"]: r for r in result.records}
        assert len(rows) == 2 and rows[allowed]["jobs_count"] == 3 and rows[denied].get("jobs_count") is None
        assert all(r["provided_credentials_ok"] is None and r["auth_required"] is None for r in rows.values())
        assert rows[allowed]["request_capabilities"]["jobs"]["access"] == "allowed"
        assert rows[denied]["request_capabilities"]["jobs"]["access"] == "denied"
    finally:
        runner._close_all_lifecycle_states()
        for peer in peers:
            peer.close()


def test_jenkins_header_unknown_palette_and_no_color(capsys: pytest.CaptureFixture[str]) -> None:
    from redposture_core.console import Console
    from tests.test_audit_output_contracts_extended import _RecordingConsole

    row = {
        "host": "qa.invalid",
        "port": 8080,
        "credential_state": "unknown",
        "status": "detected",
        "credential_results": [{"username": "admin"}],
        "credential_password": "input",
        "http_auth_context": {"source": "custom_headers"},
    }
    line = render._format_credential_attempts_records(row, "txt")[0]
    painter = _RecordingConsole()
    assert render._render_colored_jenkins_line(painter, line)
    assert any(color == "orange" and "unverified" in text for text, color in painter.paint_calls)
    assert render._render_colored_jenkins_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    assert render._format_credential_attempts_records(row, "json") == []
