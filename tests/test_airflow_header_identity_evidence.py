"""Airflow reads describe the effective HTTP actor, not a shadowed pair."""

from __future__ import annotations

import base64
import ipaddress
import json
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.clients.airflow_api import AirflowResponse
from redposture_core.http_headers import custom_http_headers
from redposture_core.modules.airflow import actions, render, stage
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun
from scripts.performance_http_fixtures import profile_pair
from scripts.profile_module_performance import BASE_IP, Fixture, module_options


def _basic(pair: tuple[str, str]) -> str:
    return "Basic " + base64.b64encode(":".join(pair).encode()).decode()


def _run(
    peer: Fixture, *, pair: tuple[str, str] | None, headers: list[tuple[str, str]], extra: list[str] | None = None
) -> dict[str, Any]:
    options = module_options("airflow", "credentials", f"http://127.0.0.1:{peer.port}", 0.5, auth_case="valid")
    if pair is None:
        del options[options.index("-u") : options.index("-u") + 2]
        del options[options.index("-p") : options.index("-p") + 2]
    else:
        options[options.index("-u") + 1], options[options.index("-p") + 1] = pair
    args = parse_args(options + ["--format", "json", "--workers", "1"] + (extra or []))
    runner = AuditCommandRunner(args=args, spec=stage.build_airflow_spec(args), emit_line=lambda _: None)
    try:
        with custom_http_headers(headers):
            result = runner.run_plan(stage.build_airflow_plan(args))
        assert result.detected_count == 1 and len(result.records) == 1
        return result.records[0]
    finally:
        runner._close_all_lifecycle_states()


@pytest.fixture
def peer():
    index = int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP
    instance = Fixture(
        "airflow", {index: "positive"}, 0, False, mode="credentials", auth_case="valid", bind_host="127.0.0.1"
    )
    try:
        yield instance
    finally:
        instance.close()


@pytest.mark.parametrize("header_valid", [True, False])
def test_airflow_replaced_pair_retains_actual_read_without_identity_claim(peer: Fixture, header_valid: bool) -> None:
    good = profile_pair("airflow", "credentials", "valid")
    bad = (good[0], "wrong-input!")
    record = _run(
        peer, pair=bad if header_valid else good, headers=[("Authorization", _basic(good if header_valid else bad))]
    )
    assert record.get("provided_credentials_ok") is None
    assert record["auth_required"] is None and record.get("anonymous_dags_allowed") is None
    assert record.get("credential_state") == "verification_unavailable"
    assert record["http_auth_context"]["source"] == "custom_headers"
    assert "authorization" in record["http_auth_context"]["custom_header_names"]
    assert record["request_capabilities"]["dags"]["status"] == ("allowed" if header_valid else "denied")
    assert record["request_capabilities"]["dags"]["count"] == (3 if header_valid else None)
    assert not record.get("authenticated_dags_count") and not record.get("credential_capabilities")
    assert record["credential_verification_reason"]


@pytest.mark.parametrize("header_valid", [True, False])
def test_airflow_matching_header_is_not_an_anonymous_control(peer: Fixture, header_valid: bool) -> None:
    pair = profile_pair("airflow", "credentials", "valid")
    if not header_valid:
        pair = (pair[0], "wrong-input!")
    record = _run(peer, pair=pair, headers=[("Authorization", _basic(pair))])
    assert record.get("provided_credentials_ok") is None
    assert record.get("auth_required") is None
    assert record["request_capabilities"]["dags"]["status"] == ("allowed" if header_valid else "denied")


@pytest.mark.parametrize("valid", [True, False])
def test_airflow_header_only_access_is_not_anonymous_or_a_pair(peer: Fixture, valid: bool) -> None:
    pair = profile_pair("airflow", "credentials", "valid")
    if not valid:
        pair = (pair[0], "wrong-input!")
    record = _run(peer, pair=None, headers=[("Authorization", _basic(pair))], extra=["--show-dags"])
    assert record["auth_required"] is None
    assert record.get("provided_credentials_ok") is not True
    assert record.get("anonymous_dags_allowed") is None
    assert record["request_capabilities"]["dags"]["status"] == ("allowed" if valid else "denied")
    assert record.get("dag_ids_count") == (3 if valid else 0)


@pytest.mark.parametrize("generation", ["v1", "v2"])
@pytest.mark.parametrize("status", [200, 401, 503])
def test_airflow_header_cannot_verify_body_or_basic_candidate(generation: str, status: int) -> None:
    class Client:
        base_url = "http://qa.invalid:8080"
        base_path = ""

        def get(self, path: str, *, authed: bool = True) -> AirflowResponse:
            payload: dict[str, Any] = (
                {"dags": [], "total_entries": 0}
                if status == 200
                else {"status": status, "title": "Unauthorized", "detail": "Authentication required"}
            )
            return AirflowResponse(status, {}, json.dumps(payload).encode())

        def post_json(self, path: str, payload: dict[str, Any], **kwargs: Any) -> AirflowResponse:
            body = {"access_token": "minted-for-request"} if status == 200 else {"detail": "Invalid credentials"}
            return AirflowResponse(status, {}, json.dumps(body).encode())

    with custom_http_headers([("Cookie", "session=other-actor")]):
        result = actions.verify_credential(lambda **kwargs: Client(), generation, "candidate", "candidate-pass")
    assert result.state == "verification_unavailable"
    assert result.reason and "custom HTTP authentication" in result.reason
    assert "session=other-actor" not in repr(result)


def test_airflow_neutral_header_preserves_ordinary_basic_verification(peer: Fixture) -> None:
    pair = profile_pair("airflow", "credentials", "valid")
    record = _run(peer, pair=pair, headers=[("X-QA-Route", "same")])
    assert record["provided_credentials_ok"] is True and record["auth_required"] is True
    assert record["authenticated_dags_count"] == 3


def test_airflow_unverified_custom_header_pair_is_visible_as_unknown() -> None:
    record = {
        "host": "qa.invalid",
        "port": 8080,
        "credential_state": "verification_unavailable",
        "credential_password": "wrong!",
        "credential_results": [{"username": "reader", "state": "verification_unavailable"}],
        "http_auth_context": {"source": "custom_headers"},
        "credential_verification_reason": "full detailed diagnosis",
    }
    lines = render._format_credential_attempts_records(record, "txt")
    assert len(lines) == 1 and "[*] reader:wrong!" in lines[0] and "unverified:" in lines[0]
    assert "[+]" not in lines[0] and "[-]" not in lines[0]


def test_airflow_unknown_resource_retains_full_transport_reason() -> None:
    detail = "read failed at source; " + "long-diagnostic-tail-" * 30
    response = AirflowResponse(None, {}, b"", transport_error=detail)
    result = actions._resource_access_from_response(response, "dags")
    assert result.status == "unknown" and result.count is None
    assert result.error == "transport_error" and result.error_detail and detail in result.error_detail


def test_airflow_selected_v2_actor_does_not_inherit_last_attempt_token(monkeypatch: Any) -> None:
    state = actions.AirflowLifecycleState(SimpleNamespace(timeout=1, retries=0), "qa.invalid", 8080, scheme="http")
    state.bearer_tokens[("other", "other-pass")] = "other-token"
    state.bearer_token = "other-token"
    seen: list[Any] = []
    monkeypatch.setattr(actions, "_client_for", lambda ctx, **kwargs: seen.append(kwargs) or object())
    monkeypatch.setattr(
        actions,
        "classify_capabilities",
        lambda *args: actions.AirflowCapabilities(*(actions.ResourceAccess("unknown") for _ in range(3))),
    )
    ctx = SimpleNamespace(credential=AuditCredentialRun("selected", "selected-pass"), lifecycle_state=state)
    try:
        result = actions.capabilities_record(ctx, {"api_generation": "v2", "credential_state": "valid"})
        assert not seen, "missing selected JWT must not fall back to last-attempt token"
        assert result["authenticated_dags_access"] == "unknown"
        assert "selected" in result["authenticated_dags_error"]
    finally:
        state.close()


@pytest.mark.parametrize("generation", ["v1", "v2"])
@pytest.mark.parametrize("status", [200, 401])
def test_airflow_truncated_response_cannot_verify_or_reject_candidate(generation: str, status: int) -> None:
    class Client:
        def get(self, path: str, **kwargs: Any) -> AirflowResponse:
            body = (
                b'{"dags":[],"total_entries":0}'
                if status == 200
                else b'{"status":401,"title":"Unauthorized","detail":"Authentication required"}'
            )
            return AirflowResponse(status, {}, body, truncated=True)

        def post_json(self, path: str, payload: Any, **kwargs: Any) -> AirflowResponse:
            return AirflowResponse(
                status,
                {},
                b'{"access_token":"cut-token"}' if status == 200 else b'{"detail":"Invalid credentials"}',
                truncated=True,
            )

    result = actions.verify_credential(lambda **kwargs: Client(), generation, "u", "p")
    assert result.state == "verification_unavailable"
    assert result.reason and "truncated" in result.reason
    assert result.bearer_token is None


def test_airflow_lifecycle_close_clears_candidate_tokens() -> None:
    state = actions.AirflowLifecycleState(SimpleNamespace(timeout=1, retries=0), "qa.invalid", 8080, scheme="http")
    state.bearer_tokens[("user", "pass")] = "issued-token"
    state.bearer_token = "issued-token"
    state.close()
    assert not state.bearer_tokens and state.bearer_token is None


@pytest.mark.parametrize("reverse", [False, True])
def test_airflow_fixed_header_catalogues_remain_target_local(reverse: bool) -> None:
    index = int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP
    peers = [
        Fixture("airflow", {index: "positive"}, 0, False, mode="credentials", auth_case=case, bind_host="127.0.0.1")
        for case in ["valid", "limited"]
    ]
    allowed, limited = peers[0].port, peers[1].port
    pair = profile_pair("airflow", "credentials", "valid")
    options = module_options(
        "airflow",
        "credentials",
        ",".join(f"http://127.0.0.1:{p.port}" for p in (peers[::-1] if reverse else peers)),
        0.5,
        auth_case="invalid",
    )
    args = parse_args(options + ["--workers", "2", "--format", "json"])
    runner = AuditCommandRunner(args=args, spec=stage.build_airflow_spec(args), emit_line=lambda _: None)
    try:
        with custom_http_headers([("Authorization", _basic(pair))]):
            result = runner.run_plan(stage.build_airflow_plan(args))
        rows = {r["port"]: r for r in result.records}
        assert len(rows) == 2
        assert rows[allowed]["request_capabilities"]["dags"]["count"] == 3
        assert rows[limited]["request_capabilities"]["dags"]["status"] == "denied"
        assert rows[limited]["request_capabilities"]["keys"]["count"] == 2
        assert all(r.get("provided_credentials_ok") is None for r in rows.values())
    finally:
        runner._close_all_lifecycle_states()
        for p in peers:
            p.close()


def test_airflow_two_passwords_under_fixed_header_keep_their_own_unknown_attempts(peer: Fixture) -> None:
    pair = profile_pair("airflow", "credentials", "valid")
    args = parse_args(
        module_options("airflow", "credentials", f"http://127.0.0.1:{peer.port}", 0.5, auth_case="valid")
        + ["--workers", "1", "--format", "json"]
    )
    plan = replace(
        stage.build_airflow_plan(args),
        credential_runs=(
            AuditCredentialRun(*pair, source="file"),
            AuditCredentialRun(pair[0], "wrong-input!", source="file"),
        ),
    )
    spec = replace(
        stage.build_airflow_spec(args), continue_after_credential_success=True, continue_after_credential_error=True
    )
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _: None)
    try:
        with custom_http_headers([("Authorization", _basic(pair))]):
            result = runner.run_plan(plan)
        attempts = result.records[0]["attempted_credentials"]
        assert len(attempts) == 2 and {a["password"] for a in attempts} == {pair[1], "wrong-input!"}
        assert all(
            a.get("provided_credentials_ok") is None and a["credential_state"] == "verification_unavailable"
            for a in attempts
        )
        assert all(a["request_capabilities"]["dags"]["count"] == 3 for a in attempts)
    finally:
        runner._close_all_lifecycle_states()


def test_airflow_unverified_text_is_orange_and_no_color_has_no_ansi(capsys: pytest.CaptureFixture[str]) -> None:
    from redposture_core.console import Console

    class Painter:
        def __init__(self):
            self.lines: list[str] = []

        def _paint(self, text: str, color: str, *args: Any) -> str:
            return f"<{color}>{text}</{color}>"

        def plain(self, line: str) -> None:
            self.lines.append(line)

    line = "AIRFLOW\t127.0.0.1\t8080\t [*] reader:wrong! (unverified: custom HTTP authentication headers)"
    painter = Painter()
    assert render._render_colored_airflow_line(painter, line)
    assert any("<orange>unverified:" in x for x in painter.lines)
    assert render._render_colored_airflow_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out


def test_airflow_header_read_summary_does_not_claim_candidate_capabilities() -> None:
    record: dict[str, Any] = {
        "host": "qa.invalid",
        "port": 8080,
        "credential_state": "verification_unavailable",
        "http_auth_context": {"source": "custom_headers"},
        "request_capabilities": {
            "dags": {"status": "allowed", "count": 3},
            "keys": {"status": "allowed", "count": 0},
            "connections": {"status": "denied", "count": None},
        },
    }
    line = render._format_record(record, "txt")
    assert "[*] HTTP header access" in line
    assert "(Dags:3)" in line and "(Keys:0)" in line and "(Connections:Access Denied)" in line
    assert "[+]" not in line and "\x1b" not in line
    assert render._format_record(record, "json") == ""


def test_airflow_additional_cookie_keeps_selected_basic_actor_for_inventory(peer: Fixture) -> None:
    pair = profile_pair("airflow", "credentials", "valid")
    record = _run(
        peer,
        pair=pair,
        headers=[("Cookie", "qa-session=synthetic")],
        extra=["--show-dags", "--show-keys", "--show-connections"],
    )
    assert record["provided_credentials_ok"] is None
    assert record["request_capabilities"]["dags"]["count"] == 3
    assert (
        record["dag_ids_count"] == 3 and record["variable_keys_count"] == 2 and record["airflow_connections_count"] == 2
    )


def test_airflow_v2_additional_cookie_uses_only_selected_issued_token_for_data(monkeypatch: Any) -> None:
    state = actions.AirflowLifecycleState(SimpleNamespace(timeout=1, retries=0), "qa.invalid", 8080, scheme="http")
    state.bearer_tokens[("selected", "selected-pass")] = "selected-token"
    state.bearer_tokens[("other", "other-pass")] = "other-token"
    state.bearer_token = "other-token"
    seen: list[Any] = []
    monkeypatch.setattr(actions, "_client_for", lambda ctx, **kwargs: seen.append(kwargs) or object())
    monkeypatch.setattr(
        actions,
        "list_dag_ids",
        lambda *args, **kwargs: {"dags": ["selected-dag"], "count": 1, "total": 1, "truncated": False},
    )
    ctx = SimpleNamespace(
        credential=AuditCredentialRun("selected", "selected-pass"),
        lifecycle_state=state,
        args=SimpleNamespace(show_dags=True),
    )
    try:
        with custom_http_headers([("Cookie", "qa-session=synthetic")]):
            result = actions.discover_record(
                ctx,
                {
                    "api_generation": "v2",
                    "detection_status": "confirmed",
                    "provided_credentials_ok": None,
                    "request_capabilities": {},
                },
            )
        assert result["dag_ids"] == ["selected-dag"]
        assert seen == [{"bearer_token": "selected-token"}]
    finally:
        state.close()
