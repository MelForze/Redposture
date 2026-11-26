"""Consul request scopes under fixed auth headers do not prove anonymous access."""

from __future__ import annotations

import ipaddress
from typing import Any

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.http_headers import custom_http_headers
from redposture_core.modules.consul import actions, stage
from redposture_core.stage_runtime import AuditCommandRunner
from scripts.performance_http_fixtures import profile_token
from scripts.profile_module_performance import BASE_IP, Fixture


@pytest.mark.parametrize("same_value", [True, False])
@pytest.mark.parametrize(
    "status,payload,expected",
    [
        (200, {"AccessorID": "owner", "Description": "reader", "Local": False}, True),
        (403, "token does not exist: ACL not found", False),
        (503, "unavailable", None),
    ],
)
def test_consul_token_self_verdict_belongs_to_actual_candidate(
    monkeypatch: Any, same_value: bool, status: int, payload: Any, expected: bool | None
) -> None:
    if status == 200:
        payload = {**payload, "SecretID": "candidate" if same_value else "other"}
    monkeypatch.setattr(actions, "_consul_get_json_any", lambda *a, **k: (status, payload, None, False, False))
    with custom_http_headers([("X-Consul-Token", "candidate" if same_value else "other")]):
        result = actions._acl_token_self_probe(
            "localhost", 8500, 1, scheme="http", insecure=False, headers={"X-Consul-Token": "candidate"}
        )
    assert result["ok"] is (expected if same_value else None)
    if not same_value:
        assert result.get("accessor_id") is None
        assert "custom HTTP authentication headers" in result["error"]


@pytest.mark.parametrize("secret", ["other", None, ["candidate"]])
def test_consul_mismatching_or_malformed_returned_secret_does_not_confirm_candidate(
    monkeypatch: Any, secret: Any
) -> None:
    monkeypatch.setattr(
        actions,
        "_consul_get_json_any",
        lambda *a, **k: (200, {"AccessorID": "owner", "SecretID": secret}, None, False, False),
    )
    result = actions._acl_token_self_probe(
        "localhost", 8500, 1, scheme="http", insecure=False, headers={"X-Consul-Token": "candidate"}
    )
    assert result["ok"] is None and result.get("accessor_id") is None


def _run(
    peers: list[Fixture], override_valid: bool = True, candidate: bool = True, legacy: str | None = None
) -> list[dict[str, Any]]:
    options = [
        "consul",
        "-t",
        ",".join(f"http://127.0.0.1:{peer.port}" for peer in peers),
        "--keys",
        "--services",
        "--agents",
        "--timeout",
        "1",
        "--workers",
        "2",
    ]
    if candidate:
        options += ["--token", profile_token("consul", "invalid" if override_valid else "valid")]
    args = parse_args(options)
    with custom_http_headers([("X-Consul-Token", profile_token("consul", "valid" if override_valid else "invalid"))]):
        if legacy:
            kwargs = stage._build_consul_host_stage_options(args)
            if legacy == "wrapper":
                return [
                    actions._audit_consul_host(
                        "127.0.0.1",
                        peers[0].port,
                        1,
                        0,
                        token=args.token,
                        username=None,
                        password=None,
                        preferred_scheme="http",
                        debug=False,
                        run_deep_checks=True,
                        **kwargs,
                    )
                ]
            return [
                actions._audit_consul_host_core(
                    "127.0.0.1",
                    peers[0].port,
                    1,
                    0,
                    token=args.token,
                    username=None,
                    password=None,
                    preferred_scheme="http",
                    **kwargs,
                )
            ]
        runner = AuditCommandRunner(args=args, spec=stage.build_consul_spec(args), emit_line=lambda _: None)
        try:
            result = runner.run_plan(stage.build_consul_plan(args))
            assert result.detected_count == len(result.records) == len(peers)
            return list(result.records)
        finally:
            runner._close_all_lifecycle_states()


@pytest.mark.parametrize("legacy", [None, "wrapper", "core"])
@pytest.mark.parametrize("override_valid", [True, False])
def test_consul_custom_scope_data_is_not_anonymous_or_replaced_identity(
    legacy: str | None, override_valid: bool
) -> None:
    peer = Fixture(
        "consul",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        record = _run([peer], override_valid, legacy=legacy)[0]
        assert record.get("auth_required") is None and record["auth_valid"] is None
        assert record["http_auth_context"]["source"] == "custom_headers"
        assert all(
            record["anonymous_scopes"][name]["ok"] is None and record["anonymous_scopes"][name]["count"] is None
            for name in ["kv", "services", "agents"]
        )
        assert record["anonymous_self_ok"] is None
        assert all(record["auth_scopes"][name]["ok"] is None for name in ["kv", "services", "agents"])
        if override_valid:
            assert record["custom_header_scopes"]["kv"]["ok"] is True
            assert record["custom_header_scopes"]["kv"]["count"] == 3
            assert len(record["kv_keys_list"]) == 3
            assert len(record["services_list"]) == 3
            assert record["services_list_source"] == record["agents_list_source"] == "custom_headers"
        else:
            assert record["custom_header_scopes"]["kv"]["ok"] is False
            assert record.get("kv_keys_list") is None
    finally:
        peer.close()


def test_consul_header_only_access_does_not_require_a_fabricated_token() -> None:
    peer = Fixture(
        "consul",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        record = _run([peer], candidate=False)[0]
        assert record["auth_mode"] is None and record["auth_valid"] is None
        assert record["auth_required"] is None
        assert record["services_list_source"] == "custom_headers" and len(record["services_list"]) == 3
    finally:
        peer.close()


@pytest.mark.parametrize("allowed_first", [True, False])
def test_consul_header_scopes_are_target_local(allowed_first: bool) -> None:
    peers = [
        Fixture(
            "consul",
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
        records = {row["port"]: row for row in _run(peers if allowed_first else list(reversed(peers)))}
        assert records[peers[0].port]["custom_header_scopes"]["kv"]["count"] == 3
        assert records[peers[1].port]["custom_header_scopes"]["kv"]["ok"] is False
        assert all(row["auth_valid"] is None for row in records.values())
    finally:
        for peer in reversed(peers):
            peer.close()


def test_consul_basic_differential_cannot_use_fixed_header_as_anonymous_control() -> None:
    denied = {name: {"ok": False, "status": 403} for name in ["kv", "services", "agents"]}
    allowed = {name: {"ok": True, "status": 200} for name in ["kv", "services", "agents"]}
    with custom_http_headers([("X-Consul-Token", "fixed")]):
        assert actions._basic_credential_verdict(denied, allowed, {}, {}) is None


def test_consul_late_verifier_failure_keeps_completed_custom_scope_reads() -> None:
    from scripts.performance_http_fixtures import response

    class LateFault(Fixture):
        after_identity = False

        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            if path == "/v1/acl/token/self":
                self.after_identity = True
                return response(503, {"error": "late verifier failure"})
            if self.after_identity and path.startswith(("/v1/kv/", "/v1/catalog/services")):
                return response(503, {"error": "late catalogue failure"})
            return super()._http_reply(method, path, headers, body, host)

    peer = LateFault(
        "consul",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        record = _run([peer])[0]
        assert record["auth_valid"] is None and record["auth_identity_ok"] is None
        assert record["auth_identity"]["status"] == 503
        assert record["custom_header_scopes"]["kv"]["ok"] is True
        assert record["custom_header_scopes"]["kv"]["count"] == 3
        assert record["kv_keys_list"] is None and "late catalogue failure" in record["kv_keys_error"]
        assert all(record["anonymous_scopes"][name]["ok"] is None for name in ["kv", "services", "agents"])
    finally:
        peer.close()


@pytest.mark.parametrize("correct_first", [True, False])
def test_consul_matching_and_replaced_tokens_keep_their_own_verdicts(correct_first: bool) -> None:
    from dataclasses import replace

    from redposture_core.stage_runtime import AuditCredentialRun

    peer = Fixture(
        "consul",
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
            ["consul", "-t", f"http://127.0.0.1:{peer.port}", "--keys", "--timeout", "1", "--workers", "1"]
        )
        runs = [
            AuditCredentialRun(token=profile_token("consul", kind), source="provided") for kind in ["valid", "invalid"]
        ]
        if not correct_first:
            runs.reverse()
        plan = replace(stage.build_consul_plan(args), credential_runs=tuple(runs))
        spec = replace(stage.build_consul_spec(args), continue_after_credential_success=True)
        runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _: None)
        with custom_http_headers([("X-Consul-Token", profile_token("consul", "valid"))]):
            result = runner.run_plan(plan)
        assert result.detected_count == len(result.records) == 1
        record = result.records[0]
        assert record["auth_valid"] is True
        assert record["auth_scopes"]["kv"]["count"] == 3
        attempts = record["attempted_credentials"]
        assert len(attempts) == 2
        assert [row["token"] for row in attempts] == [run.token for run in runs]
        from scripts.performance_contracts import accepted_claim, credential_summary

        assert [accepted_claim(row) for row in attempts] == ([True, False] if correct_first else [False, True])
        assert credential_summary(record)["invalid"] == 0
        assert credential_summary(record)["duplicate_attempts"] == 0
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        peer.close()


def test_consul_unverified_header_output_palette_and_plain_json(capsys: pytest.CaptureFixture[str]) -> None:
    import json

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
        "port": 8500,
        "is_consul": True,
        "auth_mode": "token",
        "auth_valid": None,
        "http_auth_context": {"source": "custom_headers", "reason": "full reason " * 100},
        "anonymous_scopes": {},
    }
    line = actions._cx_prefix(record) + " " + str(actions._auth_summary_line(record))
    assert "[*] token auth unverified (reason:custom HTTP authentication headers)" in line
    assert "[+]" not in line and "[-]" not in line
    painter = Painter()
    assert actions._render_colored_consul_line(painter, line)
    assert any("unverified" in text and color == "orange" for text, color in painter.calls)
    assert actions._render_colored_consul_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    assert "\x1b" not in line + json.dumps(record)
    assert "auth required:unknown" in actions._detect_line(record, "txt")


def test_consul_exact_returned_secret_can_verify_candidate_with_additional_header(monkeypatch: Any) -> None:
    monkeypatch.setattr(
        actions,
        "_consul_get_json_any",
        lambda *a, **k: (200, {"AccessorID": "owner", "SecretID": "candidate"}, None, False, False),
    )
    with custom_http_headers([("Authorization", "Bearer candidate")]):
        result = actions._acl_token_self_probe(
            "localhost", 8500, 1, scheme="http", insecure=False, headers={"X-Consul-Token": "candidate"}
        )
    assert result["ok"] is True and result["accessor_id"] == "owner"


@pytest.mark.parametrize("payload", ["ACL support disabled", {"message": "proxy login required"}, "Unauthorized"])
def test_consul_unavailable_identity_api_401_is_not_an_invalid_token(monkeypatch: Any, payload: Any) -> None:
    monkeypatch.setattr(actions, "_consul_get_json_any", lambda *a, **k: (401, payload, None, False, False))
    result = actions._acl_token_self_probe(
        "localhost", 8500, 1, scheme="http", insecure=False, headers={"X-Consul-Token": "candidate"}
    )
    assert result["ok"] is None
    if payload == "ACL support disabled":
        assert "ACL support disabled" in result["error"]


def test_consul_unverified_token_does_not_disable_confirmed_anonymous_data() -> None:
    scopes = {name: {"ok": True, "count": 1, "status": 200} for name in ["kv", "services", "agents"]}
    status = actions._consul_service_status(scopes, auth_mode="token", auth_valid=None, auth_required=False)
    assert status == "open_no_auth"


@pytest.mark.parametrize("scope_ok", [True, False, None, "true"])
def test_consul_header_execution_gate_uses_typed_read_proof(monkeypatch: Any, scope_ok: Any) -> None:
    from types import SimpleNamespace

    from redposture_core.modules.consul import execution

    calls = []

    def deny(*args: Any, **kwargs: Any) -> tuple[Any, ...]:
        calls.append(kwargs)
        return 403, {}, None

    monkeypatch.setattr(actions, "_consul_put_json", deny)
    ctx = SimpleNamespace(
        args=SimpleNamespace(execute="echo qa", execute_max_bytes=4096, execute_timeout=1),
        credential=SimpleNamespace(token="replaced", username=None, password=None),
    )
    state = actions.ConsulLifecycleState(
        host="localhost", port=8500, scheme="http", auth_headers={"X-Consul-Token": "replaced"}
    )
    record = {
        "is_consul": True,
        "status": "detected",
        "auth_valid": None,
        "http_auth_context": {"source": "custom_headers"},
        "custom_header_scopes": {"kv": {"ok": scope_ok}},
    }
    with custom_http_headers([("Authorization", "Bearer fixed")]):
        result = execution.collect(ctx, record, state)
    assert len(calls) == int(scope_ok is True)
    if calls:
        assert calls[0]["headers"] is None
        assert "403" in result["execution"]["error"]
    assert result["auth_valid"] is None and result["execution"]["executed"] is False


def test_consul_execution_uses_selected_identity_instead_of_last_attempt(monkeypatch: Any) -> None:
    from types import SimpleNamespace

    from redposture_core.modules.consul import execution

    calls = []

    def deny(*args: Any, **kwargs: Any) -> tuple[Any, ...]:
        calls.append(kwargs)
        return 403, {}, None

    monkeypatch.setattr(actions, "_consul_put_json", deny)
    ctx = SimpleNamespace(
        args=SimpleNamespace(execute="echo qa", execute_max_bytes=4096, execute_timeout=1),
        credential=SimpleNamespace(token="selected", username=None, password=None),
    )
    state = actions.ConsulLifecycleState(
        host="localhost", port=8500, scheme="http", auth_headers={"X-Consul-Token": "last-attempt"}
    )
    execution.collect(ctx, {"is_consul": True, "status": "valid_credentials", "auth_valid": True}, state)
    assert len(calls) == 1 and calls[0]["headers"] == {"X-Consul-Token": "selected"}
