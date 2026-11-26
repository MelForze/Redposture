"""RabbitMQ request-owned management rights do not verify another input pair."""

from __future__ import annotations

import base64
import ipaddress
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.clients.rabbitmq_api import RabbitMQCollection, RabbitMQResponse
from redposture_core.http_headers import custom_http_headers
from redposture_core.modules.rabbitmq import actions, render, stage
from redposture_core.stage_runtime import AuditCommandRunner
from scripts.performance_http_fixtures import profile_pair
from scripts.profile_module_performance import BASE_IP, Fixture, module_options


def _basic(pair: tuple[str, str]) -> str:
    return "Basic " + base64.b64encode(":".join(pair).encode()).decode()


def _peer(limited: bool = False) -> Fixture:
    return Fixture(
        "rabbitmq",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="limited" if limited else "valid",
        bind_host="127.0.0.1",
    )


def _run(peer: Fixture, pair: tuple[str, str] | None, headers: list[tuple[str, str]]) -> dict[str, Any]:
    opts = module_options("rabbitmq", "credentials", f"http://127.0.0.1:{peer.port}", 0.5, auth_case="valid")
    if pair is None:
        for flag in ["-u", "-p"]:
            i = opts.index(flag)
            del opts[i : i + 2]
    else:
        opts[opts.index("-u") + 1], opts[opts.index("-p") + 1] = pair
    args = parse_args(opts + ["--show-vhosts", "--workers", "1", "--format", "json"])
    runner = AuditCommandRunner(args=args, spec=stage.build_rabbitmq_spec(args), emit_line=lambda _: None)
    try:
        with custom_http_headers(headers):
            result = runner.run_plan(stage.build_rabbitmq_plan(args))
        assert result.detected_count == 1 and len(result.records) == 1
        return result.records[0]
    finally:
        runner._close_all_lifecycle_states()


@pytest.mark.parametrize("valid_header", [True, False])
@pytest.mark.parametrize("matching", [True, False])
def test_rabbitmq_fixed_basic_is_not_anonymous_or_candidate_proof(valid_header: bool, matching: bool) -> None:
    peer = _peer()
    good = profile_pair("rabbitmq", "credentials", "valid")
    bad = (good[0], "wrong-input!")
    actual = good if valid_header else bad
    candidate = actual if matching else bad if valid_header else good
    try:
        row = _run(peer, candidate, [("Authorization", _basic(actual))])
        assert row.get("provided_credentials_ok") is None and row["auth_required"] is None
        assert row.get("anonymous_username") is None and row.get("anonymous_admin") is None
        assert row["http_auth_context"]["source"] == "custom_headers"
        assert row.get("effective_username") is None and not row.get("default_credentials")
        assert row["request_capabilities"]["admin"]["value"] is (True if valid_header else False)
        assert all(a["credential_state"] == "unverified" for a in row["attempted_credentials"])
        assert row["enumeration"]["vhosts"]["status"] == ("ok" if valid_header else "denied")
        assert row["credential_error"]
    finally:
        peer.close()


@pytest.mark.parametrize("valid", [True, False])
def test_rabbitmq_header_only_keeps_request_read_without_anonymous_identity(valid: bool) -> None:
    peer = _peer()
    pair = profile_pair("rabbitmq", "credentials", "valid")
    if not valid:
        pair = (pair[0], "wrong-input!")
    try:
        row = _run(peer, None, [("Authorization", _basic(pair))])
        assert row["auth_required"] is None and row.get("provided_credentials_ok") is not True
        assert row.get("anonymous_username") is None and row.get("anonymous_admin") is None
        assert row["enumeration"]["vhosts"]["status"] == ("ok" if valid else "denied")
        assert row["request_capabilities"]["admin"]["value"] is (True if valid else False)
    finally:
        peer.close()


def test_rabbitmq_additional_cookie_keeps_selected_basic_for_data() -> None:
    peer = _peer()
    try:
        row = _run(peer, profile_pair("rabbitmq", "credentials", "valid"), [("Cookie", "qa=fixed")])
        assert row["provided_credentials_ok"] is None and row["auth_required"] is None
        assert row["enumeration"]["vhosts"]["status"] == "ok"
        assert row["request_capabilities"]["admin"]["value"] is True
    finally:
        peer.close()


def test_rabbitmq_neutral_header_keeps_native_pair_and_own_admin_proof() -> None:
    peer = _peer()
    try:
        row = _run(peer, profile_pair("rabbitmq", "credentials", "valid"), [("X-QA", "neutral")])
        assert row["provided_credentials_ok"] is True and row["admin"] is True
    finally:
        peer.close()


@pytest.mark.parametrize("status", [429, 503])
def test_rabbitmq_fixed_actor_fault_is_unknown_and_full(monkeypatch: Any, status: int) -> None:
    reason = "gateway diagnostic " + "detail " * 100

    class Client:
        def get(self, *_a: Any, **_kw: Any) -> RabbitMQResponse:
            return RabbitMQResponse(status, body=reason.encode())

        def collection(self, *_a: Any, **_kw: Any) -> RabbitMQCollection:
            return RabbitMQCollection([], "unexpected_response", http_status=status)

    monkeypatch.setattr(actions, "_state", lambda _: SimpleNamespace(client=lambda *_: Client()))
    ctx = SimpleNamespace(
        credential=SimpleNamespace(username="admin", password="input"), args=SimpleNamespace(limit=5, page_size=5)
    )
    with custom_http_headers([("Authorization", "Bearer fixed")]):
        row = actions.auth_record(ctx, {"is_rabbitmq": True, "auth_required": None})
    assert row["provided_credentials_ok"] is None and reason in row["credential_error"]
    assert row["request_capabilities"]["admin"]["value"] is None


def test_rabbitmq_close_discards_cached_identity_and_overview() -> None:
    ctx = SimpleNamespace(host="qa.invalid", port=15672, target=None, args=SimpleNamespace(timeout=1, retries=0))
    state = actions.RabbitMQLifecycleState(ctx)
    state.overview = RabbitMQResponse(200, data={"rabbitmq_version": "4.1.0", "cluster_name": "qa"})
    state.anonymous_identity = "previous"
    state.close()
    assert state.overview is None and state.anonymous_identity is None
    assert state.resolve().status == 0


def test_rabbitmq_header_unknown_has_compact_visible_attempt() -> None:
    row = {
        "host": "qa.invalid",
        "port": 15672,
        "attempted_credentials": [
            {
                "username": "admin",
                "password": "input",
                "credential_state": "unverified",
                "http_auth_context": {"source": "custom_headers"},
                "credential_error": "full diagnostic " * 100,
            }
        ],
    }
    lines = render._format_credential_attempts_records(row, "txt")
    assert len(lines) == 1 and "[*] admin:input (unverified: custom HTTP headers)" in lines[0]
    assert "full diagnostic" not in lines[0]


def test_rabbitmq_saved_json_keeps_each_unverified_input_and_read() -> None:
    import json
    from dataclasses import replace

    from redposture_core.stage_runtime import AuditCredentialRun

    peer = _peer()
    args = parse_args(
        [
            "rabbitmq",
            "-t",
            f"http://127.0.0.1:{peer.port}",
            "--defcreds",
            "--show-vhosts",
            "-f",
            "json",
            "--workers",
            "1",
        ]
    )
    emitted: list[str] = []
    runner = AuditCommandRunner(args=args, spec=stage.build_rabbitmq_spec(args), emit_line=emitted.append)
    pairs = [("first", "input-1"), ("second", "input-2"), ("first", "input-3")]
    plan = replace(
        stage.build_rabbitmq_plan(args),
        credential_runs=tuple(AuditCredentialRun(u, p, source="provided") for u, p in pairs),
    )
    try:
        with custom_http_headers([("Authorization", _basic(profile_pair("rabbitmq", "credentials", "valid")))]):
            result = runner.run_plan(plan)
        assert len(result.records) == 1 and len(emitted) == 1
        row = json.loads(emitted[0])
        attempts = row["attempted_credentials"]
        assert [(a["username"], a["password"]) for a in attempts] == pairs
        assert all(
            a["credential_state"] == "unverified" and a["request_capabilities"]["admin"]["value"] is True
            for a in attempts
        )
        assert "\x1b" not in emitted[0]
    finally:
        runner._close_all_lifecycle_states()
        peer.close()


def test_rabbitmq_completed_header_admin_proof_is_not_erased_by_late_fault(monkeypatch: Any) -> None:
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=15672,
        target=None,
        args=SimpleNamespace(timeout=1, retries=0, limit=5, page_size=5, vhost=None),
        credential=SimpleNamespace(username="input", password="wrong"),
    )
    state = actions.RabbitMQLifecycleState(ctx)
    ctx.lifecycle_state = state
    calls: list[str] = []

    class Client:
        def get(self, path: str) -> RabbitMQResponse:
            return (
                RabbitMQResponse(200, data={"name": "actual", "tags": ["administrator"]})
                if path == "/api/whoami"
                else RabbitMQResponse(503, body=b"late fault")
            )

        def collection(self, path: str, **kwargs: Any) -> RabbitMQCollection:
            calls.append(path)
            return (
                RabbitMQCollection([{"name": "actual"}], "ok")
                if len(calls) == 1
                else RabbitMQCollection([], "unexpected_response", http_status=503)
            )

    monkeypatch.setattr(state, "client", lambda *_: Client())
    try:
        with custom_http_headers([("Authorization", "Bearer fixed")]):
            row = actions.auth_record(ctx, {"is_rabbitmq": True, "auth_required": None})
            result = actions.capabilities_record(ctx, row)
        assert row["request_capabilities"]["admin"]["value"] is True
        assert result["request_capabilities"]["admin"]["value"] is True
        assert calls.count("/api/users") == 1
    finally:
        state.close()


@pytest.mark.parametrize("reverse", [False, True])
def test_rabbitmq_header_actor_rights_do_not_cross_concurrent_targets(reverse: bool) -> None:
    peers = [_peer(), _peer(True)]
    allowed, denied = peers[0].port, peers[1].port
    targets = ",".join(f"http://127.0.0.1:{p.port}" for p in (peers[::-1] if reverse else peers))
    opts = module_options("rabbitmq", "credentials", targets, 0.5, auth_case="invalid")
    args = parse_args(opts + ["--show-vhosts", "--workers", "2", "--format", "json"])
    runner = AuditCommandRunner(args=args, spec=stage.build_rabbitmq_spec(args), emit_line=lambda _: None)
    try:
        with custom_http_headers([("Authorization", _basic(profile_pair("rabbitmq", "credentials", "valid")))]):
            result = runner.run_plan(stage.build_rabbitmq_plan(args))
        rows = {r["port"]: r for r in result.records}
        assert len(rows) == 2 and all(
            r["auth_required"] is None and r.get("provided_credentials_ok") is None for r in rows.values()
        )
        assert rows[allowed]["request_capabilities"]["admin"]["value"] is True
        assert rows[denied]["request_capabilities"]["admin"]["value"] is False
    finally:
        runner._close_all_lifecycle_states()
        for peer in peers:
            peer.close()


def test_rabbitmq_header_unknown_palette_and_no_color(capsys: pytest.CaptureFixture[str]) -> None:
    from redposture_core.console import Console
    from tests.test_audit_output_contracts_extended import _RecordingConsole

    row = {
        "host": "qa.invalid",
        "port": 15672,
        "attempted_credentials": [
            {
                "username": "reader",
                "password": "wrong!",
                "credential_state": "unverified",
                "http_auth_context": {"source": "custom_headers"},
            }
        ],
    }
    line = render._format_credential_attempts_records(row, "txt")[0]
    painter = _RecordingConsole()
    assert render._render_colored_rabbitmq_line(painter, line)
    assert any(color == "orange" and "unverified" in text for text, color in painter.paint_calls)
    assert render._render_colored_rabbitmq_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    assert render._format_credential_attempts_records(row, "json") == []


@pytest.mark.parametrize("change", ["cookie", "pair", "target", "timeout"])
def test_rabbitmq_single_admin_handoff_is_actor_and_transport_bound(change: str) -> None:
    ctx = SimpleNamespace(host="qa.invalid", port=15672, target=None, args=SimpleNamespace(timeout=1, retries=0))
    state = actions.RabbitMQLifecycleState(ctx)
    credential = SimpleNamespace(username="first", password="one")
    try:
        with custom_http_headers([("Cookie", "first")]):
            state.remember_admin(credential, {"value": True})
        if change == "pair":
            credential = SimpleNamespace(username="second", password="two")
        if change == "target":
            state.host = "other.invalid"
        if change == "timeout":
            state.pool.timeout = 2
        with custom_http_headers([("Cookie", "second" if change == "cookie" else "first")]):
            assert state.take_admin(credential) is None
        assert state._admin_read is None
        state.close()
        state.remember_admin(credential, {"value": True})
        assert state.take_admin(credential) is None
    finally:
        state.close()


@pytest.mark.parametrize(
    "reply,state",
    [
        (RabbitMQResponse(401, data={"error": "not_authorised", "reason": "Not management user"}), "denied"),
        (RabbitMQResponse(401, body=b"<html>proxy unauthorized</html>"), "unverified"),
        (
            RabbitMQResponse(401, data={"error": "not_authorized", "reason": "Not_Authorized"}, truncated=True),
            "unverified",
        ),
        (
            RabbitMQResponse(
                401, data={"error": "not_authorized", "reason": "Not_Authorized"}, error="read interrupted"
            ),
            "unverified",
        ),
    ],
)
def test_rabbitmq_native_management_denial_and_fault_are_not_invalid_password(
    monkeypatch: Any, reply: RabbitMQResponse, state: str
) -> None:
    class Client:
        def get(self, *_a: Any, **_kw: Any) -> RabbitMQResponse:
            return reply

    monkeypatch.setattr(actions, "_state", lambda _: SimpleNamespace(client=lambda *_: Client()))
    ctx = SimpleNamespace(credential=SimpleNamespace(username="user", password="valid-input"))
    row = actions.auth_record(ctx, {"is_rabbitmq": True})
    assert row["provided_credentials_ok"] is None and row["credential_state"] == state
    assert row["credential_error"]


@pytest.mark.parametrize("reason", ["Not_Authorized", "Not authorized"])
def test_rabbitmq_native_typed_invalid_basic_still_rejects(monkeypatch: Any, reason: str) -> None:
    class Client:
        def get(self, *_a: Any, **_kw: Any) -> RabbitMQResponse:
            return RabbitMQResponse(401, data={"error": "not_authorized", "reason": reason})

    monkeypatch.setattr(actions, "_state", lambda _: SimpleNamespace(client=lambda *_: Client()))
    row = actions.auth_record(
        SimpleNamespace(credential=SimpleNamespace(username="user", password="wrong")), {"is_rabbitmq": True}
    )
    assert row["provided_credentials_ok"] is False and row["credential_state"] == "rejected"


def test_rabbitmq_native_ui_fallback_negotiates_html_after_denied_api() -> None:
    from scripts.performance_http_fixtures import response

    class Peer(Fixture):
        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            if path == "/":
                return (
                    response(
                        200, "<html><title>RabbitMQ Management</title></html>", headers={"Content-Type": "text/html"}
                    )
                    if b"text/html" in headers.get(b"accept", b"")
                    else response(406, "Not Acceptable")
                )
            if path.startswith("/api/"):
                return response(401, {"error": "not_authorized", "reason": "Not_Authorized"})
            return super()._http_reply(method, path, headers, body, host)

    peer = Peer(
        "rabbitmq",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        row = _run(peer, None, [("Authorization", _basic(("admin", "wrong")))])
        assert row["is_rabbitmq"] is True and row["auth_required"] is None
        assert row["enumeration"]["vhosts"]["status"] == "denied"
    finally:
        peer.close()


@pytest.mark.parametrize(
    "count,status,truncated,display",
    [
        (0, "denied", False, "unknown"),
        (0, "unexpected_response", False, "unknown"),
        (0, "ok", True, "unknown"),
        (2, "unexpected_response", True, "2+"),
        (0, "ok", False, "0"),
    ],
)
def test_rabbitmq_unread_catalogue_is_not_an_exact_zero(count: int, status: str, truncated: bool, display: str) -> None:
    line = render._section("RABBITMQ\tqa.invalid\t15672\t", "Vhosts", count, status, truncated, debug=True)
    assert f"(Count:{display})" in line
    assert f"(status:{status})" in line


@pytest.mark.parametrize(
    "count,status,color", [(0, "denied", "orange"), (0, "ok", "bright_green"), (2, "ok", "true_red")]
)
def test_rabbitmq_catalogue_count_palette(
    count: int, status: str, color: str, capsys: pytest.CaptureFixture[str]
) -> None:
    from redposture_core.console import Console
    from tests.test_audit_output_contracts_extended import _RecordingConsole

    line = render._section("RABBITMQ\tqa.invalid\t15672\t", "Vhosts", count, status, False, debug=True)
    painter = _RecordingConsole()
    assert render._render_colored_rabbitmq_line(painter, line)
    assert any(c == color and "Count:" in text for text, c in painter.paint_calls)
    assert render._render_colored_rabbitmq_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out


@pytest.mark.parametrize("field", ["auth required", "admin"])
def test_rabbitmq_unknown_boolean_palette_uses_airflow_orange(field: str) -> None:
    from tests.test_audit_output_contracts_extended import _RecordingConsole

    painter = _RecordingConsole()
    line = f"RABBITMQ\tqa.invalid\t15672\t [*] Request ({field}:unknown)"
    assert render._render_colored_rabbitmq_line(painter, line)
    assert any(color == "orange" and f"{field}:unknown" in text for text, color in painter.paint_calls)


def test_rabbitmq_ui_fallback_sync_async_record_and_request_parity() -> None:
    import asyncio
    from dataclasses import replace

    from redposture_core.clients.async_http_detect import AsyncDetectionHttp
    from redposture_core.stage_runtime import AuditCredentialRun, AuditHookContext
    from scripts.performance_http_fixtures import response
    from tests.test_async_retained_parity import normalize

    seen: list[tuple[str, bytes]] = []

    class Peer(Fixture):
        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            seen.append((path, headers.get(b"accept", b"")))
            if path == "/":
                return (
                    response(200, "<title>RabbitMQ Management</title>", headers={"Content-Type": "text/html"})
                    if b"text/html" in headers.get(b"accept", b"")
                    else response(406, "Not Acceptable")
                )
            return response(401, {"error": "not_authorized", "reason": "Not_Authorized"})

    peer = Peer(
        "rabbitmq",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    args = parse_args(["rabbitmq", "-t", f"http://127.0.0.1:{peer.port}", "--timeout", "1", "--retries", "0"])
    spec = stage.build_rabbitmq_spec(args)
    assert spec.detect is not None and spec.lifecycle_state_close is not None

    def context():
        assert spec.lifecycle_state_factory is not None
        ctx = AuditHookContext(
            args=args,
            logger=None,
            host="127.0.0.1",
            port=peer.port,
            target=SimpleNamespace(scheme="http", path=""),
            credential=AuditCredentialRun(),
            phase="detect",
        )
        return replace(ctx, lifecycle_state=spec.lifecycle_state_factory(ctx))

    ctx = context()
    try:
        with custom_http_headers([("Authorization", _basic(("admin", "wrong")))]):
            expected = spec.detect(ctx).to_dict()
            spec.lifecycle_state_close(ctx.lifecycle_state)
            expected_requests = seen[:]
            seen.clear()

            async def native():
                assert spec.detect_async is not None and spec.lifecycle_state_close is not None
                current = context()
                http = AsyncDetectionHttp(timeout=1, retries=0, max_bytes=128 * 1024)
                try:
                    return (await spec.detect_async(current, http)).to_dict()
                finally:
                    await http.close()
                    spec.lifecycle_state_close(current.lifecycle_state)

            actual = asyncio.run(native())
        assert actual["is_rabbitmq"] is True and actual["detection"]["management_ui"] is True
        assert normalize(actual) == normalize(expected) and seen == expected_requests
        assert ("/", b"text/html,application/xhtml+xml") in seen
    finally:
        spec.lifecycle_state_close(ctx.lifecycle_state)
        peer.close()


def test_rabbitmq_full_unknown_reason_is_debug_only_and_untruncated() -> None:
    import json

    reason = "gateway reason " + "длинная диагностика " * 120 + "\nserver detail\x1b[31m"
    row = {
        "host": "qa.invalid",
        "port": 15672,
        "attempted_credentials": [
            {
                "username": "reader",
                "password": "input",
                "credential_state": "unverified",
                "credential_error": reason,
                "http_auth_context": {"source": "custom_headers"},
            }
        ],
    }
    normal = render._format_detail_records(row, "txt", debug=False)
    debug = render._format_detail_records(row, "txt", debug=True)
    assert not any("reason=" in line for line in normal)
    lines = [line for line in debug if "Credential verification" in line]
    assert len(lines) == 1 and json.loads(lines[0].split("reason=", 1)[1]) == reason
    assert "\x1b" not in lines[0] and "..." not in lines[0]
    assert render._format_detail_records(row, "json", debug=True) == []
