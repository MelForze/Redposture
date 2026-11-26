"""Fixed Grafana HTTP actors do not verify a different Basic/Bearer candidate."""

from __future__ import annotations

import base64
import ipaddress
from typing import Any

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.http_headers import custom_http_headers
from redposture_core.modules.grafana import actions, stage
from redposture_core.stage_runtime import AuditCommandRunner
from scripts.performance_http_fixtures import profile_pair, response
from scripts.profile_module_performance import BASE_IP, Fixture, module_options


def _basic(pair: tuple[str, str]) -> str:
    return "Basic " + base64.b64encode(":".join(pair).encode()).decode()


class Peer(Fixture):
    def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
        if path == "/api/health":
            return response(200, {"database": "ok", "version": "11.0.0", "commit": "qa-fixture"})
        return super()._http_reply(method, path, headers, body, host)


def _peer(limited: bool = False) -> Peer:
    return Peer(
        "grafana",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="limited" if limited else "valid",
        bind_host="127.0.0.1",
    )


def _run(
    peer: Fixture, pair: tuple[str, str] | None, headers: list[tuple[str, str]], *, token: str | None = None
) -> dict[str, Any]:
    opts = module_options("grafana", "credentials", f"http://127.0.0.1:{peer.port}", 0.5, auth_case="valid")
    if pair is None:
        for option in ["-u", "-p"]:
            i = opts.index(option)
            del opts[i : i + 2]
    else:
        opts[opts.index("-u") + 1], opts[opts.index("-p") + 1] = pair
    if token is not None:
        opts += ["--apitoken", token]
    args = parse_args(opts + ["--show-datasources", "--workers", "1", "--format", "json"])
    runner = AuditCommandRunner(args=args, spec=stage.build_grafana_spec(args), emit_line=lambda _: None)
    try:
        with custom_http_headers(headers):
            result = runner.run_plan(stage.build_grafana_plan(args))
        assert result.detected_count == 1 and len(result.records) == 1
        return result.records[0]
    finally:
        runner._close_all_lifecycle_states()


@pytest.mark.parametrize("header_valid", [False, True])
def test_grafana_replaced_pair_keeps_actual_read_and_not_candidate_verdict(header_valid: bool) -> None:
    peer = _peer()
    good = profile_pair("grafana", "credentials", "valid")
    bad = (good[0], "wrong-input!")
    try:
        r = _run(peer, bad if header_valid else good, [("Authorization", _basic(good if header_valid else bad))])
        assert r["provided_credentials_ok"] is None and r["auth_required"] is None
        assert r["http_auth_context"]["source"] == "custom_headers"
        assert r["datasource_source"] == "custom_headers"
        assert r["datasource_count"] is not None if header_valid else r["datasource_count"] is None
        assert not r.get("effective_username") and not r.get("default_credentials")
        assert all(a.get("ok") is None for a in r["auth_attempts"])
        assert r["auth_error_detail"]
    finally:
        peer.close()


@pytest.mark.parametrize("header_valid", [False, True])
def test_grafana_matching_basic_header_does_not_create_anonymous_control(header_valid: bool) -> None:
    peer = _peer()
    pair = profile_pair("grafana", "credentials", "valid")
    if not header_valid:
        pair = (pair[0], "wrong-input!")
    try:
        r = _run(peer, pair, [("Authorization", _basic(pair))])
        assert r["provided_credentials_ok"] is None and r["auth_required"] is None
        assert r["datasource_source"] == "custom_headers"
    finally:
        peer.close()


@pytest.mark.parametrize("valid", [False, True])
def test_grafana_header_only_read_is_not_anonymous(valid: bool) -> None:
    peer = _peer()
    pair = profile_pair("grafana", "credentials", "valid")
    if not valid:
        pair = (pair[0], "wrong-input!")
    try:
        r = _run(peer, None, [("Authorization", _basic(pair))])
        assert r["auth_required"] is None and r.get("provided_credentials_ok") is not True
        assert r["datasource_source"] == "custom_headers"
        assert r["datasource_count"] is not None if valid else r["datasource_count"] is None
    finally:
        peer.close()


def test_grafana_fixed_basic_cannot_reject_different_bearer_input() -> None:
    peer = _peer()
    bad = profile_pair("grafana", "credentials", "invalid")
    try:
        r = _run(peer, None, [("Authorization", _basic(bad))], token="different-supplied-token")
        assert r["provided_credentials_ok"] is None and r["auth_required"] is None
        assert all(a.get("ok") is None for a in r["auth_attempts"])
    finally:
        peer.close()


def test_grafana_additional_cookie_preserves_basic_actor_for_data() -> None:
    peer = _peer()
    pair = profile_pair("grafana", "credentials", "valid")
    try:
        r = _run(peer, pair, [("Cookie", "qa-session=synthetic")])
        assert r["provided_credentials_ok"] is None
        assert isinstance(r["datasources"], list) and r["datasource_count"] > 0
        assert r["datasource_source"] == "custom_headers"
    finally:
        peer.close()


def test_grafana_neutral_header_keeps_independent_pair_verdict() -> None:
    peer = _peer()
    pair = profile_pair("grafana", "credentials", "valid")
    try:
        r = _run(peer, pair, [("X-QA-Route", "same")])
        assert r["provided_credentials_ok"] is True and r["auth_required"] is True
    finally:
        peer.close()


def test_grafana_operator_header_unknown_does_not_get_generic_api_unavailable_text() -> None:
    record = {
        "host": "qa.invalid",
        "port": 3000,
        "http_auth_context": {"source": "custom_headers"},
        "auth_attempts": [{"username": "reader", "password": "wrong!", "ok": None, "source": "provided"}],
    }
    lines = actions._format_auth_attempt_detail_records(record, "txt")
    assert len(lines) == 1 and "[*] reader:wrong!" in lines[0]
    assert "(unverified: custom HTTP authentication headers)" in lines[0]


def test_grafana_close_releases_selected_identity_and_attempt_secrets() -> None:
    state = actions.GrafanaLifecycleState(
        auth_header="Basic private",
        auth_attempts=[{"username": "reader", "password": "secret!"}],
        effective_password="secret!",
        effective_username="reader",
        credentials_source="provided",
        deep_record={"secret": "data"},
        prefetched_data={"secret": "data"},
    )
    state.close()
    assert state.auth_header is None and state.effective_password is None and state.effective_username is None
    assert state.auth_attempts == [] and state.deep_record is None and state.prefetched_data is None


def test_grafana_data_cache_cannot_replay_a_different_selected_header_actor(monkeypatch: Any) -> None:
    from types import SimpleNamespace

    from redposture_core.stage_runtime import AuditCredentialRun

    state = actions.GrafanaLifecycleState(host="qa.invalid", port=3000, scheme="http")
    seen: list[str | None] = []

    def fetch(*args: Any, auth_header: str | None = None, **kwargs: Any):
        seen.append(auth_header)
        return (
            [
                {
                    "name": "first" if auth_header == actions._auth_header("first", "first-pass") else "second",
                    "type": "prometheus",
                    "url": "http://metrics.invalid",
                    "access": "proxy",
                }
            ],
            None,
            200,
        )

    monkeypatch.setattr(actions, "_fetch_datasources", fetch)
    args = SimpleNamespace(timeout=1, discover=False)
    first = SimpleNamespace(
        host="qa.invalid",
        port=3000,
        lifecycle_state=state,
        args=args,
        credential=AuditCredentialRun("first", "first-pass"),
    )
    second = SimpleNamespace(
        host="qa.invalid",
        port=3000,
        lifecycle_state=state,
        args=args,
        credential=AuditCredentialRun("second", "second-pass"),
    )
    options = {"show_datasources": True, "check_urls": []}
    try:
        with custom_http_headers([("Cookie", "qa-session=synthetic")]):
            a = actions.collect_grafana_data(first, {"is_grafana": True, "auth_required": None}, options)
            b = actions.collect_grafana_data(second, {"is_grafana": True, "auth_required": None}, options)
        assert a["datasources"][0]["name"] == "first" and b["datasources"][0]["name"] == "second"
        assert seen == [actions._auth_header("first", "first-pass"), actions._auth_header("second", "second-pass")]
    finally:
        state.close()


@pytest.mark.parametrize("reverse", [False, True])
def test_grafana_fixed_header_reads_do_not_cross_target_permissions(reverse: bool) -> None:
    peers = [_peer(), _peer(True)]
    allowed, denied = peers[0].port, peers[1].port
    pair = profile_pair("grafana", "credentials", "valid")
    opts = module_options(
        "grafana",
        "credentials",
        ",".join(f"http://127.0.0.1:{p.port}" for p in (peers[::-1] if reverse else peers)),
        0.5,
        auth_case="invalid",
    )
    args = parse_args(opts + ["--show-datasources", "--workers", "2", "--format", "json"])
    runner = AuditCommandRunner(args=args, spec=stage.build_grafana_spec(args), emit_line=lambda _: None)
    try:
        with custom_http_headers([("Authorization", _basic(pair))]):
            result = runner.run_plan(stage.build_grafana_plan(args))
        rows = {r["port"]: r for r in result.records}
        assert len(rows) == 2 and rows[allowed]["datasource_count"] > 0 and rows[denied]["datasource_count"] is None
        assert all(r["provided_credentials_ok"] is None and r["auth_required"] is None for r in rows.values())
    finally:
        runner._close_all_lifecycle_states()
        for p in peers:
            p.close()


def test_grafana_each_unverified_pair_keeps_its_own_actual_datasource_read() -> None:
    from dataclasses import replace

    from redposture_core.stage_runtime import AuditCredentialRun

    peer = _peer()
    pair = profile_pair("grafana", "credentials", "valid")
    args = parse_args(
        module_options("grafana", "credentials", f"http://127.0.0.1:{peer.port}", 0.5, auth_case="valid")
        + ["--show-datasources", "--workers", "1", "--format", "json"]
    )
    plan = replace(
        stage.build_grafana_plan(args),
        credential_runs=(
            AuditCredentialRun(*pair, source="file"),
            AuditCredentialRun(pair[0], "wrong-input!", source="file"),
        ),
    )
    spec = replace(
        stage.build_grafana_spec(args), continue_after_credential_error=True, continue_after_credential_success=True
    )
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _: None)
    try:
        with custom_http_headers([("Cookie", "qa-session=synthetic")]):
            result = runner.run_plan(plan)
        attempts = result.records[0]["auth_attempts"]
        assert len(attempts) == 2 and all(a["ok"] is None for a in attempts)
        assert attempts[0]["request_capabilities"]["datasource_count"] > 0
        assert attempts[1]["request_capabilities"]["datasource_count"] is None
        assert result.records[0]["datasource_count"] is None
    finally:
        runner._close_all_lifecycle_states()
        peer.close()


def test_grafana_completed_header_read_is_reused_without_a_late_fault(monkeypatch: Any) -> None:
    from types import SimpleNamespace

    from redposture_core.stage_runtime import AuditCredentialRun

    state = actions.GrafanaLifecycleState(host="qa.invalid", port=3000, scheme="http")
    monkeypatch.setattr(actions, "_verify_credentials", lambda *args: (None, "custom HTTP authentication headers"))
    calls: list[str | None] = []

    def fetch(*args: Any, auth_header: str | None = None, **kwargs: Any):
        calls.append(auth_header)
        if len(calls) > 1:
            raise OSError("late read fault should not erase completed response")
        return (
            [{"name": "completed", "type": "prometheus", "url": "http://metrics.invalid", "access": "proxy"}],
            None,
            200,
        )

    monkeypatch.setattr(actions, "_fetch_datasources", fetch)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=3000,
        lifecycle_state=state,
        args=SimpleNamespace(timeout=1, defcreds=False, enum_cve=False, discover=False),
        credential=AuditCredentialRun("reader", "correct"),
    )
    options = {"show_datasources": True, "check_urls": []}
    try:
        with custom_http_headers([("Cookie", "qa-session=synthetic")]):
            authenticated = actions.authenticate_grafana(ctx, {"is_grafana": True, "auth_required": None}, options)
            result = actions.collect_grafana_data(ctx, authenticated, options)
        assert len(calls) == 1 and result["datasource_count"] == 1 and result["datasources"][0]["name"] == "completed"
        assert result["provided_credentials_ok"] is None
    finally:
        state.close()


def test_grafana_password_only_selected_actor_preserves_implicit_admin() -> None:
    from types import SimpleNamespace

    ctx = SimpleNamespace(credential=SimpleNamespace(username=None, password="correct", token=None))
    assert actions._grafana_selected_request_header(ctx) == actions._auth_header("admin", "correct")


def test_grafana_canonical_auth_proxy_header_is_not_anonymous_or_pair_proof() -> None:
    class ProxyPeer(Peer):
        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            if headers.get(b"x-webauth-user"):
                headers = {
                    **headers,
                    b"authorization": _basic(profile_pair("grafana", "credentials", "valid")).encode(),
                }
            return super()._http_reply(method, path, headers, body, host)

    peer = ProxyPeer(
        "grafana",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        record = _run(peer, ("different-input", "wrong-input!"), [("X-WEBAUTH-USER", "fixed-actor")])
        assert record["provided_credentials_ok"] is None and record["auth_required"] is None
        assert record["http_auth_context"]["custom_header_names"] == ["x-webauth-user"]
        assert record["datasource_count"] > 0 and record["datasource_source"] == "custom_headers"
        assert all(a["ok"] is None for a in record["auth_attempts"])
    finally:
        peer.close()


def test_grafana_custom_header_unverified_palette_and_no_color(capsys: pytest.CaptureFixture[str]) -> None:
    from redposture_core.console import Console

    class Painter:
        def __init__(self):
            self.lines: list[str] = []

        def _paint(self, text: str, color: str, *args: Any) -> str:
            return f"<{color}>{text}</{color}>"

        def plain(self, line: str) -> None:
            self.lines.append(line)

    record = {
        "host": "qa.invalid",
        "port": 3000,
        "http_auth_context": {"source": "custom_headers"},
        "auth_attempts": [{"username": "reader", "password": "wrong!", "ok": None, "source": "provided"}],
    }
    line = actions._format_auth_attempt_detail_records(record, "txt")[0]
    painter = Painter()
    assert actions._render_colored_grafana_line(painter, line)
    assert any("<orange>unverified: custom HTTP authentication headers" in x for x in painter.lines)
    assert actions._render_colored_grafana_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    assert actions._format_auth_attempt_detail_records(record, "json") == []


def test_grafana_same_header_actor_new_denial_invalidates_old_data_cache(monkeypatch: Any) -> None:
    from types import SimpleNamespace

    from redposture_core.stage_runtime import AuditCredentialRun

    state = actions.GrafanaLifecycleState(host="qa.invalid", port=3000, scheme="http")
    monkeypatch.setattr(actions, "_verify_credentials", lambda *args: (None, "custom HTTP authentication headers"))
    reads = []

    def fetch(*args: Any, **kwargs: Any):
        reads.append(1)
        return (
            ([{"name": "previously-readable", "type": "prometheus"}], None, 200)
            if len(reads) == 1
            else (None, "access revoked", 403)
        )

    monkeypatch.setattr(actions, "_fetch_datasources", fetch)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=3000,
        lifecycle_state=state,
        args=SimpleNamespace(timeout=1, defcreds=False, enum_cve=False, discover=False),
        credential=AuditCredentialRun("reader", "correct"),
    )
    options = {"show_datasources": True, "check_urls": []}
    try:
        with custom_http_headers([("Cookie", "qa-session=synthetic")]):
            first_auth = actions.authenticate_grafana(ctx, {"is_grafana": True, "auth_required": None}, options)
            first = actions.collect_grafana_data(ctx, first_auth, options)
            next_auth = actions.authenticate_grafana(ctx, {"is_grafana": True, "auth_required": None}, options)
            second = actions.collect_grafana_data(ctx, next_auth, options)
        assert first["datasource_count"] == 1
        assert second["datasource_count"] is None and second["datasources"] is None
        assert second["request_capabilities"]["datasource_http_status"] == 403
        assert len(reads) == 2
    finally:
        state.close()
