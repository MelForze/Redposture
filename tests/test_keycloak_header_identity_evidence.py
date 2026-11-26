"""Keycloak request actor, identity proof and resource scopes are independent."""

from __future__ import annotations

import base64
import ipaddress
import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.http_headers import custom_http_headers
from redposture_core.modules.keycloak import actions, stage
from redposture_core.stage_runtime import AuditCommandRunner
from scripts.performance_contracts import accepted_claim
from scripts.performance_http_fixtures import profile_token, response
from scripts.profile_module_performance import BASE_IP, Fixture


def _peer(limited: bool = False) -> Fixture:
    return Fixture(
        "keycloak",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="limited" if limited else "valid",
        bind_host="127.0.0.1",
    )


def _run(peers: list[Fixture], valid: bool, *, candidate: bool = True, matching: bool = False) -> list[dict[str, Any]]:
    opts = [
        "keycloak",
        "-t",
        ",".join(f"http://127.0.0.1:{p.port}" for p in peers),
        "--show-realms",
        "--show-clients",
        "1",
        "--realm",
        "master",
        "--timeout",
        "1",
        "--workers",
        "2",
    ]
    if candidate:
        opts += ["--token", profile_token("keycloak", "valid" if valid == matching else "invalid")]
    args = parse_args(opts)
    runner = AuditCommandRunner(args=args, spec=stage.build_keycloak_spec(args), emit_line=lambda _: None)
    try:
        with custom_http_headers(
            [("Authorization", "Bearer " + profile_token("keycloak", "valid" if valid else "invalid"))]
        ):
            result = runner.run_plan(stage.build_keycloak_plan(args))
        assert result.detected_count == len(peers) == len(result.records)
        return list(result.records)
    finally:
        runner._close_all_lifecycle_states()


@pytest.mark.parametrize("valid", [False, True])
def test_keycloak_replaced_candidate_is_not_fixed_header_identity(valid: bool) -> None:
    peer = _peer()
    try:
        record = _run([peer], valid)[0]
        assert record["auth_required"] is None
        assert record["provided_credentials_ok"] is None and not accepted_claim(record)
        assert record.get("token_subject") is None
        assert record["http_auth_context"]["source"] == "custom_headers"
        assert record["inventory_source"] == "custom_headers"
        assert "custom HTTP authentication headers" in record["credential_verification_reason"]
        if valid:
            assert record["visible_realms"] and record["visible_clients"]
    finally:
        peer.close()


@pytest.mark.parametrize("valid", [False, True])
def test_keycloak_header_only_is_not_anonymous_or_a_candidate(valid: bool) -> None:
    peer = _peer()
    try:
        record = _run([peer], valid, candidate=False)[0]
        assert record["auth_required"] is None and record.get("provided_credentials_ok") is None
        assert record["inventory_source"] == "custom_headers"
        if valid:
            assert record["visible_realms"] and record["visible_clients"]
    finally:
        peer.close()


@pytest.mark.parametrize("valid", [False, True])
def test_keycloak_matching_fixed_header_cannot_create_anonymous_control(valid: bool) -> None:
    peer = _peer()
    try:
        record = _run([peer], valid, matching=True)[0]
        assert record["auth_required"] is None
        assert record["provided_credentials_ok"] is (None if valid else False)
        if valid:
            assert record["request_subject"] == "profile-subject" and record.get("token_subject") is None
    finally:
        peer.close()


@pytest.mark.parametrize("reverse", [False, True])
def test_keycloak_header_data_is_isolated_between_different_target_acls(reverse: bool) -> None:
    peers = [_peer(), _peer(True)]
    allowed, denied = peers[0].port, peers[1].port
    try:
        if reverse:
            peers.reverse()
        rows = {r["port"]: r for r in _run(peers, True)}
        assert rows[allowed]["visible_realms"] and rows[allowed]["visible_clients"]
        assert rows[denied].get("visible_realms") is None and rows[denied].get("visible_clients") is None
        assert rows[denied]["realms_access"] == "denied"
        assert all(r["provided_credentials_ok"] is None for r in rows.values())
    finally:
        for p in peers:
            p.close()


@pytest.mark.parametrize("status", [401, 403, 503])
def test_keycloak_public_userinfo_is_not_candidate_proof(monkeypatch: Any, status: int) -> None:
    monkeypatch.setattr(actions, "_client", lambda _: object())

    def get(client: Any, url: str, token: Any = None) -> HttpResponse:
        return (
            HttpResponse(200, b'{"sub":"public-same-subject"}', {})
            if url.endswith("/userinfo")
            else HttpResponse(status, b'{"error":"unavailable"}', {})
        )

    monkeypatch.setattr(actions, "_get", get)
    ctx = SimpleNamespace(args=SimpleNamespace(_keycloak_token=None), credential=SimpleNamespace(token="arbitrary"))
    result = actions.auth_record(ctx, {"api_endpoint": "http://qa", "detected_realm": "master", "auth_required": True})
    assert result["provided_credentials_ok"] is None
    assert result.get("token_subject") is None and result["request_subject"] == "public-same-subject"


def test_keycloak_public_realm_list_is_not_protected_by_a_different_endpoint(monkeypatch: Any) -> None:
    monkeypatch.setattr(actions, "_client", lambda _: object())

    def get(client: Any, url: str, token: Any = None) -> HttpResponse:
        return (
            HttpResponse(200, b'[{"realm":"public"}]', {})
            if url.endswith("/admin/realms")
            else HttpResponse(403, b'{"error":"denied"}', {})
        )

    monkeypatch.setattr(actions, "_get", get)
    ctx = SimpleNamespace(args=SimpleNamespace(_keycloak_token=None), credential=SimpleNamespace(token="arbitrary"))
    result = actions.auth_record(ctx, {"api_endpoint": "http://qa", "detected_realm": "master", "auth_required": True})
    assert result["provided_credentials_ok"] is None


@pytest.mark.parametrize("error", [None, "proxy read failed with complete detail"])
def test_keycloak_three_generic_401_responses_are_not_a_token_rejection(monkeypatch: Any, error: Any) -> None:
    monkeypatch.setattr(actions, "_client", lambda _: object())
    monkeypatch.setattr(actions, "_get", lambda *a, **k: HttpResponse(401, b'{"error":"gateway"}', {}, error=error))
    ctx = SimpleNamespace(args=SimpleNamespace(_keycloak_token=None), credential=SimpleNamespace(token="candidate"))
    result = actions.auth_record(ctx, {"api_endpoint": "http://qa", "detected_realm": "master", "auth_required": True})
    assert result["provided_credentials_ok"] is None and result["credential_state"] == "unknown"
    assert "401" in result["credential_verification_reason"]
    if error:
        assert error in result["credential_verification_reason"]


def test_keycloak_native_invalid_token_challenge_is_candidate_specific(monkeypatch: Any) -> None:
    monkeypatch.setattr(actions, "_client", lambda _: object())
    monkeypatch.setattr(
        actions,
        "_get",
        lambda *a, **k: HttpResponse(401, b"", {"WWW-Authenticate": 'Bearer realm="master", error="invalid_token"'}),
    )
    ctx = SimpleNamespace(args=SimpleNamespace(_keycloak_token=None), credential=SimpleNamespace(token="candidate"))
    prior = {"api_endpoint": "http://qa", "detected_realm": "master", "auth_required": True}
    assert actions.auth_record(ctx, prior)["provided_credentials_ok"] is False
    with custom_http_headers([("Authorization", "Bearer another")]):
        result = actions.auth_record(ctx, prior)
    assert result["provided_credentials_ok"] is None


def test_keycloak_selected_credential_wins_over_prepared_argument(monkeypatch: Any) -> None:
    seen = []
    monkeypatch.setattr(actions, "_client", lambda _: object())

    def get(client: Any, url: str, token: Any = None) -> HttpResponse:
        seen.append(token)
        if token is None:
            return HttpResponse(401, b"", {"WWW-Authenticate": 'Bearer realm="master"'})
        if url.endswith("/userinfo"):
            return HttpResponse(200, b'{"sub":"selected"}', {})
        return HttpResponse(403, b"{}", {})

    monkeypatch.setattr(actions, "_get", get)
    ctx = SimpleNamespace(args=SimpleNamespace(_keycloak_token="other"), credential=SimpleNamespace(token="selected"))
    result = actions.auth_record(ctx, {"api_endpoint": "http://qa", "detected_realm": "master", "auth_required": True})
    assert result["provided_credentials_ok"] is True and result["token_subject"] == "selected"
    assert "selected" in seen and "other" not in seen


def test_keycloak_wrong_realm_hint_is_not_rejected_as_an_invalid_token(monkeypatch: Any) -> None:
    hint = base64.urlsafe_b64encode(json.dumps({"iss": "http://qa/realms/other"}).encode()).decode().rstrip("=")
    token = "e30." + hint + ".signature-is-not-a-proof"
    monkeypatch.setattr(actions, "_client", lambda _: object())
    monkeypatch.setattr(
        actions,
        "_get",
        lambda *a, **k: HttpResponse(401, b"", {"WWW-Authenticate": 'Bearer realm="master", error="invalid_token"'}),
    )
    ctx = SimpleNamespace(args=SimpleNamespace(_keycloak_token=None), credential=SimpleNamespace(token=token))
    result = actions.auth_record(ctx, {"api_endpoint": "http://qa", "detected_realm": "master", "auth_required": True})
    assert result["provided_credentials_ok"] is None
    assert "realm" in result["credential_verification_reason"]


def test_keycloak_late_catalogue_fault_keeps_completed_same_actor_observation() -> None:
    class LatePeer(Fixture):
        realm_reads = 0

        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            if path == "/admin/realms":
                self.realm_reads += 1
                if self.realm_reads > 1:
                    return response(503, {"error": "full late catalogue detail " + "x" * 240})
            return super()._http_reply(method, path, headers, body, host)

    peer = LatePeer(
        "keycloak",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        record = _run([peer], True)[0]
        assert record["provided_credentials_ok"] is None
        assert record["visible_realms"]
        assert record["realms_partial"] is True and record["realms_latest_access"] == "unknown"
        assert "full late catalogue detail" + " " + "x" * 240 in record["realms_error"]
        assert record["realms_observation_phase"] == "auth"
    finally:
        peer.close()


def test_keycloak_snapshot_does_not_cross_effective_credential_and_is_cleared(monkeypatch: Any) -> None:
    state = actions.KeycloakLifecycleState(None)
    ctx = SimpleNamespace(
        lifecycle_state=state,
        args=SimpleNamespace(_keycloak_token="prepared"),
        credential=SimpleNamespace(token="first"),
    )
    actions._remember_realms(ctx, "http://qa", "first", ["private"])
    assert actions._previous_realms(ctx, "http://qa", "first") == ["private"]
    assert actions._previous_realms(ctx, "http://qa", "other") is None
    with custom_http_headers([("Authorization", "Bearer fixed")]):
        assert actions._previous_realms(ctx, "http://qa", "first") is None
    assert "first" not in repr(state)
    state.close()
    assert not state.observations


@pytest.mark.parametrize(
    "resource,bad",
    [("realms", [{}]), ("realms", [{"realm": True}]), ("clients", [{}]), ("clients", [{"clientId": True}])],
)
def test_keycloak_malformed_catalogue_is_not_a_confirmed_empty_list(monkeypatch: Any, resource: str, bad: Any) -> None:
    monkeypatch.setattr(actions, "_client", lambda _: object())
    monkeypatch.setattr(actions, "_get", lambda *a, **k: HttpResponse(200, json.dumps(bad).encode(), {}))
    args = SimpleNamespace(
        enum_realms=False,
        show_realms=resource == "realms",
        show_clients=resource == "clients",
        realm=["master"],
        _keycloak_token="candidate",
    )
    ctx = SimpleNamespace(args=args, target=SimpleNamespace(path=""))
    record = actions.data_record(ctx, {"api_endpoint": "http://qa", "provided_credentials_ok": True})
    assert record.get("visible_" + resource) is None
    access = record[resource + "_access"]
    assert access == "unknown" if resource == "realms" else access["master"] == "unknown"


def test_keycloak_header_discover_reads_actual_data_without_claiming_candidate(monkeypatch: Any) -> None:
    from redposture_core.modules.keycloak import discover
    from tests.test_keycloak_discover import context as context_fixture

    # Build the established route fixture without starting a product stand.
    ctx = context_fixture.__wrapped__()
    ctx.credential.token = "replaced"
    with custom_http_headers([("Authorization", "Bearer fixed")]):
        report = discover.discover(
            ctx,
            {
                "status": "detected",
                "provided_credentials_ok": None,
                "http_auth_context": {"source": "custom_headers"},
                "api_endpoint": "http://qa.invalid",
                "detected_realm": "qa",
            },
        )
    assert report["status"] == "complete"
    assert "inactive-client!42" in {str(f["value"]) for f in report["findings"]}


def test_keycloak_unverified_header_and_partial_inventory_palette(capsys: pytest.CaptureFixture[str]) -> None:
    from redposture_core.console import Console
    from redposture_core.modules.keycloak import render

    record = {
        "host": "localhost",
        "port": 8080,
        "is_keycloak": True,
        "status": "detected",
        "auth_required": None,
        "provided_credentials_ok": None,
        "credential_state": "unknown",
        "credential_verification_reason": "full reason " + "x" * 240,
        "http_auth_context": {"source": "custom_headers"},
        "visible_realms": ["master"],
        "realms_partial": True,
        "visible_clients": ["master/client"],
        "clients_partial": True,
        "clients_errors": {"master": "complete upstream failure"},
        "realms_error": "full catalogue failure",
    }
    summary = render._format_record(record, "txt")
    assert "[*] Bearer token unverified (reason:custom HTTP authentication headers)" in summary
    lines = render._format_inventory_records(record, "txt")
    assert any("realms:1+" in line for line in lines) and any("clients:1+" in line for line in lines)
    assert any("Realms coverage:partial" in line for line in lines)
    assert render._render_colored_keycloak_line(Console(no_color=False), summary)
    assert "\x1b[1;38;5;208m" in capsys.readouterr().out
    for line in [summary, *lines]:
        assert render._render_colored_keycloak_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out + json.dumps(record)
    assert record["credential_verification_reason"].endswith("x" * 240)


def test_keycloak_header_invalid_discover_does_not_turn_unavailable_into_complete(monkeypatch: Any) -> None:
    from redposture_core.modules.keycloak import discover
    from tests.test_keycloak_discover import context as context_fixture

    ctx = context_fixture.__wrapped__()
    from tests.test_docker_discover import Pool

    Pool.routes = {path: (403, {"error": "Forbidden"}) for path in Pool.routes}
    with custom_http_headers([("Authorization", "Bearer invalid")]):
        report = discover.discover(
            ctx,
            {
                "status": "detected",
                "provided_credentials_ok": None,
                "http_auth_context": {"source": "custom_headers"},
                "api_endpoint": "http://qa.invalid",
                "detected_realm": "qa",
            },
        )
    assert report["status"] in {"partial", "unavailable"} and not report["findings"]


def test_keycloak_userinfo_rejection_cannot_erase_actual_admin_read(monkeypatch: Any) -> None:
    monkeypatch.setattr(actions, "_client", lambda _: object())

    def get(client: Any, url: str, token: Any = None) -> HttpResponse:
        if url.endswith("/admin/serverinfo"):
            return HttpResponse(200, b'{"systemInfo":{"version":"26.6.3"}}', {})
        if url.endswith("/admin/realms"):
            return HttpResponse(200, b'[{"realm":"master"}]', {})
        return HttpResponse(
            401,
            b"",
            {
                "WWW-Authenticate": 'Bearer realm="master", error="invalid_token", error_description="Temporary administrator cannot use userinfo"'
            },
        )

    monkeypatch.setattr(actions, "_get", get)
    ctx = SimpleNamespace(args=SimpleNamespace(_keycloak_token=None), credential=SimpleNamespace(token="candidate"))
    with custom_http_headers([("Authorization", "Bearer candidate")]):
        result = actions.auth_record(
            ctx, {"api_endpoint": "http://qa", "auth_required": None, "detected_realm": "master"}
        )
    assert result["provided_credentials_ok"] is None and result["credential_state"] == "unknown"
    assert result["request_scopes"]["serverinfo"]["access"] is True
    assert "Temporary administrator" in result["credential_verification_reason"]
