"""Native token verdict needs candidate-specific positive and negative API proof."""

from __future__ import annotations

import json
from typing import Any

import pytest

from redposture_core.modules.grafana import actions

USER = {"id": 7, "login": "service-reader", "orgId": 1, "email": "service@example.invalid"}
PUBLIC = {"id": 8, "login": "public", "orgId": 1, "email": "public@example.invalid"}
NATIVE = {"extra": None, "message": "Invalid API key", "messageId": "api-key.invalid", "statusCode": 401, "traceID": ""}


@pytest.fixture(autouse=True)
def isolated_state():
    prior = vars(actions._THREAD_LOCAL_HTTP).copy()
    vars(actions._THREAD_LOCAL_HTTP).clear()
    actions._THREAD_LOCAL_HTTP.credential_result = {}
    try:
        yield
    finally:
        vars(actions._THREAD_LOCAL_HTTP).clear()
        vars(actions._THREAD_LOCAL_HTTP).update(prior)


@pytest.mark.parametrize("primary", ["user", "datasources"])
def test_grafana_primary_api_cannot_accept_any_bearer(monkeypatch: Any, primary: str) -> None:
    calls = []

    def request(_host: str, _port: int, path: str, _timeout: float, *, headers: Any = None, **kwargs: Any):
        auth = (headers or {}).get("Authorization")
        calls.append((path, auth))
        if path == "/api/user" and primary == "datasources":
            return 401, json.dumps({"message": "Unauthorized"}), {}
        if path in {"/api/user", "/api/datasources"}:
            if not auth:
                return 401, json.dumps({"message": "Unauthorized"}), {}
            return (
                200,
                json.dumps(USER if path == "/api/user" else [{"name": "public-for-any-bearer", "type": "prometheus"}]),
                {},
            )
        return 404, "{}", {}

    monkeypatch.setattr(actions, "_http_request", request)
    verdict, reason = actions._verify_apitoken("qa", 3000, 1, "candidate")
    assert verdict is None and reason and "token-specific" in reason
    assert any(auth and auth != "Bearer candidate" for _, auth in calls)


@pytest.mark.parametrize("primary", ["user", "datasources"])
def test_grafana_primary_protected_token_keeps_positive_proof(monkeypatch: Any, primary: str) -> None:
    def request(_host: str, _port: int, path: str, _timeout: float, *, headers: Any = None, **kwargs: Any):
        if path == "/api/user" and primary == "datasources":
            return 401, json.dumps({"message": "Unauthorized"}), {}
        if path in {"/api/user", "/api/datasources"}:
            if (headers or {}).get("Authorization") != "Bearer candidate":
                return 401, json.dumps(NATIVE), {}
            return 200, json.dumps(USER if path == "/api/user" else []), {}
        return 404, "{}", {}

    monkeypatch.setattr(actions, "_http_request", request)
    assert actions._verify_apitoken("qa", 3000, 1, "candidate")[0] is True


@pytest.mark.parametrize(
    "body",
    [
        "",
        "<html>proxy authorization denied</html>",
        "{}",
        '{"message":"Unauthorized"}',
        '{"messageId":"api-key.invalid","statusCode":true,"message":"Invalid API key"}',
    ],
)
def test_grafana_generic_double_401_is_not_native_token_rejection(monkeypatch: Any, body: str) -> None:
    monkeypatch.setattr(actions, "_http_request", lambda *args, **kwargs: (401, body, {}))
    verdict, reason = actions._verify_apitoken("qa", 3000, 1, "candidate")
    assert verdict is None and reason and "native" in reason
    assert body in reason


def test_grafana_native_typed_double_rejection_rejects_owned_token(monkeypatch: Any) -> None:
    monkeypatch.setattr(
        actions,
        "_http_request",
        lambda *args, **kwargs: (401, json.dumps(NATIVE), {"Content-Type": "application/json"}),
    )
    assert actions._verify_apitoken("qa", 3000, 1, "candidate")[0] is False


@pytest.mark.parametrize("public_invalid", [False, True])
def test_grafana_different_public_user_does_not_erase_specific_token_identity(
    monkeypatch: Any, public_invalid: bool
) -> None:
    def request(_host: str, _port: int, path: str, _timeout: float, *, headers: Any = None, **kwargs: Any):
        if path != "/api/user":
            return 404, "{}", {}
        auth = (headers or {}).get("Authorization")
        if auth == "Bearer candidate":
            return 200, json.dumps(USER), {}
        if not auth or public_invalid:
            return 200, json.dumps(PUBLIC), {}
        return 401, json.dumps(NATIVE), {}

    monkeypatch.setattr(actions, "_http_request", request)
    assert actions._verify_apitoken("qa", 3000, 1, "candidate")[0] is True


def test_grafana_missing_primary_can_still_use_protected_alternative(monkeypatch: Any) -> None:
    def request(_host: str, _port: int, path: str, _timeout: float, *, headers: Any = None, **kwargs: Any):
        if path in {"/api/user", "/api/datasources"}:
            return 401, "<html>proxy deny legacy routes</html>", {}
        if path == "/api/user/preferences":
            if (headers or {}).get("Authorization") == "Bearer candidate":
                return 200, '{"theme":"dark","timezone":"utc"}', {}
            return 401, json.dumps(NATIVE), {}
        return 404, "{}", {}

    monkeypatch.setattr(actions, "_http_request", request)
    assert actions._verify_apitoken("qa", 3000, 1, "candidate")[0] is True


def test_grafana_primary_bad_token_control_fault_preserves_full_reason(monkeypatch: Any) -> None:
    detail = "gateway-control-fault-" * 40 + "FULL-TAIL"

    def request(_host: str, _port: int, path: str, _timeout: float, *, headers: Any = None, **kwargs: Any):
        if path != "/api/user":
            return 404, "{}", {}
        auth = (headers or {}).get("Authorization")
        if auth == "Bearer candidate":
            return 200, json.dumps(USER), {}
        if auth:
            return 503, detail, {}
        return 401, json.dumps(NATIVE), {}

    monkeypatch.setattr(actions, "_http_request", request)
    verdict, reason = actions._verify_apitoken("qa", 3000, 1, "candidate")
    assert verdict is None and reason and detail in reason


def test_grafana_unverified_native_token_keeps_actual_read_without_accepting_identity(monkeypatch: Any) -> None:
    from types import SimpleNamespace

    from redposture_core.stage_runtime import AuditCredentialRun

    state = actions.GrafanaLifecycleState(host="qa.invalid", port=3000, scheme="http")
    monkeypatch.setattr(actions, "_verify_apitoken", lambda *args: (None, "API accepts arbitrary Bearer"))
    seen = []

    def fetch(*args: Any, auth_header: Any = None, **kwargs: Any):
        seen.append(auth_header)
        return (
            [{"name": "actual-readable", "type": "prometheus", "url": "http://metrics.invalid", "access": "proxy"}],
            None,
            200,
        )

    monkeypatch.setattr(actions, "_fetch_datasources", fetch)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=3000,
        lifecycle_state=state,
        args=SimpleNamespace(timeout=1, defcreds=False, enum_cve=False, discover=False),
        credential=AuditCredentialRun(token="input-token", source="provided"),
    )
    options = {"show_datasources": True, "check_urls": []}
    try:
        authenticated = actions.authenticate_grafana(ctx, {"is_grafana": True, "auth_required": True}, options)
        record = actions.collect_grafana_data(ctx, authenticated, options)
        assert record["provided_credentials_ok"] is None and record.get("credentials_source") is None
        assert record["datasource_count"] == 1 and record["datasource_source"] == "supplied_token_unverified"
        assert record["request_capabilities"]["datasource_count"] == 1 and not record["credential_capabilities"]
        assert seen == ["Bearer input-token"]
    finally:
        state.close()


def test_grafana_unverified_native_token_never_inherits_previous_token_read(monkeypatch: Any) -> None:
    from types import SimpleNamespace

    from redposture_core.stage_runtime import AuditCredentialRun

    state = actions.GrafanaLifecycleState(host="qa.invalid", port=3000, scheme="http")
    monkeypatch.setattr(actions, "_verify_apitoken", lambda *args: (None, "unverified token"))

    def fetch(*args: Any, auth_header: Any = None, **kwargs: Any):
        if auth_header == "Bearer first":
            return [{"name": "first-only", "type": "prometheus"}], None, 200
        return None, "reader API denied", 403

    monkeypatch.setattr(actions, "_fetch_datasources", fetch)
    options = {"show_datasources": True, "check_urls": []}
    args = SimpleNamespace(timeout=1, defcreds=False, enum_cve=False, discover=False)
    try:
        rows = []
        for token in ["first", "second"]:
            ctx = SimpleNamespace(
                host="qa.invalid",
                port=3000,
                lifecycle_state=state,
                args=args,
                credential=AuditCredentialRun(token=token, source="provided"),
            )
            auth = actions.authenticate_grafana(ctx, {"is_grafana": True, "auth_required": True}, options)
            rows.append(actions.collect_grafana_data(ctx, auth, options))
        assert rows[0]["datasource_count"] == 1
        assert rows[1]["datasource_count"] is None and rows[1]["datasources"] is None
        assert all(row["provided_credentials_ok"] is None for row in rows)
    finally:
        state.close()


def test_grafana_unverified_native_token_read_gate_is_independent_of_identity() -> None:
    from redposture_core.audit_models import AuditRecord
    from redposture_core.cli_args import parse_args
    from redposture_core.modules.grafana.stage import build_grafana_spec

    args = parse_args(["grafana", "-t", "127.0.0.1:3000", "--apitoken", "input-token"])
    spec = build_grafana_spec(args)
    record = AuditRecord.from_mapping(
        {
            "host": "127.0.0.1",
            "port": 3000,
            "is_grafana": True,
            "status": "unknown_auth",
            "provided_credentials_ok": None,
            "datasource_source": "supplied_token_unverified",
            "request_capabilities": {"datasource_count": 1, "datasource_http_status": 200},
        },
        module="grafana",
    )
    assert spec.deep_gate is not None and spec.deep_gate(record)[0]


def test_grafana_unverified_token_text_does_not_claim_apis_are_unavailable() -> None:
    record = {
        "host": "qa.invalid",
        "port": 3000,
        "datasource_source": "supplied_token_unverified",
        "auth_attempts": [{"username": None, "password": None, "ok": None, "source": "provided"}],
    }
    lines = actions._format_auth_attempt_detail_records(record, "txt")
    assert len(lines) == 1 and "[*] API token" in lines[0]
    assert "(unverified: token not verified)" in lines[0]


def test_grafana_two_native_tokens_keep_input_and_each_read_observation(monkeypatch: Any) -> None:
    from types import SimpleNamespace

    from redposture_core.stage_runtime import AuditCredentialRun

    state = actions.GrafanaLifecycleState(host="qa.invalid", port=3000, scheme="http")
    monkeypatch.setattr(actions, "_verify_apitoken", lambda *args: (None, "API accepts arbitrary Bearer"))
    monkeypatch.setattr(
        actions,
        "_fetch_datasources",
        lambda *args, auth_header=None, **kwargs: (
            ([{"name": "first-only", "type": "prometheus"}], None, 200)
            if auth_header == "Bearer first"
            else (None, "denied", 403)
        ),
    )
    args = SimpleNamespace(timeout=1, defcreds=False, enum_cve=False, discover=False)
    options = {"show_datasources": True, "check_urls": []}
    try:
        for token in ["first", "second"]:
            ctx = SimpleNamespace(
                host="qa.invalid",
                port=3000,
                lifecycle_state=state,
                args=args,
                credential=AuditCredentialRun(token=token, source="provided"),
            )
            auth = actions.authenticate_grafana(ctx, {"is_grafana": True, "auth_required": True}, options)
            result = actions.collect_grafana_data(ctx, auth, options)
        attempts = result["auth_attempts"]
        assert len(attempts) == 2 and [a["token"] for a in attempts] == ["first", "second"]
        assert attempts[0]["request_capabilities"]["datasource_count"] == 1
        assert attempts[1]["request_capabilities"]["datasource_count"] is None
        assert all(a["ok"] is None for a in attempts)
    finally:
        state.close()


@pytest.mark.parametrize("status", ["skipped", "unknown_auth"])
def test_grafana_unmatched_runtime_token_is_not_converted_to_rejected(monkeypatch: Any, status: str) -> None:
    from types import SimpleNamespace

    from redposture_core.stage_runtime import AuditCredentialRun

    state = actions.GrafanaLifecycleState(host="qa.invalid", port=3000, scheme="http")
    monkeypatch.setattr(actions, "_fetch_datasources", lambda *args, **kwargs: (None, "read unavailable", 503))
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=3000,
        lifecycle_state=state,
        args=SimpleNamespace(timeout=1, discover=False),
        credential=AuditCredentialRun(source="anonymous"),
    )
    source = {
        "is_grafana": True,
        "status": "unknown_auth",
        "attempted_credentials": [
            {
                "username": None,
                "password": None,
                "token": "not-performed",
                "source": "provided",
                "status": status,
                "error": "cancelled-or-unavailable",
            }
        ],
    }
    try:
        result = actions.collect_grafana_data(ctx, source, {"show_datasources": False, "check_urls": []})
        assert result["auth_attempts"][0]["ok"] is None
        assert result["auth_attempts"][0]["token"] == "not-performed"
    finally:
        state.close()


@pytest.mark.parametrize(
    "credential,expected",
    [
        ({"username": None, "password": None, "token": "  native-token  "}, "Bearer native-token"),
        (
            {"username": "  reader  ", "password": " exact password ", "token": None},
            actions._auth_header("reader", " exact password "),
        ),
    ],
)
def test_grafana_data_actor_normalization_matches_authentication(credential: dict[str, Any], expected: str) -> None:
    from types import SimpleNamespace

    assert (
        actions._grafana_selected_request_header(SimpleNamespace(credential=SimpleNamespace(**credential))) == expected
    )


@pytest.mark.parametrize(
    "payload",
    [[None], [{}], [{"name": "looks-like-a-source"}], [{"name": "valid", "type": "prometheus"}, "broken-row"]],
)
def test_grafana_malformed_datasource_collection_is_not_token_proof_or_zero(monkeypatch: Any, payload: Any) -> None:
    def request(_host: str, _port: int, path: str, _timeout: float, *, headers: Any = None, **kwargs: Any):
        if path == "/api/user":
            return 401, '{"message":"Unauthorized"}', {}
        if path == "/api/datasources":
            return (
                (200, json.dumps(payload), {})
                if (headers or {}).get("Authorization") == "Bearer candidate"
                else (401, json.dumps(NATIVE), {})
            )
        return 404, "{}", {}

    monkeypatch.setattr(actions, "_http_request", request)
    verdict, reason = actions._verify_apitoken("qa", 3000, 1, "candidate")
    assert verdict is None and reason
    items, error, status = actions._fetch_datasources("qa", 3000, 1, auth_header="Bearer candidate")
    assert items is None and error and "invalid" in error and status == 200


@pytest.mark.parametrize("primary", ["user", "datasources"])
def test_grafana_any_bearer_cli_retains_read_and_full_saved_diagnostics(tmp_path: Any, primary: str) -> None:
    import ipaddress
    import subprocess
    import sys

    from scripts.performance_http_fixtures import profile_pair, response
    from scripts.profile_module_performance import BASE_IP, Fixture

    class Peer(Fixture):
        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            if path == "/api/health":
                return response(200, {"database": "ok", "version": "11.0.0", "commit": "qa-fixture"})
            if path == "/api/user" and primary == "datasources":
                return response(401, {"message": "Unauthorized"})
            if headers.get(b"authorization", b"").startswith(b"Bearer "):
                headers = {
                    **headers,
                    b"authorization": actions._auth_header(*profile_pair("grafana", "credentials", "valid")).encode(),
                }
            return super()._http_reply(method, path, headers, body, host)

    peer = Peer(
        "grafana",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        for fmt in ["json", "txt"]:
            output = tmp_path / ("result." + fmt)
            p = subprocess.run(
                [
                    sys.executable,
                    "redposture.py",
                    "grafana",
                    "-t",
                    f"http://127.0.0.1:{peer.port}",
                    "--apitoken",
                    "candidate",
                    "--show-datasources",
                    "--timeout",
                    "1",
                    "--workers",
                    "1",
                    "--retries",
                    "0",
                    "--format",
                    fmt,
                    "--no-color",
                    "--debug",
                    "-o",
                    str(output),
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            assert p.returncode == 0, p.stdout + p.stderr
            raw = output.read_text()
            assert "\x1b" not in raw + p.stdout + p.stderr
            if fmt == "json":
                row = json.loads(raw)
                row = row[0] if isinstance(row, list) else row
                assert row["provided_credentials_ok"] is None and row["auth_required"] is True
                assert row["datasource_count"] > 0 and row["datasource_source"] == "supplied_token_unverified"
                assert row["auth_attempts"][0]["token"] == "candidate"
                assert row["auth_error_detail"] and "token-specific" in row["auth_error_detail"]
            else:
                assert "[*] API token" in raw and "(unverified: token not verified)" in raw
                assert "Platform metrics" in raw
    finally:
        peer.close()


def test_grafana_native_expired_token_is_rejected_from_typed_api_evidence(monkeypatch: Any) -> None:
    body = json.dumps(
        {"extra": None, "message": "Expired API key", "messageId": "api-key.expired", "statusCode": 401, "traceID": ""}
    )
    monkeypatch.setattr(
        actions, "_http_request", lambda *args, **kwargs: (401, body, {"Content-Type": "application/json"})
    )
    assert actions._verify_apitoken("qa", 3000, 1, "expired-token")[0] is False


@pytest.mark.parametrize("status", [403, 503])
def test_grafana_datasource_error_is_scoped_and_full(monkeypatch: Any, status: int) -> None:
    body = "read-scope-detail-" * 30 + "FULL-TAIL"
    monkeypatch.setattr(actions, "_http_request", lambda *args, **kwargs: (status, body, {}))
    items, error, seen = actions._fetch_datasources("qa", 3000, 1, auth_header="Bearer valid-but-limited")
    assert items is None and seen == status and error and body in error
    assert "authentication required" not in error


@pytest.mark.parametrize("message_id", ["api-key.invalid", "api-key.expired"])
def test_grafana_owned_matching_bearer_keeps_specific_native_rejection(monkeypatch: Any, message_id: str) -> None:
    from redposture_core.http_headers import custom_http_headers

    body = json.dumps({"message": "Native token rejected", "messageId": message_id, "statusCode": 401})
    monkeypatch.setattr(
        actions, "_http_request", lambda *args, **kwargs: (401, body, {"Content-Type": "application/json"})
    )
    with custom_http_headers([("Authorization", "Bearer owned-token")]):
        assert actions._verify_apitoken("qa", 3000, 1, "owned-token")[0] is False
    with custom_http_headers([("Authorization", "Bearer owned-token"), ("Cookie", "session=other")]):
        assert actions._verify_apitoken("qa", 3000, 1, "owned-token")[0] is None
    with custom_http_headers([("Authorization", "Bearer different-token")]):
        assert actions._verify_apitoken("qa", 3000, 1, "owned-token")[0] is None


@pytest.mark.parametrize("content_type,expected", [("application/json", False), ("text/html", None), ("", None)])
def test_grafana_legacy_token_error_requires_exact_json_shape(
    monkeypatch: Any, content_type: str, expected: Any
) -> None:
    monkeypatch.setattr(
        actions,
        "_http_request",
        lambda *args, **kwargs: (401, '{"message":"Invalid API key"}', {"Content-Type": content_type}),
    )
    assert actions._verify_apitoken("qa", 3000, 1, "candidate")[0] is expected
