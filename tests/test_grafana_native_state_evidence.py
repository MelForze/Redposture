"""Incomplete HTTP responses and same-actor rejection invalidate no proof."""

from __future__ import annotations

import json
import urllib.error
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.grafana import actions
from redposture_core.stage_runtime import AuditCredentialRun


@pytest.fixture(autouse=True)
def isolated_transport():
    before = vars(actions._THREAD_LOCAL_HTTP).copy()
    vars(actions._THREAD_LOCAL_HTTP).clear()
    try:
        yield
    finally:
        vars(actions._THREAD_LOCAL_HTTP).clear()
        vars(actions._THREAD_LOCAL_HTTP).update(before)


@pytest.mark.parametrize("pooled", [False, True])
@pytest.mark.parametrize("status", [200, 401, 403])
@pytest.mark.parametrize("truncated", [False, True])
@pytest.mark.parametrize("path", ["/api/user", "/api/datasources"])
def test_http_reader_must_not_erase_incomplete_response_evidence(
    monkeypatch: Any, pooled: bool, status: int, truncated: bool, path: str
) -> None:
    debug: list[str] = []
    body = json.dumps({"message": "native reason " + "x" * 250}).encode()

    def reply(_self: Any, _method: str, url: str, **kwargs: Any) -> HttpResponse:
        return HttpResponse(status, body, {}, truncated=truncated, request_url=url, final_url=url)

    class Pool:
        request = reply

        def close(self) -> None:
            pass

    pool: Any = Pool() if pooled else None
    state = actions.GrafanaLifecycleState(
        http=pool, host="qa.invalid", port=3000, scheme="http", debug_emit=debug.append
    )
    monkeypatch.setattr(actions.HttpApiClient, "request", reply)
    monkeypatch.setattr(actions, "resolve_http_scheme", lambda *_args, **_kwargs: "http")
    actions._activate_grafana_transport(state)
    try:
        if truncated:
            with pytest.raises(urllib.error.URLError, match="response truncated") as failure:
                actions._http_request("qa.invalid", 3000, path, 1)
            assert str(status) in str(failure.value) and path in str(failure.value)
            assert not state.anonymous_responses
        else:
            result = actions._http_request("qa.invalid", 3000, path, 1)
            assert result == (status, body.decode(), {})
        assert any("native reason " + "x" * 250 in message for message in debug)
    finally:
        state.close()


@pytest.mark.parametrize("kind", ["token", "basic"])
@pytest.mark.parametrize("same_actor", [False, True])
def test_explicit_rejection_clears_only_the_matching_selected_actor(
    monkeypatch: Any, kind: str, same_actor: bool
) -> None:
    selected = "Bearer selected" if kind == "token" else actions._auth_header("selected", "correct")
    candidate = "selected" if same_actor else "other"
    state = actions.GrafanaLifecycleState(
        host="qa.invalid",
        port=3000,
        scheme="http",
        auth_header=selected,
        effective_username="selected",
        effective_password="correct",
        credentials_source="provided",
        selected_session={"Cookie": "old-session"},
        prefetched_data={"datasources": ([{"name": "old"}], None, 200)},
        deep_record={"datasource_count": 1},
        deep_record_context=("old",),
    )
    monkeypatch.setattr(actions, "_verify_apitoken", lambda *_args: (False, "native invalid token"))
    monkeypatch.setattr(actions, "_verify_credentials", lambda *_args: (False, "native invalid password"))
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=3000,
        lifecycle_state=state,
        credential=AuditCredentialRun(token=candidate, source="provided")
        if kind == "token"
        else AuditCredentialRun(candidate, "correct", source="provided"),
        args=SimpleNamespace(timeout=1, defcreds=False, enum_cve=False),
    )
    try:
        result = actions.authenticate_grafana(ctx, {"is_grafana": True, "auth_required": True}, {"check_urls": []})
        assert result["provided_credentials_ok"] is False and state.auth_attempts[-1]["ok"] is False
        if same_actor:
            assert state.auth_header is None and state.deep_record is None and state.deep_record_context is None
            assert state.prefetched_data is None and state.selected_session is None
            assert (
                state.effective_username is None
                and state.effective_password is None
                and state.credentials_source is None
            )
        else:
            assert state.auth_header == selected and state.deep_record == {"datasource_count": 1}
            assert state.prefetched_data is not None and state.selected_session is not None
    finally:
        state.close()


@pytest.mark.parametrize("token", [False, True])
def test_repeated_actor_history_keeps_each_completed_verdict(monkeypatch: Any, token: bool) -> None:
    actor = (
        {"username": None, "password": None, "token": "selected"}
        if token
        else {"username": "selected", "password": "correct"}
    )
    attempts = [{**actor, "source": "provided", "ok": verdict} for verdict in [True, False]]
    state = actions.GrafanaLifecycleState(host="qa.invalid", port=3000, scheme="http", auth_attempts=attempts)
    monkeypatch.setattr(actions, "_fetch_datasources", lambda *_args, **_kwargs: (None, "denied", 401))
    ctx = SimpleNamespace(
        host="qa.invalid", port=3000, lifecycle_state=state, args=SimpleNamespace(timeout=1, discover=False)
    )
    try:
        record = actions.collect_grafana_data(
            ctx,
            {
                "is_grafana": True,
                "provided_credentials_ok": False,
                "attempted_credentials": [dict(a) for a in attempts],
            },
            {"show_datasources": True, "check_urls": []},
        )
        assert [a["ok"] for a in record["attempted_credentials"]] == [True, False]
        assert record["provided_credentials_ok"] is False and record["datasource_count"] is None
    finally:
        state.close()


@pytest.mark.parametrize("primary", ["truncated", "forbidden", "generic401"])
def test_unavailable_identity_api_does_not_skip_independently_protected_datasources(
    monkeypatch: Any, primary: str
) -> None:
    calls: list[str] = []

    def request(_host: str, _port: int, path: str, _timeout: float, **kwargs: Any) -> tuple[int, str, dict[str, str]]:
        calls.append(path)
        if path == "/api/user":
            if primary == "truncated":
                raise urllib.error.URLError("response truncated: status=200; url=/api/user")
            return (403 if primary == "forbidden" else 401), '{"message":"Unauthorized"}', {}
        if path == "/api/datasources":
            return (
                (200, "[]", {})
                if (kwargs.get("headers") or {}).get("Authorization") == "Bearer selected"
                else (401, '{"message":"Unauthorized"}', {})
            )
        return 404, "{}", {}

    monkeypatch.setattr(actions, "_http_request", request)
    verdict, reason = actions._verify_apitoken("qa.invalid", 3000, 1, "selected")
    assert verdict is True and reason is None and calls.count("/api/datasources") == 3


def test_all_unavailable_token_verifiers_preserve_each_full_reason(monkeypatch: Any) -> None:
    def request(_host: str, _port: int, path: str, _timeout: float, **kwargs: Any) -> tuple[int, str, dict[str, str]]:
        if path in {"/api/user", "/api/datasources"}:
            raise urllib.error.URLError("response truncated: " + path + "; " + "x" * 250)
        return 404, "{}", {}

    monkeypatch.setattr(actions, "_http_request", request)
    verdict, reason = actions._verify_apitoken("qa.invalid", 3000, 1, "selected")
    assert verdict is None and reason and "/api/user" in reason and "/api/datasources" in reason and "x" * 250 in reason
