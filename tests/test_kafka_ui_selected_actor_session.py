"""The ordinary multi-pair coordinator must use the selected UI actor for reads."""

import json
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.modules.kafka import execution
from redposture_core.modules.kafka.actions import KafkaLifecycleState
from redposture_core.modules.kafka.stage import build_kafka_spec
from redposture_core.modules.kafka.ui import authenticate_ui, selected_session
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun
from redposture_core.targeting import ScanTargetSpec


@pytest.mark.parametrize("last_valid", [False, True])
@pytest.mark.parametrize("vendor", ["kafbat", "provectus"])
def test_actual_kafka_ui_sweep_reads_as_first_selected_actor(monkeypatch, last_valid, vendor):
    reads = []
    probe_sessions = []
    original_execute = execution.collect

    def observe_probe(ctx, record, state):
        if vendor == "provectus":
            probe_sessions.append(state.ui_cookie)
            return {"execution": {"executed": False, "status": "unsupported"}}
        return original_execute(ctx, record, state)

    def request(_pool, method, url, **kwargs):
        path = urlsplit(url).path
        cookie = (kwargs.get("headers") or {}).get("Cookie", "")
        user = cookie.removeprefix("SESSION=") if cookie else None
        status, headers = 200, {}
        model: Any
        if method == "POST":
            assert path == "/login"
            submitted = parse_qs(kwargs["body"].decode())["username"][0]
            status = 302 if submitted == "alice" or last_valid else 401
            model = ""
            headers = {"Location": "/", "Set-Cookie": "SESSION=" + submitted} if status == 302 else {}
        elif path == "/login":
            model = (
                '<title>Kafbat UI</title><form action="/login"><input name="username"><input name="password"></form>'
            )
        elif path == "/api/config/authentication":
            model = {"authType": "LOGIN_FORM"}
        elif path == "/api/authorization":
            model = {"rbacEnabled": False, "userInfo": {"username": user} if user else None}
        elif path == "/api/info":
            model = {"build": {"version": "1.4.2", "commitId": "abc123"}, "name": vendor + " UI"}
        elif path == "/api/clusters":
            if user:
                reads.append(user)
                model = [{"name": user + "-cluster", "brokerCount": 1, "topicCount": 0, "readOnly": False}]
            else:
                status, model = 401, {}
        elif path == "/":
            model = '<html><title>Kafbat UI</title><script src="/assets/index.js"></script></html>'
        else:
            status, model = 404, {}
        body = model.encode() if isinstance(model, str) else json.dumps(model).encode()
        return HttpResponse(status, body, headers, request_url=url, final_url=url)

    monkeypatch.setattr(HttpSessionPool, "request", request)
    monkeypatch.setattr(HttpSessionPool, "request_once", request)
    monkeypatch.setattr(execution, "collect", observe_probe)
    args = parse_args(["kafka", "-t", "http://qa.invalid:8080", "--defcreds", "--show-clusters", "--retries", "0"])
    outcome = AuditCommandRunner(args=args, spec=build_kafka_spec(args))._run_target_pipeline(
        "qa.invalid",
        8080,
        ScanTargetSpec(host="qa.invalid", explicit_port=8080, scheme="http", path="/"),
        (
            AuditCredentialRun("alice", "first", source="default"),
            AuditCredentialRun("bob", "last", source="default"),
        ),
        None,
    )
    public = outcome.record.to_dict()
    assert public.get("is_kafka_ui") is True, public
    assert public["effective_username"] == "alice"
    if vendor == "provectus":
        assert probe_sessions == ["SESSION=alice"]
    assert reads == ["alice"]
    assert [c["name"] for c in public["ui_clusters"]] == ["alice-cluster"]
    assert [row["username"] for row in public["attempted_credentials"]][:2] == ["alice", "bob"]


@pytest.mark.parametrize("change", ["endpoint", "username", "password", "anonymous"])
def test_selected_kafka_session_cannot_borrow_another_actor_or_endpoint(change):
    state = KafkaLifecycleState(ui_base="http://qa.invalid:8080", ui_cookie="LAST", ui_csrf="LAST-CSRF")
    state.ui_sessions[("http://qa.invalid:8080", "alice", "first")] = ("ALICE", "ALICE-CSRF")
    credential = AuditCredentialRun("alice", "first", source="default")
    if change == "endpoint":
        state.ui_base = "https://qa.invalid:8443"
    elif change == "username":
        credential = AuditCredentialRun("bob", "first")
    elif change == "password":
        credential = AuditCredentialRun("alice", "other")
    else:
        credential = AuditCredentialRun(source="anonymous")
    selected = selected_session(SimpleNamespace(credential=credential), state)
    assert (selected.ui_cookie, selected.ui_csrf) == ("", "")
    assert (state.ui_cookie, state.ui_csrf) == ("", "")


def test_selected_kafka_session_owns_execution_cache_and_cleanup():
    state = KafkaLifecycleState(ui_base="http://qa.invalid:8080", ui_cookie="LAST", ui_csrf="LAST-CSRF")
    state.ui_sessions[("http://qa.invalid:8080", "alice", "first")] = ("ALICE", "ALICE-CSRF")
    state.ui_execution = {"stdout": "LAST"}
    selected = selected_session(SimpleNamespace(credential=AuditCredentialRun("alice", "first")), state)
    assert selected is state
    assert (selected.ui_cookie, selected.ui_csrf) == ("ALICE", "ALICE-CSRF")
    assert selected.ui_execution is None
    assert "ALICE-CSRF" not in repr(state)
    state.close()
    assert state.ui_sessions == {}
    assert (state.ui_cookie, state.ui_csrf) == ("", "")


def test_switching_kafka_actors_restores_only_their_own_no_replay_cache():
    state = KafkaLifecycleState(ui_base="http://qa.invalid:8080")
    first = SimpleNamespace(credential=AuditCredentialRun("alice", "first"))
    second = SimpleNamespace(credential=AuditCredentialRun("bob", "second"))
    selected_session(first, state).ui_execution = {"executed": False, "error": "lost reply"}
    assert selected_session(second, state).ui_execution is None
    state.ui_execution = {"executed": True, "stdout": "bob"}
    assert selected_session(first, state).ui_execution == {"executed": False, "error": "lost reply"}
    assert selected_session(second, state).ui_execution == {"executed": True, "stdout": "bob"}
    state.close()
    assert state.ui_executions == {} and state.ui_execution is None


def test_completed_kafka_identity_cannot_publish_a_session_after_terminal_close():
    state = KafkaLifecycleState(ui_base="http://qa.invalid:8080", ui_auth_type="LOGIN_FORM")

    class Pool:
        def request_once(self, method, url, **_kwargs):
            if method == "GET":
                return HttpResponse(200, b'<form><input name="username"><input name="password"></form>', {})
            return HttpResponse(302, b"", {"Set-Cookie": "SESSION=alice", "Location": "/"})

        def request(self, method, url, **kwargs):
            if url.endswith("/api/authorization"):
                if (kwargs.get("headers") or {}).get("Cookie"):
                    state.close()
                    return HttpResponse(200, b'{"rbacEnabled":false,"userInfo":{"username":"alice"}}', {})
                return HttpResponse(200, b'{"rbacEnabled":false,"userInfo":null}', {})
            return HttpResponse(200, b'{"build":{"version":"1.4.2","commitId":"abc123"}}', {})

        def close(self):
            pass

    state.ui_http = Pool()
    ctx = SimpleNamespace(credential=AuditCredentialRun("alice", "first"))
    result = authenticate_ui(ctx, {"is_kafka_ui": True, "status": "auth_required"}, state)
    assert result["provided_credentials_ok"] is True
    assert state.ui_http is None
    assert state.ui_sessions == {}
    assert (state.ui_cookie, state.ui_csrf) == ("", "")
