"""Jenkins identity, complete denials and typed partial catalogues are separate."""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.console import Console
from redposture_core.modules.jenkins import actions, render

SOURCES = [
    ("jobs", "jobs", "show_jobs", {"name": "known"}),
    ("plugins", "plugins", "show_plugins", {"shortName": "known", "version": "1", "active": True}),
    ("computer", "nodes", "show_nodes", {"displayName": "known", "offline": False, "numExecutors": 0, "executors": []}),
    ("items", "queue", "show_queue", {"id": 1, "task": {"name": "known"}}),
]
CHALLENGE = {"WWW-Authenticate": 'Basic realm="Jenkins"'}
WHO = {"authenticated": True, "name": "reader", "authorities": ["authenticated"]}


def reply(value: Any, status: int = 200, **kwargs: Any) -> HttpResponse:
    return HttpResponse(status, json.dumps(value).encode(), kwargs.pop("headers", {}), **kwargs)


def collect(
    monkeypatch: Any,
    source: tuple[Any, ...],
    response: HttpResponse,
    prior: dict[str, Any] | None = None,
    debug: list[str] | None = None,
) -> dict[str, Any]:
    args = SimpleNamespace(**{source[2]: True})
    ctx = SimpleNamespace(
        args=args,
        host="qa.invalid",
        port=8080,
        debug_emit=None if debug is None else debug.append,
        credential=SimpleNamespace(username="reader", password="correct"),
    )
    monkeypatch.setattr(actions, "_client", lambda _ctx, **_kwargs: object())
    monkeypatch.setattr(actions, "_get", lambda *_args: response)
    return actions.data_record(
        ctx, {"api_endpoint": "http://qa.invalid", "provided_credentials_ok": True, **(prior or {})}
    )


@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize("bad", [None, {}])
def test_mixed_rows_preserve_valid_objects_and_mark_count_partial(
    monkeypatch: Any, source: tuple[Any, ...], bad: Any
) -> None:
    record = collect(monkeypatch, source, reply({source[0]: [source[3], bad]}))
    field = source[1]
    assert record[field + "_access"] == "allowed" and record[field + "_count"] == 1
    assert len(record[field]) == 1 and record[field + "_partial"] is True
    assert record[field + "_errors"] and record[field + "_error_detail"]
    text = "\n".join(render._format_inventory_records(record, "txt"))
    assert f"({field}:1+)" in text and "status:partial" in text


@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize("rows", [[], [None], [{}]])
def test_empty_is_zero_but_unreadable_model_is_not(monkeypatch: Any, source: tuple[Any, ...], rows: list[Any]) -> None:
    record = collect(monkeypatch, source, reply({source[0]: rows}))
    field = source[1]
    if not rows:
        assert record[field + "_access"] == "allowed" and record[field + "_count"] == 0 and record[field] == []
    else:
        assert record[field + "_access"] == "unknown" and record.get(field + "_count") is None
        assert record.get(field) is None and record[field + "_error_detail"]


@pytest.mark.parametrize("source", SOURCES)
@pytest.mark.parametrize("status", [401, 403])
@pytest.mark.parametrize("fault", ["complete", "truncated", "error"])
def test_resource_denial_needs_complete_response(
    monkeypatch: Any, source: tuple[Any, ...], status: int, fault: str
) -> None:
    body = {"reason": "full reason " + "x" * 250}
    debug: list[str] = []
    response = reply(
        body, status, truncated=fault == "truncated", error="connection reset" if fault == "error" else None
    )
    record = collect(monkeypatch, source, response, debug=debug)
    field = source[1]
    assert record[field + "_access"] == ("denied" if fault == "complete" else "unknown")
    assert record.get(field + "_count") is None
    assert "full reason " + "x" * 250 in record[field + "_error_detail"]
    assert any(record[field + "_error_detail"] in line for line in debug)
    if source[0] == "jobs":
        observed = actions._jobs_observation(response)
        assert observed["access"] == record[field + "_access"] and observed["count"] is None


def auth(
    monkeypatch: Any,
    identity: HttpResponse,
    *,
    anonymous: HttpResponse | None = None,
    control: HttpResponse | None = None,
    prior: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[str]]:
    candidate = actions._basic("reader", "correct")
    passwords: list[str] = []

    def get(_client: Any, _base: str, path: str, basic: str | None = None) -> HttpResponse:
        if path.startswith("/api/json"):
            return reply({"jobs": [{"name": "known"}]})
        if basic is None:
            return (
                anonymous
                if anonymous is not None
                else reply({"authenticated": False, "name": "anonymous", "authorities": []})
            )
        if basic == candidate:
            return identity
        user, password = base64.b64decode(basic.split(" ", 1)[1]).decode().split(":", 1)
        assert user == "reader" and password != "correct"
        passwords.append(password)
        return control if control is not None else reply({"error": "bad credentials"}, 401, headers=CHALLENGE)

    monkeypatch.setattr(actions, "_client", lambda _ctx, **_kwargs: object())
    monkeypatch.setattr(actions, "_get", get)
    ctx = SimpleNamespace(
        args=SimpleNamespace(), credential=SimpleNamespace(username="reader", password="correct", source="provided")
    )
    return actions.auth_record(ctx, {"api_endpoint": "http://qa.invalid", **(prior or {})}), passwords


@pytest.mark.parametrize("control", ["native401", "not_authenticated", "any_basic", "truncated", "error", "429"])
def test_whoami_requires_independent_password_or_token_control(monkeypatch: Any, control: str) -> None:
    sample = (
        reply(WHO)
        if control == "any_basic"
        else reply({"authenticated": False, "name": "anonymous", "authorities": []})
        if control == "not_authenticated"
        else reply(
            {"reason": "full control reason " + "x" * 250},
            429 if control == "429" else 401,
            headers=CHALLENGE,
            truncated=control == "truncated",
            error="reset" if control == "error" else None,
        )
    )
    record, passwords = auth(monkeypatch, reply(WHO), control=sample)
    expected = True if control in {"native401", "not_authenticated"} else None
    assert record["provided_credentials_ok"] is expected and len(passwords) == 1
    if expected is True:
        assert record["authenticated_identity"] == "reader" and record["credential_jobs_count"] == 1
    else:
        assert record.get("authenticated_identity") is None and record["observed_identity"] == "reader"
        assert record["auth_error_detail"] and record["credential_verification_reason"]
    if control == "429":
        assert record["credential_stop_reason"] == "rate_limited"


@pytest.mark.parametrize("case", ["native", "generic", "wrong_realm", "truncated", "error"])
def test_invalid_credential_needs_native_complete_rejection(monkeypatch: Any, case: str) -> None:
    headers = CHALLENGE if case != "generic" else {}
    if case == "wrong_realm":
        headers = {"WWW-Authenticate": 'Basic realm="Gateway"'}
    record, _ = auth(
        monkeypatch,
        reply(
            {"reason": "full identity reason " + "x" * 250},
            401,
            headers=headers,
            truncated=case == "truncated",
            error="reset" if case == "error" else None,
        ),
        prior={"authenticated_identity": "old", "credential_jobs_count": 7, "credential_jobs_access": "allowed"},
    )
    assert record["provided_credentials_ok"] is (False if case == "native" else None)
    assert record.get("authenticated_identity") is None and record.get("credential_jobs_count") is None
    if case != "native":
        assert "full identity reason " + "x" * 250 in record["auth_error_detail"]


@pytest.mark.parametrize("bad", [{"name": ""}, {"name": False}, {"authorities": [True]}, {"authorities": [None]}])
def test_malformed_identity_is_not_an_authenticated_user(monkeypatch: Any, bad: dict[str, Any]) -> None:
    record, passwords = auth(monkeypatch, reply({**WHO, **bad}))
    assert record["provided_credentials_ok"] is None and record.get("authenticated_identity") is None and not passwords


@pytest.mark.parametrize("source", SOURCES)
def test_requested_inventory_clears_prior_actor_rows(monkeypatch: Any, source: tuple[Any, ...]) -> None:
    field = source[1]
    record = collect(
        monkeypatch,
        source,
        reply({}, 403),
        prior={
            field: [{"name": "private-old"}],
            field + "_count": 7,
            field + "_partial": True,
            field + "_errors": ["old"],
        },
    )
    assert record.get(field) is None and record.get(field + "_count") is None
    assert "old" not in record.get(field + "_errors", [])
    if record.get(field + "_partial"):
        assert record.get(field + "_errors")


@pytest.mark.parametrize("fault", ["truncated", "error"])
def test_detect_does_not_infer_gate_from_incomplete_jobs_api(monkeypatch: Any, fault: str) -> None:
    monkeypatch.setattr(actions, "_client", lambda _ctx, **_kwargs: object())
    monkeypatch.setattr(actions, "_login", lambda _response: True)

    def get(_client: Any, base: str, path: str) -> HttpResponse:
        if path.startswith("/api/json"):
            return reply({}, 403, truncated=fault == "truncated", error="reset" if fault == "error" else None)
        if path == "/whoAmI/api/json":
            return reply({"authenticated": False, "name": "anonymous", "authorities": []})
        return reply({}, headers={"X-Jenkins": "2.541.3"})

    monkeypatch.setattr(actions, "_get", get)
    ctx = SimpleNamespace(
        host="qa.invalid", port=8080, target=SimpleNamespace(path="", scheme="http"), args=SimpleNamespace()
    )
    record = actions.detect_record(ctx)
    assert record["is_jenkins"] is True and record["auth_required"] is None and record["anonymous_jobs_access"] is None


@pytest.mark.parametrize("fault", ["truncated", "error"])
def test_incomplete_anonymous_control_keeps_full_cause(monkeypatch: Any, fault: str) -> None:
    record, passwords = auth(
        monkeypatch,
        reply(WHO),
        anonymous=reply(
            {"reason": "anonymous control " + "x" * 250},
            403,
            truncated=fault == "truncated",
            error="anonymous reset" if fault == "error" else None,
        ),
    )
    assert record["provided_credentials_ok"] is None and not passwords
    assert "anonymous control " + "x" * 250 in record["auth_error_detail"]
    assert "anonymous control " + "x" * 250 in record["credential_verification_reason"]


@pytest.mark.parametrize("bad", [None, {}, {"name": False}])
def test_malformed_job_rows_are_not_a_root_api_fingerprint(bad: Any) -> None:
    assert not actions._jenkins_api({"_class": "jenkins.model.Jenkins", "jobs": [bad]})
    assert actions._jenkins_api({"_class": "jenkins.model.Jenkins", "jobs": [{"name": "known"}]})


def test_discovery_bad_row_does_not_shift_offset_or_skip_the_tail(monkeypatch: Any) -> None:
    first = [{"name": f"job-{i:03d}"} for i in range(99)] + [None]
    replies = iter([reply({}, truncated=True), reply({"jobs": first}), reply({"jobs": [{"name": "tail"}]})])
    paths: list[str] = []
    issues: list[str] = []

    def get(_client: Any, _base: str, path: str, *_args: Any, **_kwargs: Any) -> HttpResponse:
        paths.append(path)
        return next(replies)

    monkeypatch.setattr(actions, "_get_discovery", get)
    collector = SimpleNamespace(allowed=lambda: True, partial=lambda _source, reason: issues.append(reason))
    records, _response = actions._discovery_jobs(
        object(), "http://qa.invalid", "/api/json?tree=jobs[name]", None, collector
    )
    assert records is not None
    assert len(records) == 100 and {r["name"] for r in records} == {f"job-{i:03d}" for i in range(99)} | {"tail"}
    assert paths[-1].endswith("{100,200}") and issues


@pytest.mark.parametrize("active", [True, False, "false"])
def test_plugin_active_requires_boolean_and_uses_airflow_palette(monkeypatch: Any, capsys: Any, active: Any) -> None:
    record = collect(
        monkeypatch, SOURCES[1], reply({"plugins": [{"shortName": "known", "version": "1", "active": active}]})
    )
    expected = active if type(active) is bool else None
    assert record["plugins"][0]["active"] is expected
    text = "\n".join(render._format_inventory_records(record, "txt"))
    assert f"(active:{expected if expected is not None else 'unknown'})" in text
    styles: list[tuple[str, str]] = []
    console = Console(no_color=True)
    monkeypatch.setattr(console, "_paint", lambda value, style, _stream: styles.append((value, style)) or value)
    for line in text.splitlines():
        render._render_colored_jenkins_line(console, line)
    color = "true_red" if expected is True else "bright_green" if expected is False else "orange"
    assert any("active:" in value and style == color for value, style in styles)
    assert "\x1b" not in capsys.readouterr().out + json.dumps(record)


@pytest.mark.parametrize("payload", [{"jobs": [{"name": "account locked"}]}, {**WHO, "name": "too many requests"}])
def test_completed_business_data_is_not_a_lockout_signal(payload: dict[str, Any]) -> None:
    assert actions._auth_stop_reason(reply(payload)) is None
    assert actions._auth_stop_reason(reply({"message": "account locked"}, 403)) == "account_locked"
    assert actions._auth_stop_reason(reply(payload, 429)) == "rate_limited"


@pytest.mark.parametrize("bad", [-1, False])
def test_malformed_executor_metadata_is_unknown_not_a_count(monkeypatch: Any, capsys: Any, bad: Any) -> None:
    record = collect(
        monkeypatch,
        SOURCES[2],
        reply(
            {
                "computer": [
                    {"displayName": "known", "numExecutors": bad, "executors": [{"currentExecutable": "invalid"}]}
                ]
            }
        ),
    )
    assert record["nodes"][0]["executors"] is None and record["nodes"][0]["busy"] is None
    styles: list[tuple[str, str]] = []
    console = Console(no_color=True)
    monkeypatch.setattr(console, "_paint", lambda value, style, _stream: styles.append((value, style)) or value)
    for line in render._format_inventory_records(record, "txt"):
        render._render_colored_jenkins_line(console, line)
    assert ("executors:Unknown", "orange") in styles and ("busy:Unknown", "orange") in styles
    assert "\x1b" not in capsys.readouterr().out


@pytest.mark.parametrize("valid_first", [True, False])
def test_partial_job_count_and_control_survive_per_credential_runtime_ledger(valid_first: bool) -> None:
    import ipaddress
    from dataclasses import replace
    from urllib.parse import urlsplit

    from redposture_core.cli_args import parse_args
    from redposture_core.modules.jenkins import stage
    from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun
    from scripts.performance_http_fixtures import profile_pair, response
    from scripts.profile_module_performance import BASE_IP, Fixture, module_options

    pair = profile_pair("jenkins", "credentials", "valid")

    class Peer(Fixture):
        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            if urlsplit(path).path == "/api/json" and headers.get(b"authorization") == actions._basic(*pair).encode():
                return response(200, {"_class": "jenkins.model.Jenkins", "jobs": [{"name": "known"}, None]})
            return super()._http_reply(method, path, headers, body, host)

    peer = Peer(
        "jenkins",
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
            module_options("jenkins", "credentials", f"http://127.0.0.1:{peer.port}", 1, auth_case="valid")
            + ["--format", "json", "--workers", "1"]
        )
        spec = replace(
            stage.build_jenkins_spec(args), continue_after_credential_success=True, continue_after_credential_error=True
        )
        good = AuditCredentialRun(*pair, source="file")
        bad = AuditCredentialRun(pair[0], "incorrect", source="file")
        plan = replace(stage.build_jenkins_plan(args), credential_runs=(good, bad) if valid_first else (bad, good))
        runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _line: None)
        result = runner.run_plan(plan)
        assert result.detected_count == 1 and len(result.records) == 1
        record = result.records[0]
        attempts = record["attempted_credentials"]
        assert len(attempts) == 2
        correct = next(a for a in attempts if a["password"] == pair[1])
        incorrect = next(a for a in attempts if a["password"] == "incorrect")
        assert correct["credential_jobs_count"] == 1 and correct["credential_jobs_partial"] is True
        assert correct["credential_control"]["http_status"] == 401 and correct["authenticated_identity"] == pair[0]
        assert incorrect["credential_state"] == "invalid" and incorrect["status"] == "invalid_credentials"
        assert incorrect.get("credential_jobs_count") is None
        assert "(Jobs:1+)" in "\n".join(render._format_credential_attempts_records(record, "txt"))
        assert "\x1b" not in json.dumps(record)
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        peer.close()


@pytest.mark.parametrize(
    "text,color",
    [
        ("(jobs:1+)", "true_red"),
        ("(Jobs:1+)", "true_red"),
        ("(active:unknown)", "orange"),
        ("(size_bytes:Unknown)", "orange"),
    ],
)
def test_partial_count_and_unknown_metadata_palette(monkeypatch: Any, capsys: Any, text: str, color: str) -> None:
    styles: list[tuple[str, str]] = []
    console = Console(no_color=True)
    monkeypatch.setattr(console, "_paint", lambda value, style, _stream: styles.append((value, style)) or value)
    assert render._render_colored_jenkins_line(console, "JENKINS\tqa.invalid\t8080\t [*] Inventory " + text)
    assert any(text.strip("()") in value and style == color for value, style in styles)
    assert "\x1b" not in capsys.readouterr().out


def test_unknown_text_is_compact_and_full_diagnosis_remains_in_json() -> None:
    reason = "full native identity reason " + "x" * 350
    record = {
        "host": "qa.invalid",
        "port": 8080,
        "credential_state": "unknown",
        "status": "auth_required",
        "credential_results": [{"username": "reader"}],
        "credential_password": "input",
        "credential_verification_reason": reason,
        "auth_error_detail": reason,
    }
    text = "\n".join(render._format_credential_attempts_records(record, "txt"))
    assert "[*] reader:input" in text and "unverified" in text and len(text) < 160
    assert reason not in text and reason in json.dumps(record) and "\x1b" not in text


@pytest.mark.parametrize("status", [401, 403])
def test_parent_catalogue_denial_is_not_an_unrequested_child_api_denial(monkeypatch: Any, status: int) -> None:
    source = ("jobs", "jobs", "show_artifacts", {"name": "known"})
    record = collect(monkeypatch, source, reply({"message": "root catalogue denied"}, status))
    assert record["jobs_access"] == "denied"
    for field in ["builds", "artifacts"]:
        assert record[field + "_access"] == "unknown" and record.get(field + "_count") is None
        assert record[field + "_observation_phase"] == "not_requested"
        assert "not attempted" in record[field + "_error_detail"]


@pytest.mark.parametrize("kind", ["unavailable", "malformed", "empty", "missing_artifacts"])
def test_unread_builds_or_artifacts_are_not_completed_empty_lists(monkeypatch: Any, kind: str) -> None:
    paths: list[str] = []

    def get(_client: Any, _base: str, path: str, *_args: Any) -> HttpResponse:
        paths.append(path)
        if path.startswith("/api/json"):
            return reply({"jobs": [{"name": "known"}]})
        if kind == "unavailable":
            return reply({"message": "build source offline"}, 503)
        if kind == "malformed":
            return reply({"builds": [None]})
        return reply({"builds": [{"number": 1}] if kind == "missing_artifacts" else []})

    monkeypatch.setattr(actions, "_client", lambda _ctx, **_kwargs: object())
    monkeypatch.setattr(actions, "_get", get)
    ctx = SimpleNamespace(
        args=SimpleNamespace(show_artifacts=True), credential=SimpleNamespace(username="reader", password="correct")
    )
    record = actions.data_record(ctx, {"api_endpoint": "http://qa.invalid", "provided_credentials_ok": True})
    assert len(paths) == 2
    if kind == "empty":
        assert record["builds"] == [] and record["builds_count"] == 0
        assert record["artifacts"] == [] and record["artifacts_count"] == 0
    elif kind == "missing_artifacts":
        assert record["builds_count"] == 1 and record["artifacts_count"] is None
        assert record["artifacts_access"] == "unknown" and record["artifacts_partial"] is True
    else:
        assert record["builds_count"] is None and record["builds"] is None
        assert record["artifacts_count"] is None and record["artifacts"] is None
        assert record["builds_access"] == "unknown" and record["builds_partial"] is True
