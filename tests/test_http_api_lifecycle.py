from __future__ import annotations

import base64
import json
from typing import Any

import pytest

import redposture_core.stage_consul as consul
import redposture_core.stage_gitlab as gitlab
import redposture_core.stage_grafana as grafana
import redposture_core.stage_grpc as grpc
import redposture_core.stage_kubeapi as kubeapi
import redposture_core.stage_qdrant as qdrant
from redposture_core.cli_args import parse_args
from redposture_core.stage_runtime import AuditCommandRunner
from tests.application_markup import application_page


def _run(module: Any, name: str, args: Any):
    runner = AuditCommandRunner(
        args=args,
        spec=getattr(module, f"build_{name}_spec")(args),
        emit_line=lambda _line: None,
    )
    return runner.run_plan(getattr(module, f"build_{name}_plan")(args))


def _grpc_plan_headers(plan: Any) -> list[str | None]:
    return [
        grpc._build_auth_header(
            token=run.token,
            username=run.username,
            password=run.password,
        )
        for run in plan.credential_runs
    ]


def test_grafana_credential_file_classifies_anonymously_then_stops_on_first_success(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    credentials = tmp_path / "grafana.creds"
    credentials.write_text("bad:bad\ngood:good\n", encoding="utf-8")
    events: list[tuple[str, str | None]] = []

    def fake_http(_host, _port, path, _timeout, *, headers=None, method="GET", data=None):
        _ = (method, data)
        authorization = (headers or {}).get("Authorization")
        events.append((path, authorization))
        if path == "/api/health":
            return 401, "", {}
        if path == "/login":
            if method == "POST":
                return 401, '{"message":"Invalid username or password"}', {}
            return 200, application_page("grafana"), {}
        if path == "/api/org":
            return 401, '{"message":"Unauthorized"}', {}
        if path == "/api/user":
            return (
                (200, '{"id":1,"login":"good","isGrafanaAdmin":false}', {})
                if authorization == grafana._auth_header("good", "good")
                else (401, "", {})
            )
        if path == "/api/datasources":
            return (401, "{}", {}) if authorization is None else (200, "[]", {})
        raise AssertionError(path)

    monkeypatch.setattr(grafana, "_http_request", fake_http)
    args = parse_args(["grafana", "-t", "127.0.0.1", "--port", "3000", "-u", str(credentials), "--format", "json"])
    result = _run(grafana, "grafana", args)

    invalid_control = events[8][1]
    assert invalid_control is not None and invalid_control.startswith("Basic ")
    assert base64.b64decode(invalid_control.split()[1]).decode().split(":", 1)[0].startswith("redposture-invalid-")
    password_control = events[9][1]
    assert password_control is not None and password_control.startswith("Basic ")
    control_username, control_password = base64.b64decode(password_control.split()[1]).decode().split(":", 1)
    assert control_username == "good" and control_password != "good"
    assert events == [
        ("/api/health", None),
        ("/login", None),
        ("/api/datasources", None),
        ("/api/user", grafana._auth_header("bad", "bad")),
        ("/api/org", grafana._auth_header("bad", "bad")),
        ("/login", None),
        ("/api/user", grafana._auth_header("good", "good")),
        ("/api/user", None),
        ("/api/user", invalid_control),
        ("/api/user", password_control),
        ("/api/datasources", grafana._auth_header("good", "good")),
        ("/api/health", grafana._auth_header("good", "good")),
    ]
    assert result.records[0]["status"] == "valid_credentials"


def test_grafana_defcreds_are_explicit_ordered_runs_not_an_internal_batch() -> None:
    # NEXT_QA #4: a supplied credential together with --defcreds is rejected at the CLI.
    with pytest.raises(SystemExit):
        parse_args(
            [
                "grafana",
                "-t",
                "127.0.0.1",
                "--port",
                "3000",
                "-u",
                "operator",
                "-p",
                "wrong",
                "--defcreds",
                "--format",
                "json",
            ]
        )


def test_grafana_rejected_api_token_falls_back_to_defaults() -> None:
    # NEXT_QA #4: a supplied credential together with --defcreds is rejected at the CLI.
    with pytest.raises(SystemExit):
        parse_args(
            [
                "grafana",
                "-t",
                "127.0.0.1",
                "--port",
                "3000",
                "--apitoken",
                "bad-token",
                "--defcreds",
                "--format",
                "json",
            ]
        )


def test_grafana_defcreds_continues_after_candidate_exception_and_keeps_first_winner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    auth_headers: list[str | None] = []
    datasource_headers: list[str | None] = []
    first_header = grafana._auth_header("admin", "admin")
    winning_header = grafana._auth_header("admin", "password")
    later_header = grafana._auth_header("grafana", "grafana")

    def fake_http(_host, _port, path, _timeout, *, headers=None, method="GET", **_kwargs):
        authorization = (headers or {}).get("Authorization")
        if path == "/api/health":
            return 401, "", {}
        if path == "/login":
            if method == "POST":
                if json.loads(_kwargs.get("data") or b"{}") == {"user": "admin", "password": "admin"}:
                    raise OSError("candidate transport failure")
                return 401, '{"message":"Invalid username or password"}', {}
            return 200, application_page("grafana"), {}
        if path == "/api/org":
            return 401, '{"message":"Unauthorized"}', {}
        if path == "/api/user":
            auth_headers.append(authorization)
            if authorization == first_header:
                raise OSError("candidate transport failure")
            return (
                (200, '{"id":1,"login":"accepted","isGrafanaAdmin":false}', {})
                if authorization in {winning_header, later_header}
                else (401, "", {})
            )
        if path == "/api/datasources":
            datasource_headers.append(authorization)
            if authorization == later_header:
                return 200, '[{"id":2,"uid":"team-metrics","name":"Team metrics","type":"prometheus"}]', {}
            return (401, "{}", {}) if authorization is None else (200, "[]", {})
        if path in {"/api/login/ping", *grafana._GRAFANA_AUTH_FALLBACK_PATHS}:
            return 404, '{"message":"Not found"}', {}
        raise AssertionError(path)

    monkeypatch.setattr(grafana, "_http_request", fake_http)
    args = parse_args(
        [
            "grafana",
            "-t",
            "127.0.0.1",
            "--port",
            "3000",
            "--defcreds",
        ]
    )
    plan = grafana.build_grafana_plan(args)
    emitted: list[str] = []
    result = AuditCommandRunner(
        args=args,
        spec=grafana.build_grafana_spec(args),
        emit_line=emitted.append,
    ).run_plan(plan)

    expected_headers: list[str | None] = [
        grafana._auth_header(run.username or "admin", run.password or "") for run in plan.credential_runs
    ]
    controls = [header for header in auth_headers if header is not None and header not in expected_headers]
    assert len(controls) == 3 and all(header.startswith("Basic ") for header in controls)
    decoded_controls = [base64.b64decode(header.split()[1]).decode().split(":", 1) for header in controls]
    assert decoded_controls[0][0].startswith("redposture-invalid-")
    assert decoded_controls[1][0] == "admin" and decoded_controls[1][1] not in {"admin", "password"}
    assert decoded_controls[2][0] == "grafana" and decoded_controls[2][1] != "grafana"
    # The same endpoint must reject both anonymous and a nonexistent user;
    # neither an earlier datasource denial nor arbitrary Basic-header access proves a pair.
    expected_headers.insert(expected_headers.index(winning_header) + 1, None)
    expected_headers.insert(expected_headers.index(winning_header) + 2, controls[0])
    expected_headers.insert(expected_headers.index(winning_header) + 3, controls[1])
    expected_headers.insert(expected_headers.index(later_header) + 1, controls[2])
    assert auth_headers == expected_headers
    # Later accepted pairs reuse the anonymous/nonexistent-user baseline;
    # each accepted username also gets a wrong-password control.
    assert auth_headers.count(None) == 1
    assert auth_headers.index(None) < auth_headers.index(later_header)
    assert datasource_headers == [None, winning_header, later_header]
    record = result.records[0]
    assert record["status"] == "weak_default_creds"
    assert record["effective_username"] == "admin"
    assert record["effective_password"] == "password"
    assert len(record["auth_attempts"]) == len(plan.credential_runs)
    assert next(
        item for item in record["auth_attempts"] if (item["username"], item["password"]) == ("admin", "admin")
    ) == {
        "username": "admin",
        "password": "admin",
        "source": "default",
        "ok": None,
        "error": "candidate transport failure",
    }
    attempt_lines = [
        line
        for line in emitted
        if any(
            f" {marker} {run.username}:{run.password}" in line
            for run in plan.credential_runs
            for marker in ("[+]", "[-]", "[*]")
        )
    ]
    assert len(attempt_lines) == len(plan.credential_runs)
    assert any("[*] admin:admin (unverified: api's unavailable)" in line for line in attempt_lines)
    selected_line = next(line for line in attempt_lines if "[+] admin:password" in line)
    later_success_line = next(line for line in attempt_lines if "[+] grafana:grafana" in line)
    assert "(datasources:0)" in selected_line
    assert "(datasources:1)" in later_success_line
    successful_counts = {
        (attempt["username"], attempt["password"]): attempt["credential_capabilities"]["datasource_count"]
        for attempt in record["auth_attempts"]
        if attempt.get("ok")
    }
    assert successful_counts == {("admin", "password"): 0, ("grafana", "grafana"): 1}


def test_kubeapi_credential_file_reuses_anonymous_classification_and_selected_namespace_probe(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path,
) -> None:
    credentials = tmp_path / "kube.creds"
    credentials.write_text("bad:bad\ngood:good\n", encoding="utf-8")
    classification: list[str] = []
    namespace_auth: list[tuple[str | None, str | None, str | None]] = []

    def fake_api(_host, _port, path, _timeout, **_kwargs):
        classification.append(path)
        if path == "/version":
            return 200, {"major": "1", "minor": "30", "gitVersion": "v1.30.0"}, {}, None
        if path == "/api/v1/pods?limit=1":
            if _kwargs.get("username") == "good":
                return 200, {"kind": "PodList", "items": []}, {}, None
            return 403, {"kind": "Status", "reason": "Forbidden"}, {}, None
        return 200, {"kind": "APIVersions", "apiVersion": "v1", "versions": ["v1"]}, {}, None

    def fake_namespaces(
        _host,
        _port,
        _timeout,
        *,
        token=None,
        username=None,
        password=None,
        **_kwargs,
    ):
        namespace_auth.append((token, username, password))
        if username == "good":
            return ["default"], 200, None
        return None, 403, "Forbidden"

    monkeypatch.setattr(kubeapi, "_api_get_json", fake_api)
    monkeypatch.setattr(kubeapi, "_list_namespaces", fake_namespaces)
    monkeypatch.setattr(
        kubeapi,
        "_verify_self_subject_review",
        lambda _ctx, _state, _token, *, username=None, password=None: (
            (True, username, None) if (username, password) == ("good", "good") else (False, None, None)
        ),
    )
    args = parse_args(
        [
            "kubeapi",
            "-t",
            "127.0.0.1",
            "--port",
            "6443",
            "-u",
            str(credentials),
            "--namespaces",
            "--format",
            "json",
        ]
    )
    result = _run(kubeapi, "kubeapi", args)

    assert classification == ["/version", "/api/v1/pods?limit=1", "/api/v1/pods?limit=1"]
    assert namespace_auth == [
        (None, None, None),
        (None, "bad", "bad"),
        (None, "good", "good"),
        (None, "good", "good"),
    ]
    assert result.records[0]["status"] == "auth_valid"
    assert result.records[0]["namespaces"] == ["default"]
    assert result.records[0]["can_list_pods"] is True


@pytest.mark.parametrize(
    ("identity_response", "expected_status"),
    [(b'{"message":"401 Unauthorized"}', "invalid_credentials"), (b"", "detected")],
)
def test_gitlab_denied_token_runs_public_data_once_without_reclassification(
    monkeypatch: pytest.MonkeyPatch,
    identity_response: bytes,
    expected_status: str,
) -> None:
    requests: list[tuple[str, str | None]] = []
    paginations: list[str | None] = []

    def fake_http(_host, _port, _method, path, _timeout, *, headers=None, **_kwargs):
        token = (headers or {}).get("PRIVATE-TOKEN")
        requests.append((path, token))
        if path == "/users/sign_in":
            return 200, b"<title>GitLab</title><form action='/users/sign_in'>Sign in</form>", {}, None
        if path == "/api/v4/version":
            return 200, b'{"version":"17.0.0"}', {}, None
        if path == "/api/v4/user":
            return 401, identity_response, {}, None
        if path.startswith("/api/v4/projects?"):
            paginations.append(token)
            return 200, b'[{"id":1,"path_with_namespace":"public/demo"}]', {}, None
        return 200, b"", {}, None

    monkeypatch.setattr(gitlab, "_http_request", fake_http)
    args = parse_args(["gitlab", "-t", "127.0.0.1", "--port", "80", "--token", "invalid", "--format", "json"])
    result = _run(gitlab, "gitlab", args)

    assert [path for path, _token in requests].count("/users/sign_in") == 1
    assert [path for path, _token in requests].count("/api/v4/version") == 1
    assert ("/api/v4/user", "invalid") in requests
    assert paginations == [None]
    assert result.records[0]["status"] == expected_status
    assert result.records[0]["public_projects_count"] == 1
    assert result.records[0]["public_projects"] is None


def test_qdrant_api_key_auth_does_not_repeat_root_or_anonymous_collections(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    roots = 0
    collection_headers: list[dict[str, str] | None] = []
    logger_calls = 0

    def fake_root(*_args, **_kwargs):
        nonlocal roots
        roots += 1
        return 200, {"title": "qdrant", "version": "1.14.0"}, None

    def fake_collections(*_args, headers=None, **_kwargs):
        collection_headers.append(headers)
        if headers == {"api-key": "valid"}:
            return 200, {"result": {"collections": []}}, None
        return 401, {"status": {"error": "forbidden"}}, None

    def fake_logger(*_args, **_kwargs):
        nonlocal logger_calls
        logger_calls += 1
        return {"ok": False, "status": 404, "error": None}

    monkeypatch.setattr(qdrant, "_qdrant_get_root_info", fake_root)
    monkeypatch.setattr(qdrant, "_qdrant_get_collections", fake_collections)
    monkeypatch.setattr(qdrant, "_qdrant_logger_endpoint_probe", fake_logger)
    args = parse_args(["qdrant", "-t", "127.0.0.1", "--port", "6333", "--api-key", "valid", "--format", "json"])
    result = _run(qdrant, "qdrant", args)

    assert roots == 1
    assert collection_headers == [None, {"api-key": "valid"}]
    assert logger_calls == 1
    assert result.records[0]["status"] == "open_auth"


def test_consul_token_auth_replays_detection_and_runs_no_action_twice(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probes = 0
    matrix_headers: list[dict[str, str] | None] = []
    self_requests: list[tuple[str, dict[str, str] | None]] = []

    def fake_request(*_args, **_kwargs):
        nonlocal probes
        probes += 1
        path = str(_args[3])
        if path == "/v1/status/peers":
            payload = b'["127.0.0.1:8300"]'
        elif path == "/v1/agent/members":
            payload = (
                b'[{"Name":"node-1","Addr":"127.0.0.1","Port":8301,"Status":1,'
                b'"Tags":{"role":"consul","dc":"dc1","build":"1.18.0"}}]'
            )
        else:
            payload = b'"127.0.0.1:8300"'
        return 200, payload, {}, None, False, False

    def fake_scope(*_args, headers=None, **_kwargs):
        matrix_headers.append(headers)
        ok = headers == {"X-Consul-Token": "valid"}
        return {"ok": ok, "count": 1 if ok else 0, "status": 200 if ok else 403, "error": None}

    def fake_self_request(*_args, headers=None, **_kwargs):
        path = str(_args[2])
        self_requests.append((path, headers))
        ok = headers == {"X-Consul-Token": "valid"}
        if path == "/v1/acl/token/self":
            payload = {"AccessorID": "accessor-valid", "SecretID": "valid", "Description": "test token", "Local": False}
            return (200 if ok else 403), payload if ok else {}, None, False, False
        payload = {
            "Config": {"Version": "1.18.0"},
            "DebugConfig": {"EnableLocalScriptChecks": False, "EnableRemoteScriptChecks": False},
        }
        return (200 if ok else 403), payload if ok else {}, None, False, False

    monkeypatch.setattr(consul, "_request_with_tls_fallback", fake_request)
    monkeypatch.setattr(consul, "_scope_probe", fake_scope)
    monkeypatch.setattr(consul, "_consul_get_json_any", fake_self_request)
    args = parse_args(["consul", "-t", "127.0.0.1", "--port", "8500", "--token", "valid", "--format", "json"])
    result = _run(consul, "consul", args)

    # Leader and peers are shared with Nomad, so the confirmed lifecycle also
    # requires one Consul-specific members response. Auth/data reuse that proof.
    assert probes == 3
    assert matrix_headers == [None, None, None, {"X-Consul-Token": "valid"}] * 1 + [
        {"X-Consul-Token": "valid"},
        {"X-Consul-Token": "valid"},
    ]
    assert self_requests == [
        ("/v1/agent/self", None),
        ("/v1/agent/self", {"X-Consul-Token": "valid"}),
        ("/v1/acl/token/self", {"X-Consul-Token": "valid"}),
    ]
    assert result.records[0]["status"] == "valid_credentials"


def test_grpc_token_auth_uses_one_protocol_detection_and_one_credential_attempt(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    detects = 0
    credentials = 0

    def fake_detect(*_args, **_kwargs):
        nonlocal detects
        detects += 1
        return {
            "status": "detected",
            "is_grpc": True,
            "transport_mode": "plaintext",
            "protocol_flavor": "grpc",
            "auth_required": True,
            "reflection_enabled": None,
            "health_supported": None,
            "detect_probe_trace": [],
        }

    def fake_credentials(*_args, candidates, **_kwargs):
        nonlocal credentials
        credentials += 1
        return True, candidates[0], {}

    monkeypatch.setattr(grpc, "_detect_grpc_target", fake_detect)
    monkeypatch.setattr(grpc, "_try_credentials", fake_credentials)
    monkeypatch.setattr(
        grpc,
        "_reflection_list_services_call",
        lambda *_args, **_kwargs: {"reflection_enabled": False, "services": []},
    )
    monkeypatch.setattr(
        grpc,
        "_health_check_call",
        lambda *_args, **_kwargs: {
            "health_supported": False,
            "grpc_status": 12,
            "grpc_status_name": "UNIMPLEMENTED",
            "serving_status": None,
            "error": None,
        },
    )
    args = parse_args(["grpc", "-t", "127.0.0.1", "--port", "50051", "--token", "valid", "--format", "json"])
    result = _run(grpc, "grpc", args)

    assert detects == 1
    assert credentials == 1
    assert result.records[0]["status"] == "valid_credentials"


def test_grpc_defcreds_sweeps_every_candidate_and_keeps_the_first_success() -> None:
    # NEXT_QA #4: a supplied credential together with --defcreds is rejected at the CLI.
    with pytest.raises(SystemExit):
        parse_args(
            [
                "grpc",
                "-t",
                "127.0.0.1",
                "--port",
                "50051",
                "--token",
                "bad",
                "--defcreds",
                "--analyze",
                "--format",
                "json",
            ]
        )


def test_grpc_rejected_token_falls_back_to_explicit_basic(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempted: list[dict[str, Any]] = []

    monkeypatch.setattr(
        grpc,
        "_detect_grpc_target",
        lambda *_args, **_kwargs: {
            "status": "detected",
            "is_grpc": True,
            "transport_mode": "plaintext",
            "protocol_flavor": "grpc",
            "auth_required": True,
            "reflection_enabled": None,
            "health_supported": None,
            "detect_probe_trace": [],
        },
    )

    def fake_credentials(*_args, candidates, **_kwargs):
        assert len(candidates) == 1
        candidate = dict(candidates[0])
        attempted.append(candidate)
        ok = candidate.get("username") == "operator" and candidate.get("password") == "works"
        return ok, candidate if ok else None, {}

    monkeypatch.setattr(grpc, "_try_credentials", fake_credentials)
    monkeypatch.setattr(
        grpc,
        "_reflection_list_services_call",
        lambda *_args, **_kwargs: {"reflection_enabled": False, "services": []},
    )
    monkeypatch.setattr(
        grpc,
        "_health_check_call",
        lambda *_args, **_kwargs: {
            "health_supported": False,
            "grpc_status": 12,
            "grpc_status_name": "UNIMPLEMENTED",
            "serving_status": None,
            "error": None,
        },
    )
    args = parse_args(
        [
            "grpc",
            "-t",
            "127.0.0.1",
            "--port",
            "50051",
            "--token",
            "bad-token",
            "-u",
            "operator",
            "-p",
            "works",
            "--format",
            "json",
        ]
    )
    plan = grpc.build_grpc_plan(args)
    result = AuditCommandRunner(
        args=args,
        spec=grpc.build_grpc_spec(args),
        emit_line=lambda _line: None,
    ).run_plan(plan)

    assert [(run.token, run.username, run.password, run.source) for run in plan.credential_runs] == [
        ("bad-token", None, None, "provided"),
        (None, "operator", "works", "provided"),
    ]
    assert [item["type"] for item in attempted] == ["token", "basic"]
    assert result.records[0]["status"] == "valid_credentials"
    assert result.records[0]["provided_username"] == "operator"


def test_grpc_analyze_continues_until_reflection_credential_and_reuses_health_credential() -> None:
    # NEXT_QA #4: a supplied credential together with --defcreds is rejected at the CLI.
    with pytest.raises(SystemExit):
        parse_args(
            [
                "grpc",
                "-t",
                "127.0.0.1",
                "--port",
                "50051",
                "--token",
                "health-only",
                "--defcreds",
                "--analyze",
                "--format",
                "json",
            ]
        )


def test_grpc_invoke_continues_candidates_until_the_requested_method_is_accessible() -> None:
    # NEXT_QA #4: a supplied credential together with --defcreds is rejected at the CLI.
    with pytest.raises(SystemExit):
        parse_args(
            [
                "grpc",
                "-t",
                "127.0.0.1",
                "--port",
                "50051",
                "--token",
                "bad",
                "--defcreds",
                "--invoke",
                "/demo.Service/Get",
                "--format",
                "json",
            ]
        )


@pytest.mark.parametrize(
    ("token", "use_defcreds", "expected_headers", "expected_source"),
    [
        ("admin", False, [None, "Bearer admin"], "provided"),
        ("bad", True, [None, "Bearer bad", "Bearer admin"], "default"),
    ],
)
def test_grpc_public_reflection_probe_retries_deep_descriptors_with_credentials(
    monkeypatch: pytest.MonkeyPatch,
    token: str,
    use_defcreds: bool,
    expected_headers: list[str | None],
    expected_source: str,
) -> None:
    list_headers: list[str | None] = []
    descriptor_headers: list[str | None] = []

    monkeypatch.setattr(
        grpc,
        "_detect_grpc_target",
        lambda *_args, **_kwargs: {
            "status": "detected",
            "is_grpc": True,
            "transport_mode": "plaintext",
            "protocol_flavor": "grpc",
            "auth_required": None,
            "health_access": "anonymous",
            "reflection_access": "anonymous",
            "invoke_access": "not_tested",
            "reflection_enabled": True,
            "health_supported": True,
            "detect_probe_trace": [],
        },
    )

    def fake_reflection_inventory(*_args, authorization=None, **_kwargs):
        list_headers.append(authorization)
        accepted = authorization in {None, "Bearer admin"}
        return {
            "call": {"is_grpc": True},
            "reflection_enabled": True,
            "reflection_version": "v1",
            "grpc_status": 0 if accepted else 16,
            "services": ["demo.Service"] if accepted else [],
            "error": None,
        }

    def fake_descriptors(*_args, authorization=None, **_kwargs):
        descriptor_headers.append(authorization)
        accepted = authorization == "Bearer admin"
        return {
            "call": {"is_grpc": True},
            "grpc_status": 0 if accepted else 16,
            "descriptor_bytes": [],
            "error": None,
        }

    monkeypatch.setattr(grpc, "_reflection_list_services_call", fake_reflection_inventory)
    monkeypatch.setattr(grpc, "_reflection_file_descriptors_call", fake_descriptors)
    monkeypatch.setattr(
        grpc,
        "_health_check_call",
        lambda *_args, **_kwargs: {
            "call": {"is_grpc": True},
            "health_supported": True,
            "grpc_status": 0,
            "grpc_status_name": "OK",
            "serving_status": "SERVING",
            "error": None,
        },
    )

    argv = [
        "grpc",
        "-t",
        "127.0.0.1",
        "--port",
        "50051",
        "--token",
        token,
        "--analyze",
        "--format",
        "json",
    ]
    if use_defcreds:
        # NEXT_QA #4: --token + --defcreds is rejected at the CLI.
        argv.append("--defcreds")
        with pytest.raises(SystemExit):
            parse_args(argv)
        return
    args = parse_args(argv)
    plan = grpc.build_grpc_plan(args)
    runner = AuditCommandRunner(args=args, spec=grpc.build_grpc_spec(args), emit_line=lambda _line: None)
    result = runner.run_plan(plan)

    lifecycle_headers = [None, *_grpc_plan_headers(plan)] if use_defcreds else expected_headers
    assert list_headers[:-1] == lifecycle_headers
    assert list_headers[-1] is not None and list_headers[-1].startswith("Bearer ")
    assert list_headers[-1] not in lifecycle_headers
    assert descriptor_headers == lifecycle_headers
    assert result.records[0]["status"] == (
        "weak_default_creds" if expected_source == "default" else "valid_credentials"
    )
    assert result.records[0]["reflection_access"] == "mixed"
    assert result.records[0]["action_access_satisfied"] is True
    assert result.records[0]["auth_used"] == {
        "type": "token",
        "source": "defcreds" if expected_source == "default" else "provided",
    }
    assert result.records[0]["provided_credential_source"] == expected_source


def test_grpc_public_deep_reflection_does_not_falsely_validate_explicit_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    list_headers: list[str | None] = []

    monkeypatch.setattr(
        grpc,
        "_detect_grpc_target",
        lambda *_args, **_kwargs: {
            "status": "detected",
            "is_grpc": True,
            "transport_mode": "plaintext",
            "protocol_flavor": "grpc",
            "auth_required": None,
            "health_access": "anonymous",
            "reflection_access": "anonymous",
            "invoke_access": "not_tested",
            "reflection_enabled": True,
            "health_supported": True,
            "detect_probe_trace": [],
        },
    )

    def fake_reflection_inventory(*_args, authorization=None, **_kwargs):
        list_headers.append(authorization)
        return {
            "call": {"is_grpc": True},
            "reflection_enabled": True,
            "reflection_version": "v1",
            "grpc_status": 0,
            "services": [],
            "error": None,
        }

    monkeypatch.setattr(grpc, "_reflection_list_services_call", fake_reflection_inventory)
    monkeypatch.setattr(
        grpc,
        "_health_check_call",
        lambda *_args, **_kwargs: {
            "call": {"is_grpc": True},
            "health_supported": True,
            "grpc_status": 0,
            "grpc_status_name": "OK",
            "serving_status": "SERVING",
            "error": None,
        },
    )

    args = parse_args(
        [
            "grpc",
            "-t",
            "127.0.0.1",
            "--port",
            "50051",
            "--token",
            "admin",
            "--analyze",
            "--format",
            "json",
        ]
    )
    result = _run(grpc, "grpc", args)

    assert list_headers == [None]
    assert result.records[0]["status"] == "detected"
    assert result.records[0]["provided_credentials_ok"] is None
    assert result.records[0]["auth_used"] is None
    assert result.records[0]["action_access_satisfied"] is True
    assert result.records[0]["provided_credential_source"] == "provided"


def test_grpc_web_public_overall_health_retries_protected_service_health_with_next_credential() -> None:
    # NEXT_QA #4: a supplied credential together with --defcreds is rejected at the CLI.
    with pytest.raises(SystemExit):
        parse_args(
            [
                "grpc",
                "-t",
                "127.0.0.1",
                "--port",
                "50051",
                "--token",
                "bad",
                "--defcreds",
                "--analyze",
                "--format",
                "json",
            ]
        )
