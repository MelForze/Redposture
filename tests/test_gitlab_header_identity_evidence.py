"""GitLab fixed-header identity and catalogue scopes stay separate."""

from __future__ import annotations

import ipaddress
import json
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.http_headers import custom_http_headers
from redposture_core.modules.gitlab import actions, render, stage
from redposture_core.stage_runtime import AuditCommandRunner
from redposture_core.storage_discovery import DiscoveryCollector, discover_gitlab_sources
from scripts.performance_contracts import accepted_claim
from scripts.performance_http_fixtures import profile_token
from scripts.profile_module_performance import BASE_IP, Fixture


def _peer(auth_case: str = "valid") -> Fixture:
    return Fixture(
        "gitlab",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case=auth_case,
        bind_host="127.0.0.1",
    )


def _run(
    peers: list[Fixture],
    *,
    valid: bool,
    candidate: bool = True,
    matching: bool = False,
    legacy: bool = False,
    count_only: bool = False,
) -> list[dict[str, Any]]:
    token = profile_token("gitlab", "valid" if valid == matching else "invalid") if candidate else None
    opts = ["gitlab", "-t", ",".join(f"http://127.0.0.1:{p.port}" for p in peers), "--timeout", "1", "--workers", "2"]
    if token:
        opts += ["--token", token]
    if not count_only:
        opts += ["--project", "platform/api"]
    args = parse_args(opts)
    with custom_http_headers([("PRIVATE-TOKEN", profile_token("gitlab", "valid" if valid else "invalid"))]):
        if legacy:
            return [
                actions._audit_gitlab_host(
                    "127.0.0.1",
                    peers[0].port,
                    1,
                    0,
                    use_https=False,
                    token=token,
                    project_filters=[] if count_only else ["platform/api"],
                    clone=False,
                    clone_dir="/unused",
                    workers=1,
                )
            ]
        runner = AuditCommandRunner(args=args, spec=stage.build_gitlab_spec(args), emit_line=lambda _: None)
        try:
            result = runner.run_plan(stage.build_gitlab_plan(args))
            assert result.detected_count == len(peers) == len(result.records)
            return list(result.records)
        finally:
            runner._close_all_lifecycle_states()


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("valid", [False, True])
def test_gitlab_replaced_candidate_verdict_and_catalogue_have_their_own_source(legacy: bool, valid: bool) -> None:
    peer = _peer()
    try:
        record = _run([peer], valid=valid, legacy=legacy)[0]
        assert record["token_valid"] is None and not accepted_claim(record)
        assert record["http_auth_context"]["source"] == "custom_headers"
        assert record["open_endpoints"] == []
        assert record["inventory_source"] == "custom_headers"
        assert "custom HTTP authentication headers" in record["token_projects_error"]
        assert not record.get("token_user")
        if valid:
            assert [p["path_with_namespace"] for p in record["custom_header_projects"]] == ["platform/api"]
            assert record["custom_header_user"]["username"] == "profile-reader"
            assert record["custom_header_access"][0]["repo_read"] is True
    finally:
        peer.close()


@pytest.mark.parametrize("valid", [False, True])
def test_gitlab_fixed_header_count_retains_unknown_or_exact_visible_count(valid: bool) -> None:
    peer = _peer()
    try:
        record = _run([peer], valid=valid, count_only=True)[0]
        assert record["token_valid"] is None
        assert record["custom_header_projects_count"] == (3 if valid else None)
        assert record["token_projects_count"] is None
        assert record["public_projects_source"] == "custom_headers"
    finally:
        peer.close()


@pytest.mark.parametrize("valid", [False, True])
def test_gitlab_matching_private_token_retains_its_own_protected_verdict(valid: bool) -> None:
    peer = _peer()
    try:
        record = _run([peer], valid=valid, matching=True)[0]
        assert record["token_valid"] is valid
        assert record["token_user"] is not None if valid else record["token_user"] is None
        assert record["public_projects_source"] == "custom_headers"
        assert record["open_endpoints"] == []
    finally:
        peer.close()


@pytest.mark.parametrize("reverse", [False, True])
def test_gitlab_header_catalogues_are_target_local(reverse: bool) -> None:
    peers = [_peer(), _peer("limited")]
    allowed_port, denied_port = peers[0].port, peers[1].port
    try:
        if reverse:
            peers.reverse()
        rows = _run(peers, valid=True)
        assert {r["port"] for r in rows} == {p.port for p in peers}
        assert all(r["token_valid"] is None for r in rows)
        by_port = {r["port"]: r for r in rows}
        assert len(by_port[allowed_port]["custom_header_projects"]) == 1
        assert by_port[denied_port]["custom_header_projects"] is None
        assert by_port[denied_port]["custom_header_projects_error"]
    finally:
        for p in peers:
            p.close()


def test_gitlab_discovery_reads_private_catalogue_under_fixed_header_without_accepting_candidate(
    monkeypatch: Any,
) -> None:
    seen = []

    def request(_host: str, _port: int, _method: str, path: str, _timeout: float, **kw: Any) -> Any:
        seen.append(path)
        parsed = urlsplit(path)
        if parsed.path == "/api/v4/projects":
            return (
                200,
                json.dumps(
                    []
                    if parse_qs(parsed.query).get("visibility") == ["public"]
                    else [{"id": 7, "path_with_namespace": "team/private"}]
                ).encode(),
                {},
                None,
            )
        return 403, b'{"message":"403 Forbidden"}', {}, None

    monkeypatch.setattr(actions, "_http_request", request)
    ctx = SimpleNamespace(
        host="localhost",
        port=80,
        args=SimpleNamespace(timeout=1, discover_time=5),
        credential=SimpleNamespace(token="not-the-header-token"),
        lifecycle_state=SimpleNamespace(http=None),
        live_emit=lambda _: None,
    )
    record = {
        "token_valid": None,
        "public_projects": [],
        "https": False,
        "project_filters": [],
        "http_auth_context": {"source": "custom_headers"},
    }
    collector = DiscoveryCollector("gitlab", ctx, record)
    with custom_http_headers([("PRIVATE-TOKEN", "fixed")]):
        discover_gitlab_sources(ctx, record, collector)
    result = collector.result()
    assert any("/projects/7/" in p for p in seen), "private visible project was filtered out as if anonymous"
    assert all("visibility=public" not in p for p in seen if urlsplit(p).path == "/api/v4/projects")
    assert record["token_valid"] is None and result["status"] == "partial"


@pytest.mark.parametrize("carrier", ["PRIVATE-TOKEN", "Cookie"])
def test_gitlab_web_identity_from_fixed_carrier_does_not_confirm_pair(monkeypatch: Any, carrier: str) -> None:
    from redposture_core.clients.http_api import HttpResponse
    from tests.test_gitlab_login_fault_classification import FORM

    calls = []

    class Pool:
        def request_once(self, method: str, url: str, **kw: Any) -> Any:
            calls.append((method, url))
            if len(calls) == 1:
                return HttpResponse(200, FORM, {"Set-Cookie": "_gitlab_session=before"})
            if len(calls) == 2:
                return HttpResponse(302, b"", {"Location": "/", "Set-Cookie": "_gitlab_session=after"})
            return HttpResponse(200, json.dumps({"id": 7, "username": "alice", "state": "active"}).encode(), {})

    state = actions.GitLabLifecycleState(http=Pool(), host="localhost", port=80, scheme="http")
    ctx = SimpleNamespace(host="localhost", port=80, args=SimpleNamespace(timeout=1), lifecycle_state=state)
    with custom_http_headers([(carrier, "_gitlab_session=fixed" if carrier == "Cookie" else "fixed")]):
        valid, error = actions.verify_gitlab_web_credentials(ctx, "alice", "not-the-session-password")
    assert valid is None and "custom HTTP authentication headers" in str(error)
    assert len(calls) == 3


def test_gitlab_web_cookie_override_cannot_turn_login_feedback_into_pair_rejection() -> None:
    from redposture_core.clients.http_api import HttpResponse
    from tests.test_gitlab_login_fault_classification import FORM

    class Pool:
        calls = 0

        def request_once(self, method: str, url: str, **kw: Any) -> Any:
            self.calls += 1
            return (
                HttpResponse(200, FORM, {"Set-Cookie": "_gitlab_session=before"})
                if self.calls == 1
                else HttpResponse(422, b'<div class="flash-alert">Invalid Login or password.</div>' + FORM, {})
            )

    state = actions.GitLabLifecycleState(http=Pool(), host="localhost", port=80, scheme="http")
    ctx = SimpleNamespace(host="localhost", port=80, args=SimpleNamespace(timeout=1), lifecycle_state=state)
    with custom_http_headers([("Cookie", "_gitlab_session=fixed")]):
        valid, error = actions.verify_gitlab_web_credentials(ctx, "alice", "candidate")
    assert valid is None and "custom HTTP authentication headers" in str(error)


def test_gitlab_header_catalogue_text_does_not_claim_public_or_candidate_access(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from redposture_core.console import Console

    record = {
        "host": "localhost",
        "port": 80,
        "is_gitlab": True,
        "gitlab_surface": "web",
        "status": "detected",
        "http_auth_context": {"source": "custom_headers"},
        "public_projects_source": "custom_headers",
        "public_projects_count": 0,
        "custom_header_projects_count": 3,
        "token_projects_count": None,
        "token_provided": True,
        "token_valid": None,
        "provided_credentials_ok": None,
        "credential_verification_reason": "full upstream reason " + "x" * 240,
    }
    lines = render._format_detail_records(record, "txt")
    assert any("HTTP Header Projects (projects:3)" in line for line in lines)
    assert any("Public Projects (context:custom HTTP headers) (projects:0)" in line for line in lines)
    assert not any("Token Projects" in line or "[+] public access" in line for line in lines)
    summary = render._format_record(record, "txt")
    assert "[*] token auth unverified (reason:custom HTTP authentication headers)" in summary
    for line in lines + [summary]:
        assert render._render_colored_gitlab_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out + json.dumps(record)
    assert render._render_colored_gitlab_line(Console(no_color=False), summary)
    assert "\x1b[1;38;5;208m" in capsys.readouterr().out


def test_gitlab_selected_identity_does_not_inherit_last_attempt_verdict(monkeypatch: Any) -> None:
    state = actions.GitLabLifecycleState(token_valid=False, token_error="last rejected")
    ctx = SimpleNamespace(
        host="localhost",
        port=80,
        args=SimpleNamespace(timeout=1),
        credential=SimpleNamespace(token="selected"),
        lifecycle_state=state,
    )
    calls = []

    def counts(*a: Any, **kw: Any) -> Any:
        calls.append(kw.get("token"))
        return 2, None

    monkeypatch.setattr(actions, "_count_projects", counts)
    result = actions.collect_gitlab_data(
        ctx,
        {"token_valid": True, "token_capability": "identity", "https": False},
        {"count_only": True, "project_filters": [], "clone": False, "clone_dir": "/unused"},
    )
    assert calls == [None, "selected"] and result["token_projects_count"] == 2


@pytest.mark.parametrize("custom", [False, True])
def test_gitlab_denied_public_catalogue_does_not_print_confirmed_zero(monkeypatch: Any, custom: bool) -> None:
    state = actions.GitLabLifecycleState()
    ctx = SimpleNamespace(
        host="localhost",
        port=80,
        args=SimpleNamespace(timeout=1),
        credential=SimpleNamespace(token="candidate"),
        lifecycle_state=state,
    )
    monkeypatch.setattr(actions, "_paginate_projects", lambda *a, **k: (None, "authentication required"))
    from contextlib import nullcontext

    with custom_http_headers([("PRIVATE-TOKEN", "fixed")]) if custom else nullcontext():
        record = actions.collect_gitlab_data(
            ctx,
            {
                "host": "localhost",
                "port": 80,
                "gitlab_surface": "web",
                "status": "detected",
                "https": False,
                "token_valid": None,
            },
            {"project_filters": ["platform/api"], "clone": False, "clone_dir": "/unused"},
        )
    assert record["public_projects"] is None
    lines = render._format_detail_records(record, "txt")
    assert not any("[+] public access" in s or "[+] HTTP header access" in s for s in lines)
    assert not any("projects:0" in s for s in lines)


@pytest.mark.parametrize("correct_first", [True, False])
def test_gitlab_two_tokens_keep_each_candidate_input_and_verdict(correct_first: bool) -> None:
    from dataclasses import replace

    from redposture_core.stage_runtime import AuditCredentialRun

    peer = _peer()
    runner = None
    tokens = [profile_token("gitlab", "valid"), profile_token("gitlab", "invalid")]
    if not correct_first:
        tokens.reverse()
    try:
        args = parse_args(
            ["gitlab", "-t", f"http://127.0.0.1:{peer.port}", "--timeout", "1", "--workers", "1", "--defcreds"]
        )
        plan = replace(
            stage.build_gitlab_plan(args),
            credential_runs=tuple(AuditCredentialRun(token=t, source="web_token") for t in tokens),
        )
        runner = AuditCommandRunner(args=args, spec=stage.build_gitlab_spec(args), emit_line=lambda _: None)
        with custom_http_headers([("PRIVATE-TOKEN", profile_token("gitlab", "invalid"))]):
            record = runner.run_plan(plan).records[0]
        attempts = record["attempted_credentials"]
        assert len(attempts) == 2 and [a["token"] for a in attempts] == tokens
        assert {a["token"]: a["token_valid"] for a in attempts} == {
            profile_token("gitlab", "valid"): None,
            profile_token("gitlab", "invalid"): False,
        }
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        peer.close()


def test_gitlab_partial_header_inventory_is_not_rendered_as_complete() -> None:
    record = {
        "host": "localhost",
        "port": 80,
        "is_gitlab": True,
        "gitlab_surface": "web",
        "status": "detected",
        "http_auth_context": {"source": "custom_headers"},
        "public_projects": None,
        "token_projects": None,
        "custom_header_projects": [{"id": 1, "path_with_namespace": "team/app"}],
        "custom_header_projects_error": "partial: unexpected API status=503",
    }
    lines = render._format_detail_records(record, "txt")
    assert any("HTTP Header Projects (projects:1+)" in line for line in lines)
    assert any("503" in line for line in lines)
    assert not any(line.endswith("HTTP Header Projects (projects:1)") for line in lines)


def test_gitlab_unverified_web_pair_remains_identifiable_in_text() -> None:
    record = {
        "host": "localhost",
        "port": 80,
        "status": "detected",
        "http_auth_context": {"source": "custom_headers"},
        "provided_credentials_ok": None,
        "provided_username": "alice",
        "provided_password": "candidate",
    }
    line = render._format_record(record, "txt")
    assert "[*] alice:candidate (unverified:custom HTTP authentication headers)" in line
    assert "[+]" not in line and "[-]" not in line


def test_gitlab_completed_header_endpoints_are_visible_under_their_own_heading() -> None:
    record = {
        "host": "localhost",
        "port": 80,
        "is_gitlab": True,
        "gitlab_surface": "web",
        "status": "detected",
        "http_auth_context": {"source": "custom_headers"},
        "open_endpoints": [],
        "public_projects": None,
        "custom_header_endpoints": [{"path": "/-/health", "status": 200}],
    }
    lines = render._format_detail_records(record, "txt")
    assert any("HTTP Header Endpoints (endpoints:1)" in line for line in lines)
    assert any("/-/health status=200" in line for line in lines)
    assert not any("[*] Open Endpoints" in line for line in lines)


@pytest.mark.parametrize("custom", [False, True])
@pytest.mark.parametrize(
    "payload", [None, {}, {"message": "gateway authentication required"}, {"error": "upstream_unavailable"}]
)
def test_gitlab_generic_proxy_401_is_not_native_token_rejection(monkeypatch: Any, custom: bool, payload: Any) -> None:
    from contextlib import nullcontext

    monkeypatch.setattr(actions, "_api_get_json", lambda *a, **k: (401, payload, {}, None))
    ctx = SimpleNamespace(
        host="localhost",
        port=80,
        args=SimpleNamespace(timeout=1),
        credential=SimpleNamespace(token="candidate"),
        lifecycle_state=actions.GitLabLifecycleState(),
    )
    with custom_http_headers([("PRIVATE-TOKEN", "candidate")]) if custom else nullcontext():
        record = actions.authenticate_gitlab(
            ctx, {"host": "localhost", "port": 80, "is_gitlab": True, "https": False}, {"project_filters": []}
        )
    assert record["token_valid"] is None and record["status"] == "detected"
    assert "401" in record["token_projects_error"]
    assert record["token_user"] is None
