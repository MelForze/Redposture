"""PREPARED ONLY: parent must review/lease before copying into tests or running.

Local HTTP wire fixture tests target/surface orchestration, not native MinIO.
The two-port reproduction is structurally the user's explicit API+Console case.
The unrelated discover reader is replaced only with a counted no-I/O data hook.
"""

from __future__ import annotations

import json
import threading
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from redposture_core import stage_runtime, web_panels
from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.console import Console
from redposture_core.modules.minio import actions
from redposture_core.modules.minio.stage import build_minio_plan, build_minio_spec
from redposture_core.stage_runtime import AuditCommandRunner
from redposture_core.target_identity import ConfirmedTargetClaims, confirmed_target_key
from redposture_core.targeting import ScanTargetSpec
from tests.application_markup import application_page
from tests.test_minio_console_redirect_integration import _ApiHandler, _BaseHandler, _Server


@pytest.mark.parametrize(
    "status,body,headers",
    [
        (403, b"<html>Access denied by reverse proxy</html>", {"Content-Type": "text/html"}),
        (403, b'{"message":"console access denied by policy"}', {"Content-Type": "application/json"}),
        (401, b"", {}),
    ],
    ids=["proxy_html", "console_policy_denial", "empty_unauthorized"],
)
def test_console_generic_denial_does_not_prove_incorrect_secret(monkeypatch, status, body, headers):
    calls = []
    monkeypatch.setattr(web_panels, "_panel_http_scope", lambda *_a, **_k: nullcontext(object()))
    monkeypatch.setattr(
        web_panels,
        "_post",
        lambda *_a, **_k: calls.append("POST") or HttpResponse(status, body, headers),
    )
    monkeypatch.setattr(web_panels, "_get", lambda *_a, **_k: pytest.fail("no session without own cookie"))
    ctx = SimpleNamespace(credential=SimpleNamespace(username="qa-key", password="qa-secret"))
    result = web_panels.authenticate_panel(
        ctx,
        {"surface": "ui", "ui_product": "minio_console", "ui": {"endpoint": "http://qa.invalid:9001"}},
    )
    assert calls == ["POST"]
    assert result["provided_credentials_ok"] is None
    assert result["ui"]["credential_state"] == "unverified"
    assert result["status"] != "invalid_credentials"


class _RecognizableConsole(_BaseHandler):
    def version_string(self):
        return "MinIO Console"

    def do_GET(self):
        self.server.calls.append((self.path, self.headers.get("Authorization", "")))
        if self.path == "/":
            self.reply(200, application_page("minio").encode())
        elif self.path == "/api/v1/session":
            self.reply(403, b'{"message":"invalid session"}')
        elif self.path == "/api/v1/buckets":
            self.reply(403, b'{"message":"not authenticated"}')
        else:
            self.reply(404)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        assert self.path == "/api/v1/login"
        assert json.loads(body) == {"accessKey": "minioadmin", "secretKey": "minioadmin"}
        self.server.calls.append((self.path, self.headers.get("Authorization", "")))
        self.reply(403, b"<html>Console login forbidden by gateway</html>")


@pytest.mark.parametrize("targets", ["both_api_first", "both_console_first", "console_only"])
def test_explicit_console_and_api_share_one_s3_audit_but_console_only_keeps_fallback(monkeypatch, request, targets):
    api = _Server(_ApiHandler)
    console = _Server(_RecognizableConsole)
    api.console_url = f"http://127.0.0.1:{console.server_port}/"
    monkeypatch.setattr(actions, "_CONSOLE_API_CANDIDATE_PORTS", (api.server_port,))
    monkeypatch.setitem(web_panels.UI_PORTS, "minio", (*web_panels.UI_PORTS["minio"], console.server_port))
    data_calls = []
    claim_trace = []
    actual_key = stage_runtime.confirmed_target_key

    def observed_key(record, target, state):
        key = actual_key(record, target, state)
        claim_trace.append(
            {
                "host": record.host,
                "port": record.port,
                "surface": record.extra.get("surface"),
                "hint": target.surface_hint if target else None,
                "api_endpoint": record.extra.get("api_endpoint"),
                "key": key,
            }
        )
        return key

    monkeypatch.setattr(stage_runtime, "confirmed_target_key", observed_key)

    def counted_data(ctx, prior):
        client = actions._client_for(ctx, ctx.credential)
        data_calls.append((ctx.host, ctx.port, client.base_url, ctx.credential.username, ctx.credential.password))
        return {**prior, "discover_status": "complete", "discover_findings": [], "discover_objects": 0}

    monkeypatch.setattr(actions, "data_record", counted_data)
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (api, console)]
    for thread in threads:
        thread.start()
    try:
        explicit = (
            f"127.0.0.1:{api.server_port},127.0.0.1:{console.server_port}"
            if targets.startswith("both")
            else f"127.0.0.1:{console.server_port}"
        )
        if targets == "both_console_first":
            explicit = ",".join(reversed(explicit.split(",")))
        args = parse_args(
            [
                "minio",
                "-t",
                explicit,
                "-u",
                "minioadmin",
                "-p",
                "minioadmin",
                "--discover",
                "--timeout",
                "1",
                "--retries",
                "0",
                "--format",
                "json",
            ]
        )
        output = []
        runner = AuditCommandRunner(args=args, spec=build_minio_spec(args), emit_line=output.append)
        result = runner.run_plan(build_minio_plan(args))
        rows = list(result.records)
        request.node.user_properties.append(("minio_claim_trace", json.dumps(claim_trace)))
        request.node.user_properties.append(("logical_inputs", explicit))
        api_claims = [row for row in claim_trace if row["api_endpoint"] == f"http://127.0.0.1:{api.server_port}"]
        assert len(api_claims) == (2 if targets.startswith("both") else 1)
        assert all(row["key"] == api_claims[0]["key"] for row in api_claims)
        ui = [r for r in rows if r.get("surface") == "ui" and r.get("ui_product") == "minio_console"]
        api_rows = [
            r
            for r in rows
            if r.get("surface") != "ui" and r.get("api_endpoint") == f"http://127.0.0.1:{api.server_port}"
        ]
        assert len(ui) == 1
        assert ui[0]["port"] == console.server_port
        # UI failure is not overwritten with the independent S3 success.
        # Negative login interpretation has its own direct regression above;
        # do not mask the independent routing/data-count baseline with it.
        assert ui[0].get("provided_credentials_ok") is not True
        assert len(data_calls) == 1  # May already pass through command-local confirmed-target claims.
        assert len(api_rows) == 1
        assert data_calls[0][2:] == (f"http://127.0.0.1:{api.server_port}", "minioadmin", "minioadmin")
        assert api_rows[0]["provided_credentials_ok"] is True
        if targets.startswith("both"):
            assert api_rows[0]["port"] == api.server_port
        else:
            # Preserve the existing real-Console-only companion recovery, not
            # just the old fixture whose Console fingerprint cannot verify.
            assert api_rows[0]["port"] == console.server_port
            assert api_rows[0]["console_endpoint"] == f"http://127.0.0.1:{console.server_port}"
        assert all(not authorization for _path, authorization in console.calls)
    finally:
        for server in (api, console):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=3)


@pytest.mark.parametrize("distinction", ["same_api", "other_port", "other_mount", "other_scheme", "other_query"])
def test_confirmed_minio_claim_keys_keep_distinct_resolved_routes(distinction):
    # Canonical-key inputs model already-confirmed detector routes. They do not
    # supply a fingerprint or an auth proof; actual wire flow is covered above.
    left_endpoint = "http://qa.invalid:9000/root"
    right_endpoint = {
        "same_api": left_endpoint,
        "other_port": "http://qa.invalid:19000/root",
        "other_mount": "http://qa.invalid:9000/other",
        "other_scheme": "https://qa.invalid:9000/root",
        "other_query": left_endpoint,
    }[distinction]
    left = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 9000, "status": "detected", "api_endpoint": left_endpoint},
        module="minio",
        service="minio",
    )
    right = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 9001, "status": "detected", "api_endpoint": right_endpoint},
        module="minio",
        service="minio",
    )
    left_target = ScanTargetSpec("qa.invalid", explicit_port=9000)
    right_target = ScanTargetSpec(
        "qa.invalid",
        explicit_port=9001,
        query="tenant=other" if distinction == "other_query" else "",
        surface_hint="backend",
    )
    left_key = confirmed_target_key(left, left_target, None)
    right_key = confirmed_target_key(right, right_target, None)
    assert (left_key == right_key) is (distinction == "same_api")
    claims = ConfirmedTargetClaims()
    try:
        assert claims.claim(left_key) is True
        assert claims.claim(right_key) is (distinction != "same_api")
    finally:
        claims.close()


@pytest.mark.parametrize(
    "case,post,session,expected,calls_expected",
    [
        (
            "denied_login_with_cookie",
            HttpResponse(403, b"denied", {"Set-Cookie": "sid=own"}),
            HttpResponse(200, b'{"status":"ok"}', {}),
            None,
            1,
        ),
        (
            "unauthorized_login_with_cookie",
            HttpResponse(401, b"denied", {"Set-Cookie": "sid=own"}),
            HttpResponse(200, b'{"accessKey":"qa-key"}', {}),
            None,
            1,
        ),
        (
            "failed_login_with_cookie",
            HttpResponse(500, b"upstream failure", {"Set-Cookie": "sid=own"}),
            HttpResponse(200, b'{"status":"ok"}', {}),
            None,
            1,
        ),
        ("native_opaque_invalid_login", HttpResponse(401, b'{"message":"invalid login"}', {}), None, None, 1),
        (
            "native_no_content_success",
            HttpResponse(204, b"", {"Set-Cookie": "sid=own"}),
            HttpResponse(200, b'{"status":"ok"}', {}),
            True,
            2,
        ),
        (
            "identity_success",
            HttpResponse(200, b"", {"Set-Cookie": "sid=own"}),
            HttpResponse(200, b'{"accessKey":"qa-key"}', {}),
            True,
            2,
        ),
        (
            "denied_session_with_ok_shape",
            HttpResponse(204, b"", {"Set-Cookie": "sid=own"}),
            HttpResponse(403, b'{"status":"ok","accessKey":"qa-key"}', {}),
            None,
            2,
        ),
        (
            "failed_session_with_ok_shape",
            HttpResponse(204, b"", {"Set-Cookie": "sid=own"}),
            HttpResponse(503, b'{"status":"ok"}', {}),
            None,
            2,
        ),
        ("truncated_login", HttpResponse(204, b"partial", {"Set-Cookie": "sid=own"}, truncated=True), None, None, 1),
        ("reset_login", HttpResponse(0, b"partial", {}, error="connection reset"), None, None, 1),
        (
            "truncated_session",
            HttpResponse(204, b"", {"Set-Cookie": "sid=own"}),
            HttpResponse(200, b'{"status":"ok"}', {}, truncated=True),
            None,
            2,
        ),
        (
            "reset_session",
            HttpResponse(204, b"", {"Set-Cookie": "sid=own"}),
            HttpResponse(200, b'{"status":"ok"}', {}, error="connection reset"),
            None,
            2,
        ),
        ("rate_limited", HttpResponse(429, b"Too many requests", {}), None, None, 1),
    ],
    ids=lambda v: v if isinstance(v, str) else None,
)
def test_console_login_and_session_need_their_own_successful_completed_response(
    monkeypatch, case, post, session, expected, calls_expected
):
    calls = []
    monkeypatch.setattr(web_panels, "_panel_http_scope", lambda *_a, **_k: nullcontext(object()))
    monkeypatch.setattr(web_panels, "_post", lambda *_a, **_k: calls.append("POST") or post)

    def own_session(_pool, _base, path, *, headers):
        calls.append("GET")
        assert session is not None
        assert path == "/api/v1/session" and headers == {"Cookie": "sid=own"}
        return session

    monkeypatch.setattr(web_panels, "_get", own_session)
    record = {
        "host": "qa.invalid",
        "port": 9001,
        "surface": "ui",
        "ui_product": "minio_console",
        "auth_required": True,
        "ui": {"endpoint": "http://qa.invalid:9001", "auth_required": True},
    }
    before = json.loads(json.dumps(record))
    result = web_panels.authenticate_panel(
        SimpleNamespace(credential=SimpleNamespace(username="qa-key", password="qa-secret")), record
    )
    assert record == before
    assert result["provided_credentials_ok"] is expected
    assert len(calls) == calls_expected
    assert result["auth_required"] is result["ui"]["auth_required"] is True
    assert result["ui"]["credential_state"] == (
        "valid" if expected else "rate_limited" if case == "rate_limited" else "unverified"
    )


def test_console_unknown_reason_full_in_debug_json_but_compact_plain_and_colored_text(monkeypatch, capsys):
    from tests.test_registry_product_output_style import _RecordingConsole

    body = "long-own-gateway-reason-" * 200 + "\x1b[31mend"
    debug = []
    monkeypatch.setattr(web_panels, "_panel_http_scope", lambda *_a, **_k: nullcontext(object()))
    monkeypatch.setattr(web_panels, "_post", lambda *_a, **_k: HttpResponse(403, body.encode(), {}))
    ctx = SimpleNamespace(credential=SimpleNamespace(username="qa-key", password="qa-secret"), debug_emit=debug.append)
    result = web_panels.authenticate_panel(
        ctx,
        {
            "host": "qa.invalid",
            "port": 9001,
            "surface": "ui",
            "ui_product": "minio_console",
            "auth_required": True,
            "ui": {"endpoint": "http://qa.invalid:9001", "auth_required": True},
        },
    )
    assert result["provided_credentials_ok"] is None
    detail = json.loads(result["ui"]["credential_proof"].split(": ", 1)[1])
    assert detail["status"] == 403 and detail["body"] == body and detail["phase"] == "login"
    assert len(debug) == 1 and result["ui"]["credential_proof"] in debug[0]
    # This is the caller's own pair projection, not a fabricated API verdict.
    result.update(provided_username="qa-key", provided_password="qa-secret")
    text = "\n".join(web_panels.render_panel(result, "MINIO"))
    assert "[*] qa-key:qa-secret (unverified:Console login unavailable) (UI)" in text
    assert "auth required:True" in text and "long-own-gateway-reason" not in text
    assert "\x1b" not in text and "\x1b" not in json.dumps(result) and "\x1b" not in debug[0]
    console = _RecordingConsole()
    line = next(line for line in text.splitlines() if "qa-key:qa-secret" in line)
    assert web_panels.colorize_panel_line(console, line, "MINIO")
    assert ("unverified:Console login unavailable", "orange") in console.paint_calls
    assert any("qa-key:qa-secret" in value and color == "white" for value, color in console.paint_calls)
    args = parse_args(["minio", "-t", "qa.invalid:9001", "--no-color"])
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert web_panels.colorize_panel_line(Console(no_color=args.no_color), line, "MINIO")
    plain = capsys.readouterr().out
    assert "qa-key:qa-secret" in plain and "\x1b" not in plain
