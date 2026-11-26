"""Automatic Jupyter proof keeps transport context and explains inconclusive results."""

import json

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse, current_http_target_binding
from redposture_core.modules.jupyter import execution
from redposture_core.modules.jupyter.stage import build_jupyter_spec
from redposture_core.modules.rce_probe import probe_execution
from redposture_core.targeting import ScanTargetSpec
from tests.test_nomad_jupyter_execute import PRIOR, context


def test_probe_keeps_redirect_mount_and_requested_timeout(monkeypatch):
    args = parse_args(["jupyter", "-t", "https://example.test/proxy/lab"])
    ctx = context(lambda *_: (404, {}))
    ctx.args = args
    ctx.target = ScanTargetSpec(host="example.test", scheme="https", path="/proxy/lab")
    ctx.lifecycle_state._http_effective_base_path = "/redirected/user/qa"
    seen = []

    def execute(current, prior):
        seen.append((current.args.execute_timeout, current_http_target_binding().base_path))
        return {"executed": True, "exit_code": 0, "stdout": current.args.execute[5:] + "\n"}

    monkeypatch.setattr(execution, "execute", execute)
    record = AuditRecord.from_mapping({**PRIOR, "is_jupyter": True}, module="jupyter", service="jupyter")
    result = build_jupyter_spec(args).rce_probe(ctx, record)
    assert result.extra["rce"] is True
    assert seen == [(30.0, "/redirected/user/qa")]
    assert args.execute is None


def test_probe_preserves_complete_error_and_cleanup():
    ctx = context(lambda *_: (404, {}))
    detail = "WebSocket handshake failed: " + "x" * 400
    record = AuditRecord.from_mapping(PRIOR, module="jupyter", service="jupyter")
    result = probe_execution(
        ctx,
        record,
        None,
        lambda *_: {
            "execution": {"executed": False, "error": detail, "cleanup": "failed", "cleanup_error": "HTTP 500"}
        },
        stateful=False,
    )
    assert result.extra["rce"] is None
    assert result.extra["rce_probe_error"] == detail
    assert result.extra["rce_probe_cleanup"] == "failed"
    assert result.extra["rce_probe_cleanup_error"] == "HTTP 500"


@pytest.mark.parametrize("exit_code,stdout", [(7, "REDPOSTURE_RCE_fixed\n"), (0, "echo REDPOSTURE_RCE_fixed\n")])
def test_echoed_input_or_failed_exit_is_not_proof(monkeypatch, exit_code, stdout):
    from redposture_core.modules import rce_probe

    monkeypatch.setattr(rce_probe.secrets, "token_hex", lambda _: "fixed")
    record = AuditRecord.from_mapping(PRIOR, module="jupyter", service="jupyter")
    output = probe_execution(
        context(lambda *_: (404, {})),
        record,
        None,
        lambda *_: {"executed": True, "exit_code": exit_code, "stdout": stdout},
        stateful=False,
    )
    assert output.extra["rce"] is None


def test_auto_probe_chooses_available_python_kernel(monkeypatch):
    calls = []

    def handler(method, path, body):
        if path == "/api/kernelspecs":
            return 200, {
                "default": "ir",
                "kernelspecs": {"ir": {"spec": {"language": "R"}}, "qa-python": {"spec": {"language": "python"}}},
            }
        return 404, {}

    ctx = context(handler, _rce_probe=True)

    def kernel(current, prior, output):
        calls.append(current.args.kernel)
        return {**output, "executed": True}

    monkeypatch.setattr(execution, "_kernel", kernel)
    execution.execute(ctx, PRIOR)
    assert calls == ["qa-python"]
    assert ctx.args.kernel == "python3"


@pytest.mark.parametrize("status", [401, 403, 404, 405, 501])
def test_two_definitively_unavailable_surfaces_are_false(status):
    ctx = context(lambda *_: (status, {}), _rce_probe=True)
    record = AuditRecord.from_mapping(PRIOR, module="jupyter", service="jupyter")
    output = probe_execution(
        ctx, record, None, lambda current, prior, _: execution.execute(current, prior), stateful=False
    )
    assert output.extra["rce"] is False


def test_failed_stream_does_not_fallback_or_lose_cleanup(monkeypatch):
    def handler(method, path, body):
        if method == "POST":
            return 201, {"id": "owned"}
        return 204, {}

    ctx = context(handler, _rce_probe=True)
    monkeypatch.setattr(execution, "open_ws", lambda *_: (_ for _ in ()).throw(TimeoutError("stream timed out")))
    output = execution.execute(ctx, PRIOR)
    assert output["error"] == "stream timed out"
    assert output["cleanup"] == "complete"
    assert sum(row[0] == "POST" for row in ctx.lifecycle_state.http.calls) == 1


def test_kernel_creation_uses_probe_timeout():
    ctx = context(lambda *_: (403, {}), _rce_probe=True, execute_timeout=30)
    execution.execute(ctx, PRIOR)
    post = next(row for row in ctx.lifecycle_state.http.calls if row[0] == "POST")
    assert post[3]["timeout"] == 30


def test_explicit_kernel_is_not_replaced_by_discovery(monkeypatch):
    args = parse_args(["jupyter", "-t", "localhost", "--kernel", "python3"])
    assert args._jupyter_kernel_explicit is True
    ctx = context(lambda *_: (404, {}), _rce_probe=True, _jupyter_kernel_explicit=True)
    seen = []
    monkeypatch.setattr(execution, "_kernel", lambda current, prior, output: seen.append(current.args.kernel) or output)
    execution.execute(ctx, PRIOR)
    assert seen == ["python3"]
    assert not any(row[1] == "/api/kernelspecs" for row in ctx.lifecycle_state.http.calls)


def test_safe_api_redirect_pins_subsequent_detection_requests():
    from redposture_core.modules.jupyter.actions import detect_record

    def handler(method, path, body):
        if path == "/api":
            return HttpResponse(
                200,
                b'{"version":"2.17.0"}',
                {},
                final_url="http://127.0.0.1:8888/user/qa/api",
                request_url="http://127.0.0.1:8888/api",
                redirect_history=("http://127.0.0.1:8888/api",),
            )
        if path == "/user/qa/api/status":
            return 200, {"connections": 0, "kernels": 0, "started": "now", "last_activity": "now"}
        if path in {"/user/qa/api/kernels", "/user/qa/api/terminals"}:
            return 200, []
        return 404, {}

    record = detect_record(context(handler))
    assert record["is_jupyter"] is True
    assert record["api_endpoint"] == "http://127.0.0.1:8888/user/qa"
    assert record["auth_required"] is False


def test_token_can_be_verified_when_status_api_is_unavailable():
    from types import SimpleNamespace

    from redposture_core.modules.jupyter.actions import auth_record

    ctx = context(lambda *_: (404, {}))
    ctx.credential = SimpleNamespace(token="qa-token")

    def handler(method, path, body):
        if path == "/api/me":
            headers = ctx.lifecycle_state.http.calls[-1][3]["headers"]
            if headers.get("Authorization") == "token qa-token":
                return 200, {"identity": {"username": "qa"}}
            return 403, {"message": "Forbidden", "reason": None}
        return 404, {}

    ctx.lifecycle_state.http.handler = handler
    output = auth_record(ctx, {**PRIOR, "auth_required": None, "status": "detected"})
    assert output["token_valid"] is True


@pytest.mark.parametrize("auth_required", [None, False])
def test_public_identity_api_cannot_verify_an_arbitrary_token(auth_required):
    from types import SimpleNamespace

    from redposture_core.modules.jupyter.actions import auth_record

    ctx = context(lambda *_: (200, {"identity": {"username": "anonymous"}}))
    ctx.credential = SimpleNamespace(token="arbitrary-token")
    output = auth_record(ctx, {**PRIOR, "auth_required": auth_required})
    assert output["token_valid"] is None


@pytest.mark.parametrize("verdict,color", [(True, "true_red"), (False, "bright_green"), (None, "orange")])
def test_rce_palette_and_plain_storage(verdict, color, capsys, monkeypatch):
    from redposture_core.console import _COLORS, Console
    from redposture_core.modules.jupyter import render
    from redposture_core.rendering import normalize_report_line_for_storage

    record = {"host": "localhost", "port": 8888, "is_jupyter": True, "rce": verdict, "version": "2.17.0"}
    line = render._format_detect_record(record, "txt")
    console = Console()
    monkeypatch.setattr(console, "_use_color", lambda _: True)
    render._render_colored_jupyter_line(console, line)
    assert "\x1b[" + _COLORS[color] + "mrce:" in capsys.readouterr().out
    render._render_colored_jupyter_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    assert "\x1b" not in normalize_report_line_for_storage(line)
    assert "\x1b" not in json.dumps(record)


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_aliases_publish_one_service_record_and_one_proof(monkeypatch, tmp_path, fmt):
    from dataclasses import replace

    from redposture_core.modules.jupyter.stage import build_jupyter_plan
    from redposture_core.stage_runtime import AuditCommandRunner

    path = tmp_path / ("result." + fmt)
    args = parse_args(
        ["jupyter", "-t", "https://qa/qa/lab,https://qa/qa/tree", "--no-color", "-f", fmt, "-o", str(path)]
    )
    calls = []

    def detect(ctx):
        return AuditRecord(
            host=ctx.host,
            port=ctx.port,
            module="jupyter",
            service="jupyter",
            status="open_no_auth",
            auth_required=False,
            extra={"is_jupyter": True, "version": "2.17.0", "api_endpoint": "https://qa/qa"},
        )

    def execute(ctx, prior):
        calls.append(ctx.args.execute)
        return {"executed": True, "exit_code": 0, "stdout": ctx.args.execute[5:] + "\n", "cleanup": "complete"}

    monkeypatch.setattr(execution, "execute", execute)
    spec = replace(build_jupyter_spec(args), detect=detect)
    emitted = []
    result = AuditCommandRunner(args=args, spec=spec, emit_line=emitted.append).run_plan(build_jupyter_plan(args))
    assert result.detected_count == 1 and len(calls) == 1
    text = path.read_text()
    assert "\x1b" not in text + "\n".join(emitted)
    if fmt == "txt":
        assert text.count("Jupyter Server") == 1
        assert "(rce:True)" in text and "rce_probe" not in text
    else:
        assert len(text.splitlines()) == 1
        assert json.loads(text)["rce"] is True
