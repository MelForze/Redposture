"""Fixed Jupyter authentication material is not an anonymous token control."""

from __future__ import annotations

import ipaddress
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.console import Console
from redposture_core.http_headers import custom_http_headers
from redposture_core.modules.jupyter import actions, stage
from redposture_core.stage_runtime import AuditCommandRunner
from scripts.performance_http_fixtures import profile_token, response
from scripts.profile_module_performance import BASE_IP, Fixture
from tests.test_token_audit_modules import STATUS, context


def _replies(status: int = 200) -> dict[str, Any]:
    return {
        "/api": (200, {"version": "2.17.0"}),
        "/api/status": (status, STATUS),
        "/api/kernels": (200, [{"id": "existing", "name": "python3"}]),
        "/api/terminals": (200, []),
        "/login": HttpResponse(200, b'<title>Jupyter</title><form id="login_form"><input name="_xsrf"></form>', {}),
    }


@pytest.mark.parametrize("status", [200, 403, 503])
def test_jupyter_fixed_header_does_not_establish_anonymous_surfaces(status: int) -> None:
    ctx = context(_replies(status))
    with custom_http_headers([("Authorization", "token fixed")]):
        record = actions.detect_record(ctx)
    assert record["is_jupyter"] is True
    assert record["auth_required"] is None and record["anonymous_access"] is None
    assert record["anonymous_kernels_access"] is None and record["anonymous_terminals_access"] is None
    assert record["http_auth_context"]["source"] == "custom_headers"


@pytest.mark.parametrize("status", [429, 500, 503])
def test_jupyter_unavailable_status_does_not_prove_anonymous_denial(status: int) -> None:
    ctx = context(_replies(status))
    record = actions.detect_record(ctx)
    assert record["is_jupyter"] is True
    assert record["auth_required"] is None and record["anonymous_access"] is None
    assert record["anonymous_kernels_access"] is None, "kernels were not requested"
    assert str(status) in record["auth_inference_error"]


@pytest.mark.parametrize("same_value", [True, False])
@pytest.mark.parametrize("status", [200, 403])
def test_jupyter_token_differential_requires_unconfounded_candidate(same_value: bool, status: int) -> None:
    denied = {"message": "Forbidden", "reason": None}
    ctx = context({"/api/status": (status, STATUS if status == 200 else denied), "/api/me": (403, denied)})
    ctx.credential = SimpleNamespace(token="candidate")
    with custom_http_headers([("Authorization", "token " + ("candidate" if same_value else "other"))]):
        record = actions.auth_record(
            ctx, {"api_endpoint": "http://127.0.0.1", "status": "auth_required", "auth_required": True}
        )
    assert record["token_valid"] is ((status == 200) if same_value else None)
    assert record["provided_credentials_ok"] is ((status == 200) if same_value else None)
    # An unverified status response falls back to the separately scoped /api/me.
    selected_identity = not (same_value and status == 200)
    assert record["http_auth_context"]["path"] == ("/api/me" if selected_identity else "/api/status")
    assert record["http_auth_context"]["request_access"] == ("denied" if selected_identity else "allowed")


@pytest.mark.parametrize("valid", [True, False])
def test_jupyter_matching_fixed_header_without_anonymous_control_is_unverified(valid: bool) -> None:
    denied = {"message": "Forbidden", "reason": None}
    ctx = context({"/api/status": (200, STATUS) if valid else (403, denied), "/api/me": (403, denied)})
    ctx.credential = SimpleNamespace(token="candidate")
    with custom_http_headers([("Authorization", "token candidate")]):
        record = actions.auth_record(
            ctx, {"api_endpoint": "http://127.0.0.1", "status": "detected", "auth_required": None}
        )
    assert record["token_valid"] is None and record["credential_state"] == "unverified"


def _run(peers: list[Fixture], *, candidate: bool = True) -> list[dict[str, Any]]:
    argslist = [
        "jupyter",
        "-t",
        ",".join(f"http://127.0.0.1:{peer.port}" for peer in peers),
        "--show-kernels",
        "--show-terminals",
        "--workers",
        "2",
        "--timeout",
        "1",
    ]
    if candidate:
        argslist += ["--token", profile_token("jupyter", "invalid")]
    args = parse_args(argslist)
    assert stage.policy.validate_args(args, Console(no_color=True)) is None
    runner = AuditCommandRunner(args=args, spec=stage.build_jupyter_spec(args), emit_line=lambda _: None)
    try:
        with custom_http_headers([("Authorization", "token " + profile_token("jupyter", "valid"))]):
            result = runner.run_plan(stage.build_jupyter_plan(args))
        assert result.detected_count == len(result.records) == len(peers)
        return list(result.records)
    finally:
        runner._close_all_lifecycle_states()


@pytest.mark.parametrize("candidate", [True, False])
def test_jupyter_header_inventory_is_not_attributed_to_wrong_token(candidate: bool) -> None:
    peer = Fixture(
        "jupyter",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        record = _run([peer], candidate=candidate)[0]
        assert record.get("token_valid") is None and record.get("provided_credentials_ok") is None
        assert record["auth_required"] is None and record["anonymous_access"] is None
        assert record["kernels_access"] == "allowed" and len(record["kernels"]) == 2
        assert record["terminals_access"] == "allowed" and record["terminals"] == []
        assert record["inventory_source"] == "custom_headers"
    finally:
        peer.close()


@pytest.mark.parametrize("allowed_first", [True, False])
def test_jupyter_fixed_header_results_are_target_local(allowed_first: bool) -> None:
    peers = [
        Fixture(
            "jupyter",
            {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
            0,
            False,
            mode="credentials",
            auth_case=kind,
            bind_host="127.0.0.1",
        )
        for kind in ["valid", "invalid"]
    ]
    try:
        records = {record["port"]: record for record in _run(peers if allowed_first else list(reversed(peers)))}
        assert records[peers[0].port]["kernels_access"] == "allowed" and len(records[peers[0].port]["kernels"]) == 2
        assert records[peers[1].port]["kernels_access"] == "denied" and not records[peers[1].port].get("kernels")
        assert all(
            record.get("token_valid") is None and record["anonymous_access"] is None for record in records.values()
        )
    finally:
        for peer in reversed(peers):
            peer.close()


def test_jupyter_late_failure_preserves_completed_surface_catalogues() -> None:
    class LateFault(Fixture):
        status_reads = 0
        after_detect = False

        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            if path == "/api/status":
                self.status_reads += 1
                if self.status_reads > 1:
                    self.after_detect = True
                    return response(503, {"message": "status unavailable"})
            if self.after_detect and path in {"/api/me", "/api/kernels", "/api/terminals"}:
                return response(503, {"message": "late failure"})
            return super()._http_reply(method, path, headers, body, host)

    peer = LateFault(
        "jupyter",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        record = _run([peer])[0]
        assert record.get("token_valid") is None
        assert record["kernels_access"] == "allowed" and len(record["kernels"]) == 2
        assert record["kernels_latest_access"] == "unknown" and record["kernels_partial"] is True
        assert record["terminals_access"] == "allowed" and record["terminals"] == []
        assert record["terminals_latest_access"] == "unknown" and record["terminals_partial"] is True
        assert record["inventory_status"] == "partial"
        assert "503" in record["kernels_error"] and record["kernels_observation_phase"] == "detect"
    finally:
        peer.close()


def test_jupyter_header_partial_inventory_palette_and_plain_output(capsys: pytest.CaptureFixture[str]) -> None:
    from redposture_core.modules.jupyter import render

    class Painter:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str]] = []

        def _paint(self, text: str, color: str, _stream: Any) -> str:
            self.calls.append((text, color))
            return text

        def plain(self, _line: str) -> None:
            pass

    record = {
        "host": "localhost",
        "port": 8888,
        "inventory_requested": ["kernels"],
        "kernels": [{"id": "retained", "name": "python3"}],
        "kernels_access": "allowed",
        "kernels_partial": True,
        "kernels_error": "HTTP 503; full diagnostic " * 100,
    }
    lines = render._format_inventory_records(record, "txt")
    assert "(kernels:1+)" in lines[0]
    assert any(record["kernels_error"] in line for line in lines)
    painter = Painter()
    assert render._render_colored_jupyter_line(painter, lines[0])
    assert any("Kernels Enumeration" in text and color == "white" for text, color in painter.calls)
    assert any("kernels:1+" in text and color == "true_red" for text, color in painter.calls)
    assert render._render_colored_jupyter_line(painter, lines[-1])
    assert any("status:partial" in text and color == "orange" for text, color in painter.calls)
    for line in lines:
        assert render._render_colored_jupyter_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out


@pytest.mark.parametrize(
    "model,expected",
    [
        (
            {
                "default": "python3",
                "kernelspecs": {
                    "python3": {
                        "name": "python3",
                        "spec": {
                            "argv": ["python", "-m", "ipykernel_launcher", "-f", "{connection_file}"],
                            "language": "python",
                            "display_name": "Python 3",
                        },
                        "resources": {},
                    }
                },
            },
            True,
        ),
        ({"default": "python3", "kernelspecs": {}}, False),
        ({"default": "absent", "kernelspecs": {"python3": {}}}, False),
        ({"default": "python3", "kernelspecs": {"python3": {"spec": {"language": "python"}}}}, False),
        ({"ordinary": "foreign API"}, False),
    ],
)
def test_jupyter_authorized_login_redirect_uses_only_typed_kernelspec_fallback(model: Any, expected: bool) -> None:
    replies = _replies(403)
    replies["/login"] = HttpResponse(404, b"<html>ordinary landing page</html>", {})
    replies["/api/kernelspecs"] = (200, model)
    ctx = context(replies)
    with custom_http_headers([("Authorization", "token fixed")]):
        record = actions.detect_record(ctx)
    assert record["is_jupyter"] is expected
    if expected:
        assert "jupyter.kernelspecs" in record["detection_signals"]
        assert record["auth_required"] is None and record["anonymous_access"] is None
    else:
        assert record["detection_status"] != "confirmed"
