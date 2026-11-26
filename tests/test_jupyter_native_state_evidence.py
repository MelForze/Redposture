"""Native Jupyter proofs require complete responses and resource-local actors."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.jupyter import actions
from tests.test_token_audit_modules import context, replies


@pytest.mark.parametrize("surface", ["status", "kernels", "terminals"])
@pytest.mark.parametrize("incomplete", ["transport", "truncated"])
def test_jupyter_incomplete_anonymous_denial_is_unknown(surface: str, incomplete: str) -> None:
    routes = replies("jupyter")
    routes["/login"] = (200, "Jupyter login_form")
    routes["/api/terminals"] = (200, [])
    routes["/api/" + surface] = HttpResponse(
        403,
        b"Forbidden",
        {},
        error="socket read failed" if incomplete == "transport" else None,
        truncated=incomplete == "truncated",
    )
    result = actions.detect_record(context(routes))
    assert result["is_jupyter"] is True
    field = "anonymous_access" if surface == "status" else "anonymous_" + surface + "_access"
    assert result[field] is None
    if surface == "status":
        assert result["auth_required"] is None


@pytest.mark.parametrize("incomplete", ["transport", "truncated"])
def test_jupyter_incomplete_login_cannot_complete_a_fingerprint(incomplete: str) -> None:
    routes = {
        "/api": (200, {"version": "2.17.0"}),
        "/api/status": (404, {}),
        "/login": HttpResponse(
            200,
            b'<title>Jupyter</title><form id="login_form">',
            {},
            error="socket read failed" if incomplete == "transport" else None,
            truncated=incomplete == "truncated",
        ),
    }
    result = actions.detect_record(context(routes))
    assert result["is_jupyter"] is False and result["detection_status"] != "confirmed"


@pytest.mark.parametrize("surface", ["sessions", "kernels", "terminals"])
@pytest.mark.parametrize("incomplete", ["transport", "truncated"])
def test_jupyter_incomplete_data_denial_is_unknown(surface: str, incomplete: str) -> None:
    ctx = context(
        {
            "/api/" + surface: HttpResponse(
                403,
                b"Forbidden",
                {},
                error="socket read failed" if incomplete == "transport" else None,
                truncated=incomplete == "truncated",
            )
        },
        **{"show_" + surface: True},
    )
    ctx.credential = SimpleNamespace(token=None)
    result = actions.data_record(ctx, {"api_endpoint": "http://127.0.0.1"})
    assert result[surface + "_access"] == "unknown" and result.get(surface) is None


@pytest.mark.parametrize("phase", ["detect", "data"])
@pytest.mark.parametrize(
    "row", [{"id": False, "name": "python3"}, {"id": "kernel", "name": None}, {"id": [], "name": {}}]
)
def test_jupyter_kernel_access_requires_typed_model(phase: str, row: dict[str, Any]) -> None:
    routes = replies("jupyter")
    routes["/api/kernels"] = (200, [row])
    ctx = context(routes, show_kernels=True)
    ctx.credential = SimpleNamespace(token=None)
    result = (
        actions.detect_record(ctx)
        if phase == "detect"
        else actions.data_record(ctx, {"api_endpoint": "http://127.0.0.1"})
    )
    if phase == "detect":
        assert result["is_jupyter"] is True and result["anonymous_kernels_access"] is None
    else:
        assert result["kernels_access"] == "unknown" and result.get("kernels") is None


@pytest.mark.parametrize("surface", ["kernels", "terminals"])
@pytest.mark.parametrize("entries", [[], [{"id": "completed-kernel", "name": "completed-terminal"}]])
def test_jupyter_completed_anonymous_catalogue_survives_later_failure(
    surface: str, entries: list[dict[str, str]]
) -> None:
    routes = replies("jupyter")
    routes["/api/" + surface] = (200, entries)
    ctx = context(routes, **{"show_" + surface: True})
    ctx.credential = SimpleNamespace(token=None)
    prior = actions.detect_record(ctx)
    ctx.lifecycle_state.http.replies["/api/" + surface] = HttpResponse(503, b"later unavailable", {})
    result = actions.data_record(ctx, prior)
    assert result[surface] == entries and result[surface + "_access"] == "allowed"
    assert result[surface + "_latest_access"] == "unknown" and result[surface + "_partial"] is True
    assert result[surface + "_observation_phase"] == "detect"
    assert result[surface + "_observation_source"] == "anonymous"
    assert result["inventory_status"] == "partial"


def test_jupyter_retained_anonymous_and_new_token_reads_have_distinct_actors() -> None:
    routes = replies("jupyter")
    routes["/api/terminals"] = (200, [])
    ctx = context(routes, show_kernels=True, show_terminals=True)
    ctx.credential = SimpleNamespace(token="candidate")
    prior = actions.detect_record(ctx)
    ctx.lifecycle_state.http.replies["/api/kernels"] = HttpResponse(503, b"later unavailable", {})
    result = actions.data_record(ctx, {**prior, "token_valid": True})
    assert result["kernels_access"] == result["terminals_access"] == "allowed"
    assert result["kernels_observation_source"] == "anonymous" and result["kernels_observation_phase"] == "detect"
    assert (
        result["terminals_observation_source"] == "provided_token" and result["terminals_observation_phase"] == "data"
    )
    assert result["inventory_source"] == "mixed" and result["inventory_status"] == "partial"


@pytest.mark.parametrize("message", [[], {}, ["Forbidden"]])
def test_jupyter_malformed_identity_denial_is_unverified(message: Any) -> None:
    ctx = context(
        {
            "/api/status": (403, {"message": "Forbidden", "reason": None}),
            "/api/me": (403, {"message": message, "reason": None}),
        }
    )
    ctx.credential = SimpleNamespace(token="candidate")
    result = actions.auth_record(
        ctx, {"api_endpoint": "http://127.0.0.1", "auth_required": True, "status": "auth_required"}
    )
    assert result["token_valid"] is None and result["provided_credentials_ok"] is None


@pytest.mark.parametrize("status", [0, 429, 503])
def test_jupyter_native_unknown_has_full_verifier_diagnostics(status: int) -> None:
    detail = "jupyter-native-verifier-" + "x" * 600
    fail = HttpResponse(status, detail.encode(), {}, error=detail if status == 0 else None)
    ctx = context({"/api/status": fail, "/api/me": fail})
    ctx.credential = SimpleNamespace(token="candidate")
    debug: list[str] = []
    ctx.debug_emit = debug.append
    result = actions.auth_record(
        ctx, {"api_endpoint": "http://127.0.0.1", "auth_required": True, "status": "auth_required"}
    )
    assert result["token_valid"] is None and result["provided_credentials_ok"] is None
    assert (
        detail in result["credential_verification_reason"]
        and f"status={status}" in result["credential_verification_reason"]
    )
    assert any(detail in line for line in debug)
    assert "\x1b" not in json.dumps(result)


def _native_run(peers: list[Any]) -> list[dict[str, Any]]:
    from redposture_core.cli_args import parse_args
    from redposture_core.console import Console
    from redposture_core.modules.jupyter import stage
    from redposture_core.stage_runtime import AuditCommandRunner
    from scripts.performance_http_fixtures import profile_token

    args = parse_args(
        [
            "jupyter",
            "-t",
            ",".join(f"http://127.0.0.1:{p.port}" for p in peers),
            "--token",
            profile_token("jupyter", "valid"),
            "--show-kernels",
            "--show-terminals",
            "--workers",
            "2",
            "--timeout",
            "1",
        ]
    )
    assert stage.policy.validate_args(args, Console(no_color=True)) is None
    runner = AuditCommandRunner(args=args, spec=stage.build_jupyter_spec(args), emit_line=lambda _: None)
    try:
        result = runner.run_plan(stage.build_jupyter_plan(args))
        assert result.detected_count == len(result.records) == len(peers)
        return list(result.records)
    finally:
        runner._close_all_lifecycle_states()


@pytest.mark.parametrize("allowed_first", [True, False])
def test_jupyter_native_token_read_rights_are_target_local(allowed_first: bool) -> None:
    import ipaddress

    from scripts.profile_module_performance import BASE_IP, Fixture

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
        for kind in ("valid", "limited")
    ]
    try:
        records = {r["port"]: r for r in _native_run(peers if allowed_first else list(reversed(peers)))}
        assert all(r["token_valid"] is True and r["provided_credentials_ok"] is True for r in records.values())
        assert records[peers[0].port]["kernels_access"] == "allowed"
        assert records[peers[1].port]["kernels_access"] == "denied"
        assert all("http_auth_context" not in r for r in records.values())
    finally:
        for peer in reversed(peers):
            peer.close()


def test_jupyter_native_http_mixed_catalogue_preserves_each_actor() -> None:
    import ipaddress

    from scripts.performance_http_fixtures import response
    from scripts.profile_module_performance import BASE_IP, Fixture

    class MixedSurface(Fixture):
        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            if method == "GET" and path == "/api/terminals":
                return (
                    response(503, "later terminal read unavailable")
                    if b"authorization" in headers
                    else response(200, [])
                )
            return super()._http_reply(method, path, headers, body, host)

    peer = MixedSurface(
        "jupyter",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        record = _native_run([peer])[0]
        assert record["token_valid"] is True and record["provided_credentials_ok"] is True
        assert record["kernels_access"] == record["terminals_access"] == "allowed"
        assert (
            record["kernels_observation_source"] == "provided_token" and record["kernels_observation_phase"] == "data"
        )
        assert (
            record["terminals_observation_source"] == "anonymous" and record["terminals_observation_phase"] == "detect"
        )
        assert record["terminals_latest_access"] == "unknown" and record["terminals_partial"] is True
        assert record["inventory_source"] == "mixed" and record["inventory_status"] == "partial"
    finally:
        peer.close()
