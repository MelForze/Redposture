"""A fixed Kubernetes authentication header is not anonymous or another token."""

from __future__ import annotations

import ipaddress
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.http_headers import custom_http_headers
from redposture_core.modules.kubeapi import actions, stage
from redposture_core.stage_runtime import AuditCommandRunner
from scripts.performance_contracts import accepted_claim
from scripts.performance_http_fixtures import profile_token
from scripts.profile_module_performance import BASE_IP, Fixture


def _peer() -> Fixture:
    index = int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP
    return Fixture(
        "kubeapi", {index: "positive"}, 0, False, mode="credentials", auth_case="valid", bind_host="127.0.0.1"
    )


def _run(
    peers: list[Fixture], *, override_valid: bool, candidate: bool = True, matching: bool = False, legacy: bool = False
) -> list[dict[str, Any]]:
    selected = "valid" if override_valid == matching else "invalid"
    opts = [
        "kubeapi",
        "-t",
        ",".join(f"http://127.0.0.1:{p.port}" for p in peers),
        "--namespaces",
        "--timeout",
        "1",
        "--workers",
        "2",
    ]
    if candidate:
        opts += ["--token", profile_token("kubeapi", selected)]
    args = parse_args(opts)
    with custom_http_headers(
        [("Authorization", "Bearer " + profile_token("kubeapi", "valid" if override_valid else "invalid"))]
    ):
        if legacy:
            return [
                actions._audit_kubeapi_host(
                    "127.0.0.1",
                    peers[0].port,
                    1,
                    0,
                    use_https=False,
                    insecure=False,
                    ca_file=None,
                    token=args.token,
                    username=None,
                    password=None,
                    **stage._build_kubeapi_host_stage_options(args),
                )
            ]
        runner = AuditCommandRunner(args=args, spec=stage.build_kubeapi_spec(args), emit_line=lambda _: None)
        try:
            result = runner.run_plan(stage.build_kubeapi_plan(args))
            assert len(result.records) == result.detected_count == len(peers)
            return list(result.records)
        finally:
            runner._close_all_lifecycle_states()


@pytest.mark.parametrize("legacy", [False, True])
@pytest.mark.parametrize("override_valid", [False, True])
def test_kubeapi_fixed_header_preserves_actual_read_without_candidate_verdict(
    legacy: bool, override_valid: bool
) -> None:
    peer = _peer()
    try:
        record = _run([peer], override_valid=override_valid, legacy=legacy)[0]
        assert record["auth_required"] is None
        assert record["anonymous_access"] == "unknown"
        assert record["auth_valid"] is None and not accepted_claim(record)
        assert record["http_auth_context"]["source"] == "custom_headers"
        assert "custom HTTP authentication headers" in record["auth_error"]
        assert record["inventory_source"] == "custom_headers"
        assert record["can_list_namespaces"] is override_valid
        if override_valid:
            assert record["namespaces"], "readable header catalogue was discarded"
    finally:
        peer.close()


@pytest.mark.parametrize("override_valid", [False, True])
def test_kubeapi_header_only_is_not_anonymous(override_valid: bool) -> None:
    peer = _peer()
    try:
        record = _run([peer], override_valid=override_valid, candidate=False)[0]
        assert record["auth_required"] is None and record["anonymous_access"] == "unknown"
        assert record["auth_valid"] is None
        assert record["can_list_namespaces"] is override_valid
        if override_valid:
            assert record["namespaces"]
    finally:
        peer.close()


@pytest.mark.parametrize("valid", [False, True])
def test_kubeapi_matching_fixed_header_does_not_create_anonymous_differential(valid: bool) -> None:
    peer = _peer()
    try:
        record = _run([peer], override_valid=valid, matching=True)[0]
        assert record["auth_required"] is None
        # Kubernetes self-review never returns the supplied token. Same-byte
        # header ownership is not independent proof of credential validation.
        assert record["auth_valid"] is (None if valid else False)
        assert not accepted_claim(record)
        if valid:
            assert record["auth_observed_identity"]
            assert record["auth_verified_identity"] is None
            assert record["namespaces"]
    finally:
        peer.close()


@pytest.mark.parametrize("reverse", [False, True])
def test_kubeapi_custom_scope_is_target_local(reverse: bool) -> None:
    peers = [_peer(), _peer()]
    try:
        if reverse:
            peers.reverse()
        records = _run(peers, override_valid=True)
        assert {r["port"] for r in records} == {p.port for p in peers}
        assert all(r["auth_valid"] is None and r["auth_required"] is None and r["namespaces"] for r in records)
    finally:
        for p in peers:
            p.close()


@pytest.mark.parametrize(
    "status,payload",
    [
        (
            201,
            {
                "apiVersion": "authentication.k8s.io/v1",
                "kind": "SelfSubjectReview",
                "status": {"userInfo": {"username": "fixed-user", "groups": ["system:authenticated"]}},
            },
        ),
        (401, {"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "Unauthorized", "code": 401}),
        (503, {"kind": "Status", "message": "upstream full diagnostic"}),
    ],
)
@pytest.mark.parametrize("carrier", ["Authorization", "Cookie"])
def test_kubeapi_review_does_not_prove_shadowed_or_additional_identity(
    monkeypatch: Any, status: int, payload: Any, carrier: str
) -> None:
    monkeypatch.setattr(actions, "_lifecycle_request_json_with_retries", lambda *a, **k: (status, payload, {}, None))
    state = actions.KubeApiLifecycleState()
    ctx = SimpleNamespace(lifecycle_state=state)
    try:
        with custom_http_headers([(carrier, "Bearer other" if carrier == "Authorization" else "session=other")]):
            valid, identity, error = actions._verify_self_subject_review(ctx, state, "candidate")
        assert valid is None
        assert "custom HTTP authentication headers" in str(error)
        assert identity == ("fixed-user" if status == 201 else None)
    finally:
        state.close()


def test_kubeapi_collection_uses_selected_candidate_not_last_attempt(monkeypatch: Any) -> None:
    state = actions.KubeApiLifecycleState(token="later-rejected", access_namespace_status=401)
    state.access_pod_probe = (False, 401, "later rejected")
    state.configure_transport("localhost", 6443, 1)
    ctx = SimpleNamespace(
        host="localhost",
        port=6443,
        args=SimpleNamespace(timeout=1, retries=0),
        credential=SimpleNamespace(token="selected-reader", username=None, password=None),
        lifecycle_state=state,
    )
    seen = []

    def namespaces(*args: Any, **kw: Any) -> Any:
        seen.append(kw["token"])
        return ["qa"], 200, None

    monkeypatch.setattr(actions, "_list_namespaces", namespaces)
    try:
        result = actions.collect_kubeapi_data(
            ctx,
            {"status": "auth_valid", "auth_valid": True, "can_list_namespaces": True, "can_list_pods": True},
            {
                "show_namespaces": True,
                "show_pods": False,
                "show_secrets": False,
                "namespace_filters": [],
                "exec_pod": None,
                "exec_command": None,
            },
        )
        assert seen == ["selected-reader"] and result["namespaces"] == ["qa"]
    finally:
        state.close()


@pytest.mark.parametrize("valid", [False, True])
def test_kubeapi_default_basic_skip_keeps_fixed_header_catalogue(valid: bool) -> None:
    from dataclasses import replace

    from redposture_core.stage_runtime import AuditCredentialRun

    peer = _peer()
    runner = None
    try:
        args = parse_args(
            ["kubeapi", "-t", f"http://127.0.0.1:{peer.port}", "--namespaces", "--timeout", "1", "--workers", "1"]
        )
        plan = replace(
            stage.build_kubeapi_plan(args),
            credential_runs=(AuditCredentialRun(username="admin", password="wrong", source="default"),),
        )
        runner = AuditCommandRunner(args=args, spec=stage.build_kubeapi_spec(args), emit_line=lambda _: None)
        with custom_http_headers(
            [("Authorization", "Bearer " + profile_token("kubeapi", "valid" if valid else "invalid"))]
        ):
            records = runner.run_plan(plan).records
        assert len(records) == 1
        record = records[0]
        assert record["auth_valid"] is None and record["auth_required"] is None
        assert record["can_list_namespaces"] is valid
        if valid:
            assert record["namespaces"]
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        peer.close()


@pytest.mark.parametrize("correct_first", [True, False])
def test_kubeapi_two_tokens_keep_their_own_input_and_verdict(correct_first: bool) -> None:
    from dataclasses import replace

    from redposture_core.stage_runtime import AuditCredentialRun

    peer = _peer()
    runner = None
    tokens = [profile_token("kubeapi", "valid"), profile_token("kubeapi", "invalid")]
    if not correct_first:
        tokens.reverse()
    try:
        args = parse_args(
            [
                "kubeapi",
                "-t",
                f"http://127.0.0.1:{peer.port}",
                "--namespaces",
                "--timeout",
                "1",
                "--workers",
                "1",
                "--defcreds",
            ]
        )
        plan = replace(
            stage.build_kubeapi_plan(args),
            credential_runs=tuple(AuditCredentialRun(token=t, source="provided") for t in tokens),
        )
        runner = AuditCommandRunner(args=args, spec=stage.build_kubeapi_spec(args), emit_line=lambda _: None)
        with custom_http_headers([("Authorization", "Bearer " + profile_token("kubeapi", "invalid"))]):
            record = runner.run_plan(plan).records[0]
        attempts = record["attempted_credentials"]
        assert [a.get("token") for a in attempts] == tokens
        assert len(attempts) == 2
        assert {a["token"]: a["auth_valid"] for a in attempts} == {
            profile_token("kubeapi", "valid"): None,
            profile_token("kubeapi", "invalid"): False,
        }
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        peer.close()


def test_kubeapi_late_header_fault_retains_completed_probe_with_full_reason() -> None:
    from scripts.performance_http_fixtures import response

    detail = "late upstream failure with full diagnostic " + "x" * 240

    class LatePeer(Fixture):
        namespace_calls = 0

        def _http_reply(self, method: str, path: str, headers: dict[bytes, bytes], body: bytes, host: str) -> bytes:
            if path.startswith("/api/v1/namespaces"):
                self.namespace_calls += 1
                if self.namespace_calls > 1:
                    return response(503, {"kind": "Status", "message": detail})
            return super()._http_reply(method, path, headers, body, host)

    peer = LatePeer(
        "kubeapi",
        {int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP: "positive"},
        0,
        False,
        mode="credentials",
        auth_case="valid",
        bind_host="127.0.0.1",
    )
    try:
        record = _run([peer], override_valid=True)[0]
        assert record["auth_valid"] is None
        assert record["custom_header_scopes"]["namespaces"]["access"] is True
        assert record["custom_header_auth_scopes"]["namespaces"]["access"] is None
        assert record["can_list_namespaces"] is None and record["namespaces"] == []
        assert detail in record["namespaces_error"]
    finally:
        peer.close()


def test_kubeapi_header_unknown_palette_plain_json_and_full_debug(capsys: pytest.CaptureFixture[str]) -> None:
    import json

    from redposture_core.console import Console

    class Painter:
        def __init__(self) -> None:
            self.calls: list[tuple[str, str]] = []

        def _paint(self, text: str, color: str, _stream: Any) -> str:
            self.calls.append((text, color))
            return text

        def plain(self, _line: str) -> None:
            pass

    reason = "custom HTTP authentication headers; complete upstream detail " + "z" * 240
    record = {
        "host": "localhost",
        "port": 6443,
        "is_kubeapi": True,
        "status": "custom_header_access",
        "auth_mode": "token",
        "auth_valid": None,
        "auth_required": None,
        "auth_error": reason,
        "http_auth_context": {"source": "custom_headers"},
        "can_list_namespaces": True,
        "can_list_pods": False,
    }
    line = actions._kxc_prefix(record) + " " + str(actions._status_summary_line(record))
    assert "[*] token auth unverified (reason:custom HTTP authentication headers)" in line
    painter = Painter()
    assert actions._render_colored_kubeapi_line(painter, line)
    assert any("unverified" in text and color == "orange" for text, color in painter.calls)
    detect = actions._format_detect_record(record, "txt")
    painter.calls.clear()
    assert actions._render_colored_kubeapi_line(painter, detect)
    assert any("True" in text and color == "true_red" for text, color in painter.calls)
    assert any("False" in text and color == "bright_green" for text, color in painter.calls)
    assert any("unknown" in text and color == "orange" for text, color in painter.calls)
    details = actions._format_detail_records(record, "txt", debug=True)
    assert reason in "\n".join(details)
    assert actions._render_colored_kubeapi_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out + json.dumps(record) + line
