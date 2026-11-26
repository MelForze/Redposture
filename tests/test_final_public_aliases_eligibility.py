"""Exact public scheduling/source aliases; these are not new API grant claims."""

from __future__ import annotations

import json
from types import SimpleNamespace as NS
from typing import Any
from urllib.parse import urlsplit

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.stage_runtime import AuditCredentialRun


@pytest.mark.parametrize("state,expected", [("verification_unavailable", None), ("invalid", False)])
def test_airflow_default_source_marker_is_not_an_auth_verdict(
    monkeypatch: Any, state: str, expected: bool | None
) -> None:
    from redposture_core.modules.airflow import actions
    from redposture_core.modules.airflow.types import CredentialResult

    monkeypatch.setattr(actions, "verify_credential", lambda *_a, **_k: CredentialResult(state=state, username="qa"))
    ctx = NS(credential=AuditCredentialRun("qa", "candidate", source="default"), lifecycle_state=None)
    result = actions.auth_record(ctx, {"api_generation": "v1", "auth_required": True})
    assert result["default_credentials"] is expected
    assert result["provided_credentials_ok"] is expected
    assert result["credential_state"] == state


@pytest.mark.parametrize("source", ["provided", "default"])
@pytest.mark.parametrize("verdict", ["valid", "rejected", "unavailable"])
def test_clickhouse_default_source_marker_requires_this_accepted_default_actor(
    monkeypatch: Any, source: str, verdict: str
) -> None:
    from redposture_core.modules.clickhouse import actions, stage

    class Client:
        def close(self) -> None:
            pass

    opened = []

    def open_session(protocol, _host, _port, _timeout, user, password, database, **_kw):
        opened.append((user, password))
        if verdict != "valid":
            return None, actions._ChProbeError(
                "Code: 516. Authentication failed" if verdict == "rejected" else "connection reset",
                kind="auth" if verdict == "rejected" else "transport",
                code=516 if verdict == "rejected" else None,
                auth_required=verdict == "rejected",
                confirms_service=verdict == "rejected",
            )
        return actions._ChSession(protocol, Client(), user, password, database), None

    monkeypatch.setattr(actions, "_open_operational_session", open_session)
    monkeypatch.setattr(actions, "_ch_transport_from_context", lambda _ctx: (None, None))
    monkeypatch.setattr(actions, "_credential_capabilities", lambda _session: {})
    monkeypatch.setattr(actions, "_query_rows", lambda *_a, **_k: ([], None))
    args = parse_args(["clickhouse", "-t", "qa.invalid:8123", "--http", "--retries", "0"])
    state = actions.ClickHouseLifecycleState(auth_required=True)
    try:
        ctx = NS(
            host="qa.invalid",
            port=8123,
            args=args,
            lifecycle_state=state,
            credential=AuditCredentialRun("qa", "candidate", source=source),
        )
        result = actions.authenticate_clickhouse(
            ctx,
            {"host": ctx.host, "port": ctx.port, "status": "auth_required"},
            stage._build_clickhouse_host_stage_options(args),
        )
        assert result["default_credentials"] is (source == "default" and verdict == "valid")
        assert result["credential_attempts"][0]["ok"] is (
            True if verdict == "valid" else False if verdict == "rejected" else None
        )
        assert result["defcreds_enabled"] is (source == "default")
        assert (
            result["status"] == ("weak_default_creds" if source == "default" else "valid_credentials")
            if verdict == "valid"
            else result["status"] == "auth_required"
        )
        assert opened == [("qa", "candidate")]
    finally:
        state.close()


@pytest.mark.parametrize(
    "sso,explicit,expected", [(True, False, "unavailable"), (True, True, "available"), (False, False, "available")]
)
def test_grafana_eligibility_describes_supported_verifier_not_endpoint_permission(
    monkeypatch: Any, sso: bool, explicit: bool, expected: str
) -> None:
    from redposture_core.modules.grafana import actions

    calls = []

    def raw(_host, _port, path, _timeout, **_kw):
        calls.append(path)
        if path == "/api/health":
            return 200, '{"database":"ok","commit":"abc","version":"11.2.0"}', {}
        if path == "/login":
            return 200, '<html><form id="kc-form-login"></form></html>' if sso else "<html>Grafana</html>", {}
        assert path == "/api/datasources"
        return 401, '{"message":"Unauthorized"}', {}

    monkeypatch.setattr(actions, "_http_request", raw)
    ctx = NS(
        host="qa.invalid",
        port=3000,
        args=NS(
            timeout=1,
            retries=0,
            defcreds=True,
            apitoken=None,
            username="qa" if explicit else None,
            password="candidate" if explicit else None,
        ),
        lifecycle_state=None,
    )
    record = actions.detect_grafana(ctx, {"show_datasources": False, "check_urls": []})
    assert record["is_grafana"] is True and record["status"] == "auth_required"
    assert record["credential_verification_status"] == expected
    assert record["provided_credentials_ok"] is None
    assert all(not path.startswith("/api/login") for path in calls)


@pytest.mark.parametrize(
    "requested,health,reflection,expected",
    [
        (False, "anonymous", "anonymous", None),
        (True, "anonymous", "anonymous", "unavailable"),
        (True, "auth_required", "anonymous", "available"),
        (True, "unknown", "unknown", "available"),
    ],
)
def test_grpc_eligibility_only_gates_the_configured_credential_catalogue(
    monkeypatch: Any, requested: bool, health: str, reflection: str, expected: str | None
) -> None:
    from redposture_core.modules.grpc import actions, stage

    monkeypatch.setattr(
        actions,
        "detect_grpc",
        lambda *_a, **_k: {
            "host": "qa.invalid",
            "port": 50051,
            "status": "detected",
            "is_grpc": True,
            "health_access": health,
            "reflection_access": reflection,
        },
    )
    args = parse_args(["grpc", "-t", "qa.invalid:50051", *(["--defcreds"] if requested else [])])
    hook = stage.build_grpc_spec(args).detect
    assert hook is not None
    record = hook(NS(args=args)).to_dict()
    if expected is None:
        assert "credential_verification_status" not in record
    else:
        assert record["credential_verification_status"] == expected
        assert record["credential_verification_requested"] is True
    assert record.get("provided_credentials_ok") is None


@pytest.mark.parametrize(
    "requested,status,challenge,expected",
    [
        (False, 401, 'Basic realm="kubernetes"', None),
        (True, 401, 'Basic realm="kubernetes"', "available"),
        (True, 401, 'Bearer realm="kubernetes"', "unavailable"),
        (True, 403, 'Basic realm="kubernetes"', "unavailable"),
        (True, 503, 'Basic realm="kubernetes"', "unavailable"),
    ],
)
def test_kubeapi_default_pair_eligibility_requires_the_actual_basic_challenge(
    monkeypatch: Any, requested: bool, status: int, challenge: str, expected: str | None
) -> None:
    from redposture_core.modules.kubeapi import actions, stage
    from redposture_core.modules.kubeapi.http_session import KubeApiHttpSession
    from tests.test_stage_kubeapi import _kube_args

    calls = []

    def request(_self, method, url, **_kwargs):
        calls.append((method, urlsplit(url).path))
        assert method == "GET"
        path = urlsplit(url).path
        if path == "/version":
            return HttpResponse(
                200, b'{"major":"1","minor":"31","gitVersion":"v1.31.2"}', {}, request_url=url, final_url=url
            )
        assert path in {"/api/v1/namespaces", "/api/v1/pods"}
        body = {
            "kind": "Status",
            "apiVersion": "v1",
            "status": "Failure",
            "reason": "Unauthorized" if status == 401 else "Forbidden",
            "code": status,
        }
        return HttpResponse(
            status, json.dumps(body).encode(), {"WWW-Authenticate": challenge}, request_url=url, final_url=url
        )

    monkeypatch.setattr(KubeApiHttpSession, "request", request)
    args = _kube_args(https=False, defcreds=requested)
    ctx = NS(
        host="qa.invalid",
        port=6443,
        args=args,
        target=None,
        credential=NS(username=None, password=None, token=None),
        lifecycle_state=actions.KubeApiLifecycleState(),
        debug_emit=None,
    )
    try:
        spec = stage.build_kubeapi_spec(args)
        assert spec.detect is not None
        record = spec.detect(ctx).to_dict()
        assert record["is_kubeapi"] is True
        if expected is None:
            assert "credential_verification_status" not in record
        else:
            assert record["credential_verification_status"] == expected
        assert record.get("provided_credentials_ok") is None
        assert all(method == "GET" for method, _path in calls)
    finally:
        ctx.lifecycle_state.close()


def test_rabbitmq_confirmed_management_eligibility_is_not_a_successful_pair(monkeypatch: Any) -> None:
    from tests.test_rabbitmq import BrokerPool, run_broker

    record, _lines = run_broker(monkeypatch, BrokerPool(), "-u", "bad", "-p", "bad")
    assert record["credential_verification_status"] == "available"
    assert record["credential_state"] == "rejected"
    assert record["status"] == "detected"  # Workflow status is independent of the pair verdict.
    assert record.get("provided_credentials_ok") is not True
    from redposture_core.audit_models import AuditRecord
    from redposture_core.modules.rabbitmq.stage import build_rabbitmq_spec
    from redposture_core.stage_runtime import AuditCommandRunner

    args = parse_args(["rabbitmq", "-t", "qa.invalid:15672"])
    typed = AuditRecord.from_mapping(record, module="rabbitmq", service="rabbitmq")
    runner = AuditCommandRunner(args=args, spec=build_rabbitmq_spec(args), emit_line=lambda _line: None)
    carried = runner._with_attempted_credentials(
        typed, [(AuditCredentialRun("bad", "bad"), typed)], force=True
    ).to_dict()
    assert carried["attempted_credentials"][0]["status"] == "detected"
    assert carried["credential_state"] == "rejected"
