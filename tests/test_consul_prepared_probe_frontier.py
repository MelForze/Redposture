"""UNRUN actual bind.detect → run_async → prepared-detect ordinary pipeline.

Only existing raw HTTP pool/native transport are controlled. No adapter/spec
hook is replaced; no network/resource/command is run. False config is a control.
"""

import asyncio
import json
from types import SimpleNamespace as NS
from typing import Any
from urllib.parse import urlsplit

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.clients.tls_cache import shared_client_ssl_context
from redposture_core.modules.consul import actions
from redposture_core.modules.consul.stage import build_consul_spec
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun, _AuditDetectOutcome
from redposture_core.targeting import ScanTargetSpec


def _case(monkeypatch, enabled, auth_error=None):
    calls = []

    def response(method, url, headers):
        assert method == "GET", "No active mutation/command is authorized in this transport model"
        token = next((v for k, v in (headers or {}).items() if k.lower() == "x-consul-token"), None)
        path = urlsplit(url).path
        calls.append((path, token))
        if token is not None and auth_error is not None:
            raise auth_error("controlled raw auth failed before active proof")
        model: Any
        if path == "/v1/status/leader":
            model = "127.0.0.1:8300"
        elif path == "/v1/status/peers":
            model = ["127.0.0.1:8300"]
        elif path == "/v1/agent/self":
            model = {
                "Config": {"Version": "1.17.3"},
                "DebugConfig": {"EnableLocalScriptChecks": enabled, "EnableRemoteScriptChecks": enabled},
            }
        else:
            assert path in {"/v1/kv/", "/v1/catalog/services", "/v1/agent/members"}
            return HttpResponse(403, b"Permission denied", {}, request_url=url, final_url=url)
        return HttpResponse(200, json.dumps(model).encode(), {"X-Consul-Index": "1"}, request_url=url, final_url=url)

    monkeypatch.setattr(
        HttpSessionPool, "request", lambda _self, method, url, **kw: response(method, url, kw.get("headers"))
    )
    monkeypatch.setattr(actions, "utc_now_iso", lambda: "fixed")
    args = parse_args(["consul", "-t", "http://qa.invalid:8500", "--token", "qa-token", "--retries", "0", "--no-color"])
    spec = build_consul_spec(args)
    ctx = NS(
        host="qa.invalid",
        port=8500,
        args=args,
        target=ScanTargetSpec(host="qa.invalid", scheme="http", explicit_port=8500),
        credential=AuditCredentialRun(source="anonymous"),
        debug_emit=None,
    )

    class Native:
        timeout = 1
        retries = 0
        max_bytes = 262144
        ssl_context = shared_client_ssl_context(insecure=True)

        async def close(self):
            pass

        async def get(self, url, *, headers=None, **_policy):
            return response("GET", url, headers)

    return args, spec, ctx, Native(), calls


@pytest.mark.parametrize("enabled,expected", [(True, None), (False, False)])
def test_actual_native_consul_has_same_unproven_rce_projection(monkeypatch, enabled, expected):
    args, spec, ctx, native, _calls = _case(monkeypatch, enabled)
    assert spec.detect is not None and spec.detect_async is not None
    ctx.lifecycle_state = spec.lifecycle_state_factory(ctx)
    try:
        sync = spec.detect(ctx).to_dict()
    finally:
        spec.lifecycle_state_close(ctx.lifecycle_state)
    ctx.lifecycle_state = spec.lifecycle_state_factory(ctx)
    try:
        actual = asyncio.run(spec.detect_async(ctx, native)).to_dict()
        assert sync["is_consul"] is actual["is_consul"] is True
        assert sync["rce"] is expected and actual["rce"] is expected
        assert actual.get("rce_probe_performed") is not True
        assert args.execute is None
    finally:
        spec.lifecycle_state_close(ctx.lifecycle_state)


@pytest.mark.parametrize("error_type", [OSError, RuntimeError])
def test_prepared_native_consul_auth_failure_cannot_restore_configuration_true(monkeypatch, error_type):
    args, spec, ctx, native, calls = _case(monkeypatch, True, error_type)
    assert spec.detect_async is not None
    state = spec.lifecycle_state_factory(ctx)
    ctx.lifecycle_state = state
    prepared = asyncio.run(spec.detect_async(ctx, native))
    runner = AuditCommandRunner(args=args, spec=spec)
    outcome = runner._run_target_pipeline(
        ctx.host,
        ctx.port,
        ctx.target,
        (AuditCredentialRun(token="qa-token", source="provided"),),
        None,
        prepared_detect=_AuditDetectOutcome(record=prepared, lifecycle_state=state),
    )
    public = outcome.record.to_dict()
    assert public["is_consul"] is True and public["operational_failure"] is True
    assert public["rce"] is None and public.get("rce_probe_performed") is not True
    assert "controlled raw auth failed" in public["error"]
    assert any(token == "qa-token" for _path, token in calls)
