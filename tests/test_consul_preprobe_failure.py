"""actual Consul spec + actual ordinary target pipeline.

Fault is injected only at the raw read transport. No spec hook, legacy host
helper or active-proof callback is replaced. This probes the exceptional early
return before active proof; normal ConfigFlags path is already covered by36
current cases and must not be called a false-positive bug on that basis.
"""

import json

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.modules.consul import actions
from redposture_core.modules.consul.stage import build_consul_spec
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun
from redposture_core.targeting import ScanTargetSpec


@pytest.mark.parametrize("error_type", [OSError, RuntimeError])
def test_consul_auth_transport_exception_cannot_publish_passive_config_as_rce(monkeypatch, error_type):
    calls = []

    def raw(_host, _port, method, path, _timeout, **kwargs):
        assert method == "GET", "No real command or mutating RPC may occur in this model"
        headers = kwargs.get("headers") or {}
        token = next((v for k, v in headers.items() if k.lower() == "x-consul-token"), None)
        calls.append((path, token))
        if token is not None:
            raise error_type("controlled raw transport failed before active execution proof")
        if path == "/v1/status/leader":
            return 200, b'"127.0.0.1:8300"', {"X-Consul-Index": "1"}, None, False, False
        if path == "/v1/status/peers":
            return 200, b'["127.0.0.1:8300"]', {"X-Consul-Index": "1"}, None, False, False
        if path == "/v1/agent/self":
            body = {
                "Config": {"Version": "1.17.3"},
                "DebugConfig": {"EnableLocalScriptChecks": True, "EnableRemoteScriptChecks": True},
            }
            return 200, json.dumps(body).encode(), {}, None, False, False
        assert path in {"/v1/kv/?keys&recurse", "/v1/catalog/services", "/v1/agent/members"}
        return 403, b"Permission denied", {}, None, False, False

    monkeypatch.setattr(actions, "_request_with_tls_fallback", raw)
    args = parse_args(["consul", "-t", "http://qa.invalid:8500", "--token", "qa-token", "--retries", "0", "--no-color"])
    spec = build_consul_spec(args)
    assert spec.detect is not None and spec.auth is not None and spec.rce_probe is not None
    runner = AuditCommandRunner(args=args, spec=spec)
    outcome = runner._run_target_pipeline(
        "qa.invalid",
        8500,
        ScanTargetSpec(host="qa.invalid", explicit_port=8500, scheme="http"),
        (AuditCredentialRun(token="qa-token", source="provided"),),
        None,
    )
    public = outcome.record.to_dict()
    assert public["is_consul"] is True
    assert public["local_script_checks"] is True and public["remote_script_checks"] is True
    assert public["operational_failure"] is True
    assert public["rce"] is None, "Configuration is not completed active execution"
    assert public.get("rce_probe_performed") is not True
    assert "controlled raw transport failed" in public["error"]
    assert any(token == "qa-token" for _path, token in calls)
