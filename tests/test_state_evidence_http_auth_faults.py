"""Real HTTP clients: unavailable verifiers never prove a wrong password."""

from __future__ import annotations

import importlib
import ipaddress
import json
import time

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.console import Console
from redposture_core.stage_runtime import AuditCommandRunner
from scripts.performance_contracts import credential_summary
from scripts.performance_http_fixtures import response
from scripts.profile_module_performance import BASE_IP, Fixture, module_options

MODULES = ("airflow", "grafana", "jenkins", "portainer", "harbor", "nexus", "rabbitmq", "proxmox")
TOKEN_MODULES = ("vault", "nomad", "jupyter", "keycloak", "consul", "kubeapi", "qdrant", "gitlab")
ADDITIONAL_PAIR_MODULES = ("elastic", "etcd", "docker-registry", "minio")


@pytest.mark.parametrize("module", MODULES + TOKEN_MODULES + ADDITIONAL_PAIR_MODULES)
@pytest.mark.parametrize("fault", [None, 429, 502, 503, "foreign-json", "disconnect", "timeout", "short-body"])
def test_verifier_failure_is_unverified_and_keeps_product(module, fault, record_property):
    class FaultFixture(Fixture):
        def _http_reply(self, method, path, headers, body, host):
            credential_request = any(
                key in headers
                for key in (
                    b"authorization",
                    b"x-vault-token",
                    b"x-consul-token",
                    b"x-nomad-token",
                    b"private-token",
                    b"api-key",
                    b"x-api-key",
                )
            ) or (method == "POST" and any(key in body.lower() for key in (b"password", b"username")))
            if fault is not None and credential_request:
                received.append((method, path))
                if fault == "disconnect":
                    return b""
                if fault == "timeout":
                    time.sleep(0.5)
                    return response(503, {"error": "delayed verifier"})
                if fault == "short-body":
                    return b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n{"ordinary":1}'
                if fault == "foreign-json":
                    return response(200, {"ordinary": "unrelated business API"})
                return response(fault, {"error": "controlled verifier unavailable"})
            return super()._http_reply(method, path, headers, body, host)

    received = []
    index = int(ipaddress.IPv4Address("127.0.0.1")) - BASE_IP
    peer = FaultFixture(
        module, {index: "positive"}, 0, False, mode="credentials", auth_case="valid", bind_host="127.0.0.1"
    )
    runner = None
    try:
        args = parse_args(
            module_options(module, "credentials", f"http://127.0.0.1:{peer.port}", 0.3, auth_case="valid")
            + ["--format", "json", "--workers", "1"]
        )
        package = module.replace("-", "_")
        stage = importlib.import_module(f"redposture_core.modules.{package}.stage")
        if module in {"vault", "nomad", "jupyter"}:
            assert stage.policy.validate_args(args, Console(no_color=True)) is None
        spec = getattr(stage, f"build_{package}_spec")(args)
        plan = getattr(stage, f"build_{package}_plan")(args)
        runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _: None)
        result = runner.run_plan(plan)
        assert result.detected_count == 1
        assert len(result.records) == 1
        record = result.records[0]
        counts = credential_summary(record)
        record_property("credential_summary", str(counts))
        record_property("credential_state", str(record.get("credential_state")))
        record_property("record", json.dumps(record, sort_keys=True, default=str))
        if fault is None:
            assert counts["accepted_claims"] == 1, record
        else:
            assert received, "fixture never saw an authenticated verifier request"
            assert counts["accepted_claims"] == 0, record
            assert counts["invalid"] == 0, record
            assert all(
                record.get(field) is not False
                for field in (
                    "provided_credentials_ok",
                    "auth_valid",
                    "credential_verified",
                    "credentials_valid",
                    "token_valid",
                )
            ), record
            if counts["attempts_observed"]:
                assert counts["unverified"] == 1, record
            else:
                # Some legacy products emit a typed credential_results list
                # rather than the shared attempted_credentials ledger.
                explicit_state = record.get("credential_state") in {
                    "unverified",
                    "verification_unavailable",
                    "unknown",
                    "transient_failure",
                }
                operational_failure = (
                    record.get("status") == "fail"
                    and bool(record.get("error"))
                    and record.get("provided_credentials_ok") is None
                    and record.get("auth_valid") is None
                )
                unavailable_verifier = record.get("credential_verification_status") == "unavailable" and bool(
                    record.get("credential_verification_reason")
                )
                typed_legacy_state = record.get("status") in {"unknown_auth", "auth_unverified"} and bool(
                    record.get("auth_error")
                )
                gitlab_token_state = (
                    module == "gitlab"
                    and record.get("token_provided") is True
                    and record.get("token_valid") is None
                    and bool(record.get("token_projects_error"))
                )
                assert (
                    explicit_state
                    or operational_failure
                    or unavailable_verifier
                    or typed_legacy_state
                    or gitlab_token_state
                ), record
    finally:
        if runner is not None:
            runner._close_all_lifecycle_states()
        peer.close()
