"""Actual probe baseline: actual CLI-spec hooks, controlled HTTP only.

No real network, shell, subprocess, resource or adapter replacement. The two
incomplete403 expectations need root's semantic approval before execution.
A complete header with incomplete reply must not be silently equated with a
completed execution-specific denial under the current fault-boundary policy.
"""

from types import SimpleNamespace as NS

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules import rce_probe
from redposture_core.modules.jenkins.stage import build_jenkins_spec
from redposture_core.modules.kafka.stage import build_kafka_spec


@pytest.mark.parametrize("module", ["jenkins", "kafka"])
@pytest.mark.parametrize(
    "mode,expected",
    [("complete-denial", False), ("truncated-denial", None), ("transport-error", None)],
)
def test_actual_auto_probe_distinguishes_completed_and_incomplete_denial(module, mode, expected):
    calls = []

    class Pool:
        def request(self, *_args, **_kwargs):
            raise AssertionError("API-token Jenkins and Kafka probes must not request extra reads")

        def request_once(self, method, url, **kwargs):
            calls.append((method, url))
            assert (method, url) == (
                ("POST", "http://qa.invalid:8080/scriptText")
                if module == "jenkins"
                else ("PUT", "http://qa.invalid:8080/api/smartfilters/testexecutions")
            )
            assert kwargs["body"], "Actual adapter must build its correlated probe request"
            return HttpResponse(
                403,
                b"Forbidden",
                {},
                truncated=mode == "truncated-denial",
                error="response EOF before complete body" if mode == "transport-error" else None,
            )

    args = parse_args([module, "-t", "http://qa.invalid:8080", "--no-color"])
    pool = Pool()
    state = NS(
        http=pool, execution=None, ui_execution=None, ui_http=pool, ui_base="http://qa.invalid:8080", ui_cookie=None
    )
    ctx = NS(
        args=args,
        lifecycle_state=state,
        credential=NS(username="qa", password="secret", source="api_token"),
        debug_emit=None,
    )
    prior = AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 8080,
            "status": "valid_credentials",
            "detection_status": "confirmed",
            "is_jenkins": module == "jenkins",
            "provided_credentials_ok": True,
            "api_endpoint": "http://qa.invalid:8080",
            "rce": None,
            "is_kafka": module == "kafka",
            "is_kafka_ui": module == "kafka",
            "kafka_interface": "ui",
            "ui_vendor": "provectus",
        },
        module=module,
        service=module,
    )
    build = build_jenkins_spec if module == "jenkins" else build_kafka_spec
    hook = build(args).rce_probe
    assert hook is not None
    result = hook(ctx, prior)
    assert result.extra["rce"] is expected
    assert result.extra["rce_probe_performed"] is True
    assert len(calls) == 1, "No retry or execution replay"
    assert args.execute is None and state.execution is None and state.ui_execution is None
    if expected is None:
        assert result.extra["rce_probe_error"]


@pytest.mark.parametrize("has_marker", [True, False])
def test_complete_command_proof_is_distinct_from_partial_capture(monkeypatch, has_marker):
    monkeypatch.setattr(rce_probe.secrets, "token_hex", lambda _: "own")
    ctx = NS(args=NS(execute=None, execute_timeout=1, execute_max_bytes=4096))
    prior = AuditRecord(host="qa", port=1, module="test", service="test", status="open_no_auth")
    output = {
        "executed": True,
        "exit_code": 0,
        "truncated": True,
        "status": "partial",
        "stdout": "REDPOSTURE_RCE_own\n" if has_marker else "partial text without proof\n",
        "cleanup": "complete",
    }
    result = rce_probe.probe_execution(ctx, prior, None, lambda *_: {"execution": output}, stateful=False)
    assert result.extra["rce"] is (True if has_marker else None)
    assert result.extra["rce_probe_cleanup"] == "complete"
