"""A complete foreign transcript must not retry words echoed by its peer."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.http_api import HttpResponse
from redposture_core.detect_diagnostics import HttpDetectionDiagnostics
from redposture_core.stage_runtime import AuditCommandRunner, ModuleAuditSpec


@pytest.mark.parametrize(
    "alternative,expected_calls", [("bound_foreign", 1), ("protocol_mismatch", 2), ("timeout", 2), ("auth_gate", 2)]
)
@pytest.mark.parametrize("module", ["qdrant", "rabbitmq"])
def test_safety_retry_requires_real_timeout_not_words_in_complete_foreign_echo(alternative, expected_calls, module):
    diagnostics = HttpDetectionDiagnostics()
    diagnostics.observe(
        "http://qa.invalid/",
        HttpResponse(0, b"", {}, error="-ERR unknown command 'GET timed out'", foreign_protocol="resp_unknown_command"),
    )
    if alternative == "bound_foreign":
        response = HttpResponse(0, b"", {}, foreign_protocol="resp_unknown_command")
    elif alternative == "protocol_mismatch":
        response = HttpResponse(0, b"", {}, error="[SSL: WRONG_VERSION_NUMBER] wrong version number")
    elif alternative == "timeout":
        response = HttpResponse(0, b"", {}, error="connection timed out")
    else:
        response = HttpResponse(401, b"", {})
    diagnostics.observe("https://qa.invalid/", response)
    calls = []

    def detect(ctx):
        calls.append(ctx.args.timeout)
        return AuditRecord(
            host=ctx.host,
            port=ctx.port,
            module=module,
            service=module,
            status="fail",
            extra={"error": "-ERR unknown command 'GET timed out'", "detection_diagnostics": diagnostics.payload()},
        )

    runner = AuditCommandRunner(
        args=SimpleNamespace(timeout=0.5),
        spec=ModuleAuditSpec(module=module, label=module.upper(), default_port=80, detect=detect),
        logger=None,
        emit_line=lambda _: None,
    )
    try:
        outcome = runner._run_detect_with_state("qa.invalid", 80, None, None)
        assert outcome.record.status == "fail"
        # HTTP evidence cannot exclude an unobserved AMQP alternative.
        assert calls == ([0.5] if expected_calls == 1 and module == "qdrant" else [0.5, 7.0])
    finally:
        runner._close_all_lifecycle_states()
