"""A rejected TLS trust chain is not a conclusive negative product result."""

import json
from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.module_registry import AUDIT_MODULE_NAMES
from redposture_core.stage_runtime import (
    AuditCommandPlan,
    AuditCommandRunner,
    AuditCredentialRun,
    ModuleAuditSpec,
    command_result_exit_code,
    is_pre_detect_operational_failure,
)


@pytest.mark.parametrize("message", ["tls verification failed (check --ca-file)", "[SSL: CERTIFICATE_VERIFY_FAILED]"])
def test_known_tls_trust_failures_are_operational_before_product_proof(message):
    assert is_pre_detect_operational_failure({"status": "fail", "is_kubeapi": False, "error": message})
    assert not is_pre_detect_operational_failure({"status": "detected", "is_kubeapi": True, "error": message})


@pytest.mark.parametrize("module", AUDIT_MODULE_NAMES)
def test_tls_failure_never_counts_as_conclusive_negative_or_runs_credentials(module):
    auth_calls = []
    emitted = []

    def detect(ctx):
        return AuditRecord(
            host=ctx.host,
            port=ctx.port,
            module=module,
            service=module,
            status="fail",
            extra={"is_fixture": False, "error": "tls verification failed (check --ca-file)"},
        )

    def auth(ctx, record):
        auth_calls.append(ctx)
        return record

    spec = ModuleAuditSpec(
        module=module,
        label=module.upper(),
        default_port=443,
        detect=detect,
        auth=auth,
        is_detected=lambda record: False,
    )
    runner = AuditCommandRunner(
        args=SimpleNamespace(debug=False, no_color=True, workers=1, timeout=1, retries=0, output=None, format="json"),
        spec=spec,
        emit_line=emitted.append,
    )
    result = runner.run_plan(
        AuditCommandPlan(
            targets_by_port={443: ("qa.invalid",)},
            ports=(443,),
            workers=1,
            output_format="json",
            credential_runs=(AuditCredentialRun(username="fixture", password="unused"),),
        )
    )
    assert result.detected_count == 0
    assert result.operational_failure_count == 1
    assert command_result_exit_code(result) == 1
    summary = next(json.loads(line) for line in emitted if json.loads(line).get("type") == "summary")
    assert summary["conclusive_negative_count"] == 0
    assert not auth_calls
    assert result.typed_records[0].status == "fail"
    assert result.typed_records[0].extra["error"] == "tls verification failed (check --ca-file)"
