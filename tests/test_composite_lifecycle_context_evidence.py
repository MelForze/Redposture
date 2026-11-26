"""Finite shared-runtime status contexts; controlled hooks are not vendor proof."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.stage_runtime import (
    AuditCommandPlan,
    AuditCommandRunner,
    AuditCredentialRun,
    ModuleAuditSpec,
)


@pytest.mark.parametrize(
    ("auth_status", "credential_ok"),
    [("valid_credentials", True), ("invalid_credentials", False), ("auth_required", None)],
    ids=["accepted", "rejected", "unverified"],
)
def test_auth_composite_context_keeps_product_and_independent_grants(
    auth_status: str, credential_ok: bool | None
) -> None:
    def detect(ctx: Any) -> AuditRecord:
        return AuditRecord.from_mapping(
            {"host": ctx.host, "port": ctx.port, "status": "detected", "is_demo": True, "auth_required": True},
            module="demo",
        )

    def auth(_ctx: Any, prior: AuditRecord) -> AuditRecord:
        return AuditRecord.from_mapping(
            {
                **prior.to_dict(),
                "status": auth_status,
                "provided_credentials_ok": credential_ok,
                "can_write": None,
                "catalogue_count": None,
            },
            module="demo",
        )

    result = AuditCommandRunner(
        args=SimpleNamespace(),
        spec=ModuleAuditSpec(module="demo", label="DEMO", default_port=1234, detect=detect, auth=auth),
        emit_line=lambda _line: None,
    ).run_plan(
        AuditCommandPlan(
            targets_by_port={1234: ("host",)},
            credential_runs=(AuditCredentialRun(username="user", password="pass"),),
            output_format="json",
        )
    )
    record = result.records[0]
    assert result.detected_count == 1
    assert record["is_demo"] is True
    assert record["status"] == auth_status
    assert record["provided_credentials_ok"] is credential_ok
    assert record["auth_required"] is True
    assert record["can_write"] is None and record["catalogue_count"] is None


@pytest.mark.parametrize("exc_type", [TimeoutError, RuntimeError], ids=["timeout", "exception"])
def test_final_failure_status_preserves_completed_product_without_inventing_grants(exc_type: type[Exception]) -> None:
    def host_stage(host: str, port: int, phase: str, run_deep_checks: bool) -> dict[str, Any]:
        if phase == "data":
            raise exc_type("completed product then unavailable data")
        return {
            "host": host,
            "port": port,
            "module": "demo",
            "service": "demo",
            "status": "auth_required" if phase == "detect" else "valid_credentials",
            "is_demo": True,
            "auth_required": True,
            "can_write": None,
            "catalogue_count": None,
        }

    result = AuditCommandRunner(
        args=SimpleNamespace(),
        spec=ModuleAuditSpec(module="demo", label="DEMO", default_port=1234, host_stage=host_stage),
        emit_line=lambda _line: None,
    ).run_plan(
        AuditCommandPlan(
            targets_by_port={1234: ("host",)},
            credential_runs=(AuditCredentialRun(username="user", password="pass"),),
            output_format="json",
        )
    )
    record = result.records[0]
    assert result.detected_count == 1
    assert record["status"] == "fail" and record["is_demo"] is True
    assert record["detected_status"] == "auth_required" and record["detection_preserved"] is True
    assert record["error"] == "completed product then unavailable data"
    assert record["auth_required"] is True
    assert record["can_write"] is None and record["catalogue_count"] is None
