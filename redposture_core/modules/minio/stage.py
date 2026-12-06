"""Runtime entrypoint for the minio audit module."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from ...audit_config import AuditConfig
from ...audit_models import AuditRecord
from ...console import Console
from ...cve_collectors import collect_minio_cves
from ...detection_io import with_async_io_detection
from ...stage_runtime import (
    AuditCommandPlan,
    AuditCredentialRun,
    ModuleAuditSpec,
    build_basic_audit_plan,
    merge_audit_credential_runs,
    run_basic_host_audit,
    sort_default_audit_credential_runs,
)
from . import actions, completed_discovery, policy, render

_DEFAULT_PORT = 9000
_DEFAULT_PORTS: tuple[int, ...] = (9000, 9001, 80, 443, 10080, 10443, 19000, 19001, 20080, 20443, 29000, 29001)


def build_minio_plan(args: Any) -> AuditCommandPlan:
    plan = build_basic_audit_plan(args, default_port=_DEFAULT_PORT, default_ports=_DEFAULT_PORTS)
    explicit_port = getattr(args, "port", None) is not None or bool(str(getattr(args, "ports", "") or "").strip())
    if not explicit_port and plan.target_plan is not None:
        plan = replace(plan, target_plan=plan.target_plan.with_scheme_default_ports({"http": 80, "https": 443}))
    default_runs = (
        sort_default_audit_credential_runs(
            AuditCredentialRun(username=ak, password=sk, source=source)
            for ak, sk, source in actions._build_credential_candidates(None, None, True)
        )
        if bool(getattr(args, "defcreds", False))
        else ()
    )
    return replace(
        plan,
        credential_runs=merge_audit_credential_runs(plan.credential_runs, default_runs),
    )


def _minio_credential_gate(credential: Any, record: AuditRecord) -> tuple[bool, str]:
    if record.extra.get("credential_state") == "verification_unavailable":
        return False, "minio credential verification unavailable"
    ok = record.extra.get("provided_credentials_ok") is True
    return ok, "minio credential verified" if ok else "minio credential rejected"


def build_minio_spec(args: Any) -> ModuleAuditSpec:
    def _detect(ctx: Any) -> AuditRecord:
        return AuditRecord.from_mapping(actions.detect_record(ctx), module="minio", service="minio")

    def _auth(ctx: Any, record: Any) -> AuditRecord:
        prior = record.to_dict() if hasattr(record, "to_dict") else dict(record)
        return AuditRecord.from_mapping(actions.auth_record(ctx, prior), module="minio", service="minio")

    def _capabilities(ctx: Any, record: Any) -> AuditRecord:
        prior = record.to_dict() if hasattr(record, "to_dict") else dict(record)
        result = actions.capabilities_record(ctx, prior)
        if bool(getattr(ctx.args, "discover", False)):
            # The credential verdict is complete before data starts streaming
            # secrets. Inventory totals, if requested too, get their own lines.
            result["_discover_auth_before_data"] = True
        return AuditRecord.from_mapping(result, module="minio", service="minio")

    def _data(ctx: Any, record: Any) -> AuditRecord:
        prior = record.to_dict() if hasattr(record, "to_dict") else dict(record)
        return AuditRecord.from_mapping(actions.data_record(ctx, prior), module="minio", service="minio")

    spec = ModuleAuditSpec(
        module="minio",
        label="MINIO",
        default_port=_DEFAULT_PORT,
        detect=_detect,
        auth=_auth,
        capabilities=_capabilities,
        data=_data,
        cve_collect=collect_minio_cves,
        lifecycle_state_factory=actions.minio_lifecycle_state_factory,
        lifecycle_state_close=lambda state: state.close(),
        render_module=render,
        colorize=render._render_colored_minio_line,
        is_detected=lambda record: record.extra.get("is_minio") is True,
        credential_gate=_minio_credential_gate,
        skip_credentials_without_verifier=True,
        structured_output_redact_fields=("credential_secret", completed_discovery.PRIVATE_CONTEXT),
        preserve_completed_frontier=bool(getattr(args, "discover", False)),
        materialize_completed_data_checkpoint=(
            completed_discovery.materialize_checkpoint if bool(getattr(args, "discover", False)) else None
        ),
        close_completed_data_checkpoint=(
            completed_discovery.close_checkpoint if bool(getattr(args, "discover", False)) else None
        ),
        continue_after_credential_error=bool(getattr(args, "defcreds", False)),
        # `--defcreds` is exhaustive (house convention): try every default pair and
        # render each attempt, instead of stopping at the first accepted one.
        continue_after_credential_success=bool(getattr(args, "defcreds", False)),
        credential_attempt_detail_fields=(
            "credential_state",
            "credential_capabilities",
            "credential_verification_reason",
        ),
        defer_phase_output_until_final=True,
        emit_capabilities_before_data=bool(getattr(args, "discover", False)),
    )

    return with_async_io_detection(spec, actions, root_name="detect_record", options=None, api_prefixes=())


def run_minio_stage(args: Any, logger: Any) -> int:
    cfg = AuditConfig.from_namespace(args)
    console = Console(debug=cfg.debug)
    return run_basic_host_audit(
        args,
        logger,
        console=console,
        label="MINIO",
        validate=policy.validate_args,
        build_plan=build_minio_plan,
        build_spec=build_minio_spec,
    )


__all__ = ["build_minio_plan", "build_minio_spec", "run_minio_stage"]
