"""Runtime entrypoint for the grafana audit module."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from ...audit_config import AuditConfig
from ...audit_models import AuditRecord
from ...clients.http_api import http_target_context
from ...console import Console
from ...cve_collectors import collect_grafana_cves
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
from . import actions, policy, render

_DEFAULT_PORT = 3000
_DEFAULT_PORTS: tuple[int, ...] = (3000, 13000, 23000)
_PRODUCTION_HOST_STAGE = actions.host_stage
_PRODUCTION_AUDIT_HOST = actions._audit_grafana_host


def build_grafana_plan(args: Any) -> AuditCommandPlan:
    plan = build_basic_audit_plan(args, default_port=_DEFAULT_PORT, default_ports=_DEFAULT_PORTS)
    explicit_port = getattr(args, "port", None) is not None or bool(str(getattr(args, "ports", "") or "").strip())
    if not explicit_port and plan.target_plan is not None:
        plan = replace(plan, target_plan=plan.target_plan.with_scheme_default_ports({"http": 80, "https": 443}))
    token = str(getattr(args, "apitoken", "") or "").strip() or None
    token_runs = (AuditCredentialRun(token=token, source="provided"),) if token is not None else ()
    default_runs = (
        sort_default_audit_credential_runs(
            AuditCredentialRun(username=username, password=password, source=source)
            for username, password, source in actions._build_credential_candidates(None, None, True)
        )
        if bool(getattr(args, "defcreds", False))
        else ()
    )
    return replace(
        plan,
        credential_runs=merge_audit_credential_runs(token_runs, plan.credential_runs, default_runs),
    )


def _grafana_credential_gate(credential: AuditCredentialRun, record: AuditRecord) -> tuple[bool, str]:
    """Only stop credential fallback after Grafana verified this candidate."""

    if credential.source == "default":
        verified = bool(record.extra.get("default_credentials"))
    else:
        verified = record.extra.get("provided_credentials_ok") is True
    return verified, "grafana credential verified" if verified else "grafana credential rejected"


def _build_grafana_host_stage_options(args: Any) -> dict[str, Any]:
    options = getattr(args, "_grafana_host_stage_options", None)
    if options is not None:
        return options
    check_urls = getattr(args, "check_urls", None)
    if check_urls is None:
        check_urls = actions._normalize_check_urls(
            getattr(args, "ssrf_target", None),
            getattr(args, "ssrf_port", None),
            getattr(args, "ssrf_path", None),
        )
    return {
        "check_urls": list(check_urls),
        "show_datasources": bool(getattr(args, "show_datasources", False)),
    }


def build_grafana_spec(args: Any) -> ModuleAuditSpec:
    options = _build_grafana_host_stage_options(args)
    resolved_host_stage = getattr(actions, _PRODUCTION_HOST_STAGE.__name__, _PRODUCTION_HOST_STAGE)
    use_lifecycle_hooks = (
        actions.host_stage is _PRODUCTION_HOST_STAGE
        and resolved_host_stage is _PRODUCTION_HOST_STAGE
        and actions._audit_grafana_host is _PRODUCTION_AUDIT_HOST
    )

    def _detect(ctx: Any) -> AuditRecord:
        with http_target_context(
            ctx.target, route_state=getattr(ctx, "lifecycle_state", None), api_prefixes=("/api", "/login")
        ):
            result = actions.detect_grafana(ctx, options)
        return AuditRecord.from_mapping(result, module="grafana", service="grafana")

    def _auth(ctx: Any, record: Any) -> AuditRecord:
        with http_target_context(
            ctx.target, route_state=getattr(ctx, "lifecycle_state", None), api_prefixes=("/api", "/login")
        ):
            result = actions.authenticate_grafana(ctx, record, options)
        return AuditRecord.from_mapping(result, module="grafana", service="grafana")

    def _data(ctx: Any, record: Any) -> AuditRecord:
        with http_target_context(
            ctx.target, route_state=getattr(ctx, "lifecycle_state", None), api_prefixes=("/api", "/login")
        ):
            result = actions.collect_grafana_data(ctx, record, options)
        return AuditRecord.from_mapping(result, module="grafana", service="grafana")

    spec = ModuleAuditSpec(
        module="grafana",
        label="GRAFANA",
        default_port=_DEFAULT_PORT,
        host_stage=actions.host_stage,
        host_stage_options=options,
        detect=_detect if use_lifecycle_hooks else None,
        auth=_auth if use_lifecycle_hooks else None,
        data=_data if use_lifecycle_hooks else None,
        lifecycle_state_factory=actions.grafana_lifecycle_state_factory if use_lifecycle_hooks else None,
        lifecycle_state_close=(lambda state: state.close()) if use_lifecycle_hooks else None,
        render_module=render,
        colorize=render._render_colored_grafana_line,
        cve_collect=collect_grafana_cves if use_lifecycle_hooks else None,
        is_detected=lambda record: record.extra.get("is_grafana") is True,
        credential_gate=_grafana_credential_gate,
        deep_gate=(
            lambda record: (
                record.extra.get("is_grafana") is True
                and (
                    actions._grafana_header_context() is not None
                    or record.status in actions._GRAFANA_DEEP_STATUSES
                    or (
                        record.extra.get("datasource_source") == "supplied_token_unverified"
                        and (
                            bool(getattr(args, "discover", False))
                            or (
                                isinstance(record.extra.get("request_capabilities"), dict)
                                and record.extra["request_capabilities"].get("datasource_http_status") == 200
                                and type(record.extra["request_capabilities"].get("datasource_count")) is int
                                and record.extra["request_capabilities"]["datasource_count"] >= 0
                            )
                        )
                    )
                ),
                "Grafana actual header read context"
                if actions._grafana_header_context() is not None
                else f"status={record.status}",
            )
        )
        if use_lifecycle_hooks
        else None,
        skip_credentials_without_verifier=True,
        continue_after_credential_error=bool(getattr(args, "defcreds", False)),
        continue_after_credential_success=bool(getattr(args, "defcreds", False)),
        credential_attempt_detail_fields=("credential_capabilities", "request_capabilities"),
    )

    return with_async_io_detection(
        spec,
        actions,
        root_name="detect_grafana",
        options=options,
        api_prefixes=("/api", "/login"),
        activate_name="_activate_grafana_transport",
    )


def _validate_and_prepare_grafana_args(args: Any, console: Any) -> int | None:
    validation_rc = policy.validate_args(args, console)
    if validation_rc is not None:
        return int(validation_rc)
    try:
        options = _build_grafana_host_stage_options(args)
    except ValueError as exc:
        console.error(f"failed to parse Grafana SSRF targets/ports: {exc}")
        return 2
    if getattr(args, "ssrf_target", None) and not options["check_urls"]:
        console.error("no valid SSRF targets/ports after parsing")
        return 2
    args._grafana_host_stage_options = options
    return None


def run_grafana_stage(args: Any, logger: Any) -> int:
    cfg = AuditConfig.from_namespace(args)
    console = Console(debug=cfg.debug)
    return run_basic_host_audit(
        args,
        logger,
        console=console,
        label="GRAFANA",
        validate=_validate_and_prepare_grafana_args,
        build_plan=build_grafana_plan,
        build_spec=build_grafana_spec,
    )


__all__ = [
    "_build_grafana_host_stage_options",
    "build_grafana_plan",
    "build_grafana_spec",
    "run_grafana_stage",
]
