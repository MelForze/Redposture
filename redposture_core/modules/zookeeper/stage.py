"""Runtime entrypoint for the zookeeper audit module."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from ...audit_config import AuditConfig
from ...audit_models import AuditRecord
from ...clients import zookeeper as _native_client
from ...clients.async_retained_socket import with_native_detection as _with_native_detection
from ...console import Console
from ...cve_collectors import collect_zookeeper_cves
from ...detection_io import DetectCall as _DetectCall
from ...detection_io import run_sync as _run_detect_sync
from ...show_limits import dump_flag_enabled, dump_flag_limit, show_flag_enabled, show_flag_limit
from ...stage_runtime import (
    AuditCommandPlan,
    AuditCommandRunner,
    AuditCredentialRun,
    AuditHookContext,
    ModuleAuditSpec,
    build_basic_audit_plan,
    command_result_exit_code,
    merge_audit_credential_runs,
    sort_default_audit_credential_runs,
)
from ...zookeeper_defaults import ZOOKEEPER_DIGEST_DEFAULT_CREDENTIALS
from . import actions, engine, policy, render
from .types import ZooKeeperFingerprintCache

_DEFAULT_PORT = 2181
_DEFAULT_PORTS: tuple[int, ...] | None = (2181, 12181, 22181)
_DEFAULT_CREDENTIALS = ZOOKEEPER_DIGEST_DEFAULT_CREDENTIALS
_PRODUCTION_HOST_STAGE = actions.host_stage
_PRODUCTION_AUDIT_HOST = actions._audit_zookeeper_host


def build_zookeeper_plan(args: Any) -> AuditCommandPlan:
    plan = build_basic_audit_plan(args, default_port=_DEFAULT_PORT, default_ports=_DEFAULT_PORTS)
    defaults: tuple[AuditCredentialRun, ...] = ()
    if bool(getattr(args, "defcreds", False)):
        defaults = sort_default_audit_credential_runs(
            AuditCredentialRun(username=username, password=password, source="default")
            for username, password in _DEFAULT_CREDENTIALS
        )
    return replace(
        plan,
        credential_runs=merge_audit_credential_runs(plan.credential_runs, defaults),
    )


def _build_zookeeper_lifecycle_options(args: Any) -> dict[str, Any]:
    show_limit = show_flag_limit(getattr(args, "show_znodes", False))
    configured_max = int(getattr(args, "max_znodes", 2000) or 2000)
    return {
        "show_znodes": show_flag_enabled(getattr(args, "show_znodes", False)),
        "dump": dump_flag_enabled(getattr(args, "dump", False)),
        "query_znode": actions._normalize_znode_path(getattr(args, "znode", None)),
        "probe_write": bool(getattr(args, "probe_write", False)),
        "max_znodes": int(show_limit) if isinstance(show_limit, int) else configured_max,
        "enum_workers": int(getattr(args, "enum_workers", 3) or 3),
        "dump_limit": dump_flag_limit(getattr(args, "dump", False)),
        "fingerprint_cache": getattr(args, "zookeeper_fingerprint_cache", None) or ZooKeeperFingerprintCache(),
        "insecure": not bool(getattr(args, "ca_file", None)),
        "ca_file": getattr(args, "ca_file", None),
        "tls_cert": getattr(args, "tls_cert", None),
        "tls_key": getattr(args, "tls_key", None),
        "record_service": "zookeeper",
    }


def build_zookeeper_spec(args: Any) -> ModuleAuditSpec:
    options = _build_zookeeper_lifecycle_options(args)
    exhaustive_credentials = bool(getattr(args, "defcreds", False))
    resolved_host_stage = getattr(actions, _PRODUCTION_HOST_STAGE.__name__, _PRODUCTION_HOST_STAGE)
    use_lifecycle_hooks = (
        actions.host_stage is _PRODUCTION_HOST_STAGE
        and resolved_host_stage is _PRODUCTION_HOST_STAGE
        and actions._audit_zookeeper_host is _PRODUCTION_AUDIT_HOST
    )

    def _state_factory(_ctx: AuditHookContext) -> engine.ZooKeeperImplementationLifecycleState:
        return engine.ZooKeeperImplementationLifecycleState(
            requested_config=engine._transport_config(
                insecure=bool(options["insecure"]),
                ca_file=options["ca_file"],
                tls_cert=options["tls_cert"],
                tls_key=options["tls_key"],
            )
        )

    def _detect(ctx: AuditHookContext) -> AuditRecord:
        return _run_detect_sync(_detect_steps(ctx))

    def _detect_steps(ctx: AuditHookContext):
        payload = engine.enforce_expected_implementation(
            (yield _DetectCall(engine.detect_zookeeper_implementation, (ctx, options), {})), expected_is_keeper=False
        )
        return AuditRecord.from_mapping(payload, module="zookeeper", service="zookeeper")

    def _auth(ctx: AuditHookContext, record: AuditRecord) -> AuditRecord:
        return AuditRecord.from_mapping(
            engine.authenticate_zookeeper_implementation(ctx, record, options),
            module="zookeeper",
            service="zookeeper",
        )

    def _data(ctx: AuditHookContext, record: AuditRecord) -> AuditRecord:
        return AuditRecord.from_mapping(
            engine.collect_zookeeper_implementation_data(ctx, record, options),
            module="zookeeper",
            service="zookeeper",
        )

    def _capabilities(ctx: AuditHookContext, record: AuditRecord) -> AuditRecord:
        return AuditRecord.from_mapping(
            engine.probe_zookeeper_implementation_capabilities(ctx, record, options),
            module="zookeeper",
            service="zookeeper",
        )

    def _credential_gate(credential: AuditCredentialRun, record: AuditRecord) -> tuple[bool, str]:
        supplied = credential.username is not None or credential.password is not None
        if supplied:
            verified = record.extra.get("provided_credentials_ok") is True
            return verified, "credential verified" if verified else "credential not verified"
        status = str(record.status or "")
        accepted = status in {"open_no_auth", "valid_credentials", "weak_default_creds"}
        return accepted, f"status={status}"

    def _is_detected(record: AuditRecord) -> bool:
        return bool(record.extra.get("is_zookeeper")) and record.extra.get("is_keeper") is False

    spec = ModuleAuditSpec(
        module="zookeeper",
        label="ZOOKEEPER",
        default_port=_DEFAULT_PORT,
        host_stage=actions.host_stage,
        detect=_detect if use_lifecycle_hooks else None,
        auth=_auth if use_lifecycle_hooks else None,
        capabilities=_capabilities if use_lifecycle_hooks else None,
        data=_data if use_lifecycle_hooks else None,
        lifecycle_state_factory=_state_factory if use_lifecycle_hooks else None,
        lifecycle_state_close=(lambda state: state.close()) if use_lifecycle_hooks else None,
        cve_collect=collect_zookeeper_cves if use_lifecycle_hooks else None,
        render_module=render,
        colorize=render._render_colored_zookeeper_line,
        is_detected=_is_detected,
        # E3 opt-in: ZooKeeper anon-open (default ACLs, no digest ACL on /)
        # is confirmed by the anon probe listing /.
        keep_anonymous_open_no_auth=True,
        skip_credentials_without_verifier=True,
        credential_gate=_credential_gate,
        continue_after_credential_success=exhaustive_credentials,
        continue_after_credential_error=exhaustive_credentials,
        fallback_to_anonymous_detect_record=exhaustive_credentials,
        credential_attempt_detail_fields=(
            "provided_credentials_ok",
            "credential_verdict",
            "credential_auth_probe_results",
        ),
        suppress_undetected_records_in_text=True,
    )

    return _with_native_detection(
        spec,
        _detect_steps,
        {**actions._ASYNC_RETAINED_STEPS, **engine._ASYNC_RETAINED_STEPS, **_native_client._ASYNC_RETAINED_STEPS},
    )


def run_zookeeper_stage(args: Any, logger: Any) -> int:
    cfg = AuditConfig.from_namespace(args)
    console = Console(debug=cfg.debug)
    if hasattr(console, "set_structured_output"):
        console.set_structured_output(cfg.output_format == "json")
    if getattr(args, "username", None) is not None:
        args.username = str(args.username).strip()
        if args.username == "":
            args.username = None
    if getattr(args, "password", None) is not None:
        # Passwords are opaque protocol data. Leading/trailing whitespace and
        # an explicitly supplied empty password are valid digest inputs when a
        # username is present. An entirely empty credential pair remains the
        # anonymous CLI default.
        raw_password = str(args.password)
        args.password = raw_password if raw_password or args.username is not None else None
    validation_rc = policy.validate_args(args, console)
    if validation_rc is not None:
        return int(validation_rc)
    try:
        plan = build_zookeeper_plan(args)
    except ValueError as exc:
        console.error(str(exc))
        return 2
    args.zookeeper_fingerprint_cache = ZooKeeperFingerprintCache()
    if cfg.debug and not getattr(args, "debug_emit", None):
        args.debug_emit = console.info
    if cfg.debug:
        suffix = f" format={cfg.output_format}"
        if cfg.output:
            suffix += f" output={args.output}"
        console.info("zookeeper audit started:" + suffix)
    runner = AuditCommandRunner(args=args, spec=build_zookeeper_spec(args), logger=logger, console=console)
    try:
        result = runner.run_plan(plan)
    except OSError as exc:
        console.error(f"failed to process zookeeper output: {exc}")
        return 2
    if cfg.debug and result.detected_count == 0 and hasattr(console, "warn"):
        console.warn("no target confirmed as Apache ZooKeeper")
    return command_result_exit_code(result)


__all__ = ["build_zookeeper_plan", "build_zookeeper_spec", "run_zookeeper_stage"]
