"""Runtime entrypoint for the kafka audit module."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from ...audit_config import AuditConfig
from ...audit_models import AuditRecord
from ...clients import kafka as _native_client
from ...clients.async_retained_socket import with_native_detection as _with_native_detection
from ...clients.kafka import KafkaTlsConfig
from ...console import Console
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
from ..execution_api import run_os_shell, validate_os_shell_plan
from ..rce_probe import probe_execution
from . import actions, execution, policy, render, ui
from . import http_surfaces as _native_surfaces

_DEFAULT_PORT = 9092
# 9093 = the well-known Kafka SASL_SSL / SSL listener. Many production
# clusters expose plaintext SASL_PLAINTEXT on 9092 and TLS-wrapped
# SASL_SSL on 9093 side-by-side, and users often only have 9093 exposed
# externally. Adding it to the default scan set means `redposture kafka -t
# <host>` covers both listeners without extra flags.
#
# TLS listeners are auto-detected: `open_kafka_socket` opens 9093 as TLS by
# default, and `_recv_kafka_frame` recognises the TLS record prelude
# (0x14/0x15/0x16/0x17 + 0x03) on any port and triggers a retry with
# `wrap_socket`. See `_is_tls_record_prelude` and `_TlsProbeError` in
# `redposture_core/clients/kafka.py`; the transport used ends up as the
# `transport_mode` field on the audit record, rendered as `(transport:tls)`
# in text output — same convention as docker/grpc/oracle.
_DEFAULT_PORTS: tuple[int, ...] | None = (
    9092,
    9093,
    19092,
    19093,
    29092,
    29093,
    8080,
    8081,
    8082,
    8083,
    8088,
    8443,
    80,
    443,
)
_UI_PORTS = {80, 443, 8080, 8081, 8082, 8083, 8088, 8443}
_PRODUCTION_HOST_STAGE = actions.host_stage
_PRODUCTION_AUDIT_HOST = actions._audit_kafka_host


def build_kafka_plan(args: Any) -> AuditCommandPlan:
    plan = build_basic_audit_plan(args, default_port=_DEFAULT_PORT, default_ports=_DEFAULT_PORTS)
    explicit_port = getattr(args, "port", None) is not None or bool(str(getattr(args, "ports", "") or "").strip())
    if not explicit_port and plan.target_plan is not None:
        plan = replace(plan, target_plan=plan.target_plan.with_scheme_default_ports({"http": 80, "https": 443}))
    default_runs = (
        sort_default_audit_credential_runs(
            AuditCredentialRun(username=username, password=password, source="default")
            for username, password in actions._build_credential_runs(None, None, True)
            if username is not None and password is not None
        )
        if bool(getattr(args, "defcreds", False))
        else ()
    )
    return replace(
        plan,
        credential_runs=merge_audit_credential_runs(plan.credential_runs, default_runs),
    )


def _build_kafka_lifecycle_options(args: Any) -> dict[str, Any]:
    dump = dump_flag_enabled(getattr(args, "dump", False))
    dump_limit = dump_flag_limit(getattr(args, "dump", False))
    explicit_max = getattr(args, "max_messages", None)
    max_messages = int(explicit_max) if explicit_max is not None else dump_limit if dump else 10
    return {
        "show_topics": show_flag_enabled(getattr(args, "show_topics", False)),
        "show_topics_limit": show_flag_limit(getattr(args, "show_topics", False)),
        "query_topic": str(getattr(args, "topic", None) or getattr(args, "query_topic", None) or "").strip() or None,
        "dump": dump,
        "max_messages": max_messages,
        "max_messages_explicit": explicit_max is not None or dump_limit is not None,
        "probe_write": bool(getattr(args, "probe_write", False)),
        "probe_topic": bool(getattr(args, "probe_topic", False)),
        "write_payload": getattr(args, "_kafka_write_payload", None),
        "write_key": getattr(args, "_kafka_write_key", None),
        "show_clusters": bool(getattr(args, "show_clusters", False)),
        "show_brokers": bool(getattr(args, "show_brokers", False)),
        "show_consumer_groups": bool(getattr(args, "show_consumer_groups", False)),
        "ui_dump_all": dump and explicit_max is None and dump_limit is None,
    }


def _kafka_credential_gate(credential: AuditCredentialRun, record: AuditRecord) -> tuple[bool, str]:
    """Only select a credential after Kafka has verified that identity."""

    if record.extra.get("is_kafka_ui"):
        if credential.username is None and credential.password is None:
            return record.status == "open_no_auth", f"status={record.status}"
        verified = record.extra.get("provided_credentials_ok") is True or record.status in {
            "valid_credentials",
            "weak_default_creds",
        }
        return verified, "Kafka UI identity verified" if verified else "Kafka UI identity unverified"
    has_credentials = credential.username is not None or credential.password is not None
    if not has_credentials:
        accepted = str(record.status or "") in {
            "open_no_auth",
            "valid_credentials",
            "weak_default_creds",
            "invalid_credentials_anonymous",
        }
        return accepted, f"status={record.status}"
    verified = record.extra.get("provided_credentials_ok") is True or str(record.status or "") in {
        "valid_credentials",
        "weak_default_creds",
    }
    return verified, "kafka credential verified" if verified else "kafka credential rejected or unverified"


def build_kafka_spec(args: Any) -> ModuleAuditSpec:
    full_credential_sweep = bool(getattr(args, "defcreds", False))
    options = _build_kafka_lifecycle_options(args)
    anonymous_configuration_only = (
        bool(getattr(args, "discover", False))
        and bool(options["query_topic"])
        and getattr(args, "username", None) is None
        and getattr(args, "password", None) is None
        and not full_credential_sweep
        and not bool(getattr(args, "os_shell", False))
        and getattr(args, "execute", None) is None
        and not options["probe_topic"]
        and not options["probe_write"]
        and getattr(args, "write_message", None) is None
        and getattr(args, "write_file", None) is None
        and options["write_payload"] is None
    )

    def _ui_record(payload: dict[str, Any]) -> AuditRecord:
        # These request fields must survive even when auth prevents the data hook.
        payload.update(
            show_topics=bool(options["show_topics"]),
            dump=bool(options["dump"]),
            max_messages=options["max_messages"] if options["dump"] else None,
        )
        if payload.get("kafka_interface") == "http_surface":
            # These adapters already read their public catalogue while
            # detecting. Carry only that evidence and unsupported-action
            # metadata across a later unknown-auth gate; do not open access
            # or perform another request to manufacture a complete result.
            payload = _native_surfaces.collect(payload, options)
        return AuditRecord.from_mapping(payload, module="kafka", service="kafka")

    resolved_host_stage = getattr(actions, _PRODUCTION_HOST_STAGE.__name__, _PRODUCTION_HOST_STAGE)
    use_lifecycle_hooks = (
        actions.host_stage is _PRODUCTION_HOST_STAGE
        and resolved_host_stage is _PRODUCTION_HOST_STAGE
        and actions._audit_kafka_host is _PRODUCTION_AUDIT_HOST
    )

    def _state_factory(ctx: AuditHookContext) -> actions.KafkaLifecycleState:
        target_scheme = str(getattr(getattr(ctx, "target", None), "scheme", "") or "").lower()
        tls_material = any(
            (
                bool(getattr(args, "tls_ca", None)),
                bool(getattr(args, "tls_cert", None)),
                bool(getattr(args, "tls_server_name", None)),
            )
        )
        if bool(getattr(args, "plaintext", False)):
            requested_use_tls: bool | None = False
        elif (
            bool(getattr(args, "tls", False))
            or tls_material
            or target_scheme
            in {
                "kafka+ssl",
                "kafkas",
                "ssl",
                "tls",
            }
        ):
            requested_use_tls = True
        else:
            requested_use_tls = None
        tls_config = KafkaTlsConfig(
            insecure=not bool(getattr(args, "tls_ca", None)),
            ca_file=getattr(args, "tls_ca", None),
            cert_file=getattr(args, "tls_cert", None),
            key_file=getattr(args, "tls_key", None),
            server_name=str(getattr(args, "tls_server_name", "") or "").strip() or None,
        )
        return actions.KafkaLifecycleState(
            requested_use_tls=requested_use_tls,
            tls_config=tls_config,
        )

    def _detect(ctx: AuditHookContext) -> AuditRecord:
        return _run_detect_sync(_detect_steps(ctx))

    def _detect_steps(ctx: AuditHookContext):
        from ...detect_failures import mark_detection_failure_incomplete

        scheme = str(getattr(getattr(ctx, "target", None), "scheme", "") or "").lower()
        ui_first = scheme in {"http", "https"} or int(ctx.port) in _UI_PORTS
        ui_record: dict[str, Any] | None = None
        if ui_first:
            mark_detection_failure_incomplete("kafka_ui_unobserved_attempts")
            ui_record = yield _DetectCall(ui.detect_ui, (ctx, ctx.lifecycle_state), {})
            if ui_record.get("is_kafka"):
                return _ui_record(ui_record)
        broker_record = yield _DetectCall(actions.detect_kafka, (ctx, options), {})
        if broker_record.get("is_kafka"):
            return AuditRecord.from_mapping(broker_record, module="kafka", service="kafka")
        if not ui_first:
            mark_detection_failure_incomplete("kafka_ui_unobserved_attempts")
            ui_record = yield _DetectCall(ui.detect_ui, (ctx, ctx.lifecycle_state), {})
            if ui_record.get("is_kafka"):
                return _ui_record(ui_record)
        if ui_record is not None:
            broker_record["ui_detection_status"] = ui_record.get("detection_status")
            broker_record["ui_detection_signals"] = ui_record.get("detection_signals")
            broker_record["ui_detection_error"] = ui_record.get("error")
        return AuditRecord.from_mapping(broker_record, module="kafka", service="kafka")

    def _auth(ctx: AuditHookContext, record: AuditRecord) -> AuditRecord:
        if record.extra.get("is_kafka_ui"):
            return AuditRecord.from_mapping(
                ui.authenticate_ui(ctx, record.to_dict(), ctx.lifecycle_state), module="kafka", service="kafka"
            )
        return AuditRecord.from_mapping(
            actions.authenticate_kafka(ctx, record, options),
            module="kafka",
            service="kafka",
        )

    def _data(ctx: AuditHookContext, record: AuditRecord) -> AuditRecord:
        if anonymous_configuration_only and record.status == "auth_required":
            if record.extra.get("is_kafka_ui") or record.extra.get("kafka_interface") == "http_surface":
                return record
            return AuditRecord.from_mapping(
                actions.collect_kafka_configuration_only(ctx, record, options), module="kafka", service="kafka"
            )
        state = (
            ui.selected_session(ctx, ctx.lifecycle_state) if record.extra.get("is_kafka_ui") else ctx.lifecycle_state
        )
        if bool(getattr(ctx.args, "os_shell", False)):
            run_os_shell(
                ctx,
                record,
                state,
                module="kafka",
                surface="Provectus Kafka UI",
                execute_once=execution.collect,
                preflight=lambda current: (
                    "--os-shell requires confirmed Provectus Kafka UI access; Kafka brokers, Kafbat and other UI surfaces are unsupported"
                    if not (
                        current.get("is_kafka_ui") is True
                        and current.get("ui_vendor") == "provectus"
                        and current.get("kafka_interface") == "ui"
                        and current.get("detection_status") == "confirmed"
                        and current.get("status") in {"open_no_auth", "valid_credentials", "weak_default_creds"}
                    )
                    else None
                ),
            )
            return record
        if getattr(args, "execute", None) is not None:
            result = execution.collect(ctx, record.to_dict(), state)
            record = AuditRecord.from_mapping(result, module="kafka", service="kafka")
            inventory = any(
                options.get(key)
                for key in (
                    "show_topics",
                    "show_clusters",
                    "show_brokers",
                    "show_consumer_groups",
                    "dump",
                    "query_topic",
                )
            )
            if not result.get("execute_verified") or not inventory:
                return record
        if record.extra.get("is_kafka_ui"):
            return AuditRecord.from_mapping(
                ui.collect_ui(ctx, record.to_dict(), state, options), module="kafka", service="kafka"
            )
        result = actions.collect_kafka_data(ctx, record, options)
        if (
            isinstance(result, dict)
            and bool(getattr(args, "discover", False))
            and not getattr(args, "_discover_implicit_dump", False)
            and str(getattr(args, "output_format", "txt")) == "txt"
            and result.get("dump")
            and result.get("dump_results")
        ):
            result["_stream_lines_file"] = actions._spool_kafka_dump_details(result)
            result["_kafka_dump_streamed"] = True
        return AuditRecord.from_mapping(result, module="kafka", service="kafka")

    def _rce_probe(ctx: AuditHookContext, record: AuditRecord) -> AuditRecord:
        if anonymous_configuration_only and record.status == "auth_required":
            return record
        state = (
            ui.selected_session(ctx, ctx.lifecycle_state) if record.extra.get("is_kafka_ui") else ctx.lifecycle_state
        )
        return probe_execution(ctx, record, state, execution.collect)

    spec = ModuleAuditSpec(
        module="kafka",
        label="KAFKA",
        default_port=_DEFAULT_PORT,
        host_stage=actions.host_stage,
        detect=_detect if use_lifecycle_hooks else None,
        auth=_auth if use_lifecycle_hooks else None,
        data=_data if use_lifecycle_hooks else None,
        lifecycle_state_factory=_state_factory if use_lifecycle_hooks else None,
        lifecycle_state_close=(lambda state: state.close()) if use_lifecycle_hooks else None,
        record_all_credential_attempts=full_credential_sweep,
        credential_attempt_detail_fields=("provided_credentials_ok", "credential_capabilities"),
        continue_after_credential_success=full_credential_sweep,
        continue_after_credential_error=full_credential_sweep,
        credential_gate=_kafka_credential_gate,
        discover_public_on_auth_required=anonymous_configuration_only,
        deep_gate=(lambda rec: (rec.extra.get("is_kafka") is True, "explicit UI execution request"))
        if getattr(args, "execute", None) is not None
        else None,
        fallback_to_anonymous_detect_record=full_credential_sweep,
        render_module=render,
        colorize=render._render_colored_kafka_line,
        is_detected=lambda record: record.extra.get("is_kafka") is True,
        rce_probe=_rce_probe,
        live_phase_output=bool(getattr(args, "os_shell", False)),
        defer_detect_output_until_auth=bool(getattr(args, "os_shell", False)),
    )

    return _with_native_detection(
        spec,
        _detect_steps,
        {
            **actions._ASYNC_RETAINED_STEPS,
            **ui._ASYNC_RETAINED_STEPS,
            **_native_surfaces._ASYNC_RETAINED_STEPS,
            **_native_client._ASYNC_RETAINED_STEPS,
        },
    )


def run_kafka_stage(args: Any, logger: Any) -> int:
    cfg = AuditConfig.from_namespace(args)
    console = Console(debug=cfg.debug)
    if hasattr(console, "set_structured_output"):
        console.set_structured_output(cfg.output_format == "json")
    validation_rc = policy.validate_args(args, console)
    if validation_rc is not None:
        return int(validation_rc)
    try:
        plan = build_kafka_plan(args)
    except ValueError as exc:
        console.error(str(exc))
        return 2
    if bool(getattr(args, "os_shell", False)) and validate_os_shell_plan(plan, console) is not None:
        return 2
    if cfg.debug and not getattr(args, "debug_emit", None):
        args.debug_emit = console.info
    if cfg.debug:
        suffix = f" format={cfg.output_format}"
        if cfg.output:
            suffix += f" output={args.output}"
        console.info("kafka audit started: mode=" + _kafka_mode(args) + suffix)
    runner = AuditCommandRunner(args=args, spec=build_kafka_spec(args), logger=logger, console=console)
    try:
        result = runner.run_plan(plan)
    except OSError as exc:
        console.error(f"failed to process kafka output: {exc}")
        return 2
    if cfg.debug and result.detected_count == 0 and hasattr(console, "warn"):
        console.warn("all kafka targets are unreachable")
    return command_result_exit_code(result)


__all__ = ["build_kafka_plan", "build_kafka_spec", "run_kafka_stage"]


def _kafka_mode(args: Any) -> str:
    parts: list[str] = []
    if bool(getattr(args, "show_topics", False)):
        parts.append("show-topics")
    topic = getattr(args, "topic", None) or getattr(args, "query_topic", None)
    if topic:
        parts.append(f"topic={topic}")
    if bool(getattr(args, "probe_topic", False)):
        parts.append("probe-topic")
    if bool(getattr(args, "dump", False)):
        parts.append("dump")
        max_messages = getattr(args, "max_messages", None)
        if max_messages is not None:
            parts.append(f"max={max_messages}")
    return ",".join(parts) if parts else "detect"
