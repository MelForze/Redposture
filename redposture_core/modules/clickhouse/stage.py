"""Runtime entrypoint for the clickhouse audit module."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from ...audit_config import AuditConfig
from ...audit_models import AuditRecord
from ...console import Console
from ...cve_collectors import collect_clickhouse_cves
from ...discovery_options import DEFAULT_DISCOVER_TIME
from ...shell_capture import CommandResult, ShellView
from ...show_limits import dump_flag_enabled, dump_flag_limit, show_flag_enabled, show_flag_limit
from ...stage_runtime import (
    AuditCommandPlan,
    AuditCommandRunner,
    AuditCredentialRun,
    ModuleAuditSpec,
    build_basic_audit_plan,
    command_result_exit_code,
    merge_audit_credential_runs,
    sort_default_audit_credential_runs,
)
from . import actions, async_detect, completed_discovery, policy, render

_DEFAULT_PORT = 9000
_DEFAULT_PORTS: tuple[int, ...] = (9000, 19000, 29000)
_DEFAULT_HTTP_PORT = 8123
_DEFAULT_HTTP_PORTS: tuple[int, ...] | None = (8123, 18123)
_DEFAULT_TLS_PORT = 9440
_DEFAULT_HTTPS_PORT = 8443
_AUTO_PORT_PROTOCOLS = {
    9000: "native",
    19000: "native",
    29000: "native",
    8123: "http",
    18123: "http",
    9440: "native",
    8443: "http",
}
_PRODUCTION_HOST_STAGE = actions.host_stage
_PRODUCTION_AUDIT_HOST = actions._audit_clickhouse_host


def build_clickhouse_plan(args: Any) -> AuditCommandPlan:
    tls_enabled = bool(getattr(args, "tls", False))
    protocol = _raw_protocol(args)
    default_port: int
    default_ports: tuple[int, ...] | None
    if protocol == "auto":
        default_port = _DEFAULT_TLS_PORT if tls_enabled else _DEFAULT_PORT
        default_ports = (
            (_DEFAULT_TLS_PORT, _DEFAULT_HTTPS_PORT) if tls_enabled else (*_DEFAULT_PORTS, _DEFAULT_HTTP_PORT, 18123)
        )
        plan = build_basic_audit_plan(args, default_port=default_port, default_ports=default_ports)
    elif protocol == "http":
        default_port = _DEFAULT_HTTPS_PORT if tls_enabled else _DEFAULT_HTTP_PORT
        default_ports = (_DEFAULT_HTTPS_PORT,) if tls_enabled else _DEFAULT_HTTP_PORTS
        plan = build_basic_audit_plan(args, default_port=default_port, default_ports=default_ports)
    else:
        default_port = _DEFAULT_TLS_PORT if tls_enabled else _DEFAULT_PORT
        default_ports = (_DEFAULT_TLS_PORT,) if tls_enabled else _DEFAULT_PORTS
        plan = build_basic_audit_plan(args, default_port=default_port, default_ports=default_ports)
    explicit_port = getattr(args, "port", None) is not None or bool(str(getattr(args, "ports", "") or "").strip())
    if not explicit_port and plan.target_plan is not None:
        plan = replace(plan, target_plan=plan.target_plan.with_scheme_default_ports({"http": 80, "https": 443}))
    defaults = (
        sort_default_audit_credential_runs(
            AuditCredentialRun(username=username, password=password, source=source)
            for username, password, source in actions._build_credential_candidates(None, None, True)
        )
        if bool(getattr(args, "defcreds", False))
        else ()
    )
    return replace(
        plan,
        credential_runs=merge_audit_credential_runs(plan.credential_runs, defaults),
    )


def _force_single_default_port(args: Any) -> None:
    if getattr(args, "port", None) is None and getattr(args, "ports", None) is None:
        if bool(getattr(args, "tls", False)):
            args.port = _DEFAULT_HTTPS_PORT if _raw_protocol(args) == "http" else _DEFAULT_TLS_PORT
        else:
            args.port = _DEFAULT_HTTP_PORT if _raw_protocol(args) == "http" else _DEFAULT_PORT


def _build_clickhouse_host_stage_options(args: Any) -> dict[str, Any]:
    table_targets = actions._normalize_table_targets(list(getattr(args, "tables", None) or []))
    table_columns, columns_error = actions._normalize_column_names(list(getattr(args, "columns", None) or []))
    if columns_error:
        raise ValueError(columns_error)
    exclusions = tuple(
        item.strip()
        for raw in list(getattr(args, "discover_exclude", None) or [])
        for item in str(raw).split(",")
        if item.strip()
    )
    detectors = tuple(item.strip() for item in str(getattr(args, "detectors", "") or "").split(",") if item.strip())
    return {
        "database": str(getattr(args, "database", "default") or "default"),
        "protocol": _raw_protocol(args),
        "show_databases": show_flag_enabled(getattr(args, "show_databases", False)),
        "show_tables": show_flag_enabled(getattr(args, "show_tables", False)),
        "show_columns": show_flag_enabled(getattr(args, "show_columns", False)),
        "table_targets": table_targets,
        "table_columns": table_columns,
        "dump_table_rows": dump_flag_enabled(getattr(args, "dump", False)),
        "execute_command": str(getattr(args, "execute", "") or "").strip() or None,
        "sql_command": str(getattr(args, "sql_cmd", "") or "").strip() or None,
        "show_databases_limit": show_flag_limit(getattr(args, "show_databases", False)),
        "show_tables_limit": show_flag_limit(getattr(args, "show_tables", False)),
        "show_columns_limit": show_flag_limit(getattr(args, "show_columns", False)),
        "port_protocols": {int(port): _AUTO_PORT_PROTOCOLS.get(int(port), "native") for port in _AUTO_PORT_PROTOCOLS}
        if _raw_protocol(args) == "auto"
        else None,
        "dump_row_limit": dump_flag_limit(getattr(args, "dump", False)),
        "discover": bool(getattr(args, "discover", False)),
        "discover_resume": bool(getattr(args, "resume", False)),
        "discover_checkpoint": getattr(args, "checkpoint", None),
        "discover_chunk_rows": int(getattr(args, "discover_chunk_rows", 1000)),
        "discover_max_query_time": float(getattr(args, "max_query_time", 10.0)),
        "discover_max_query_rows": int(getattr(args, "max_query_rows", 100000)),
        "discover_max_query_bytes": int(getattr(args, "max_query_bytes", 0)),
        "discover_max_memory": (
            int(args.max_query_memory) if getattr(args, "max_query_memory", None) is not None else None
        ),
        "discover_max_threads": int(getattr(args, "discover_max_threads", 1)),
        "discover_exclusions": exclusions,
        "discover_detectors": detectors,
        "discover_redact": bool(getattr(args, "discover_redact", False)),
        "discover_max_seconds": (
            float(getattr(args, "discover_time", None) or DEFAULT_DISCOVER_TIME)
            if bool(getattr(args, "discover", False))
            else None
        ),
        "discover_max_total_bytes": getattr(args, "discover_max_bytes", None),
    }


def build_clickhouse_spec(args: Any) -> ModuleAuditSpec:
    options = _build_clickhouse_host_stage_options(args)
    host_stage_options = {key: value for key, value in options.items() if not key.startswith("discover")}
    resolved_host_stage = getattr(actions, _PRODUCTION_HOST_STAGE.__name__, _PRODUCTION_HOST_STAGE)
    use_lifecycle_hooks = (
        actions.host_stage is _PRODUCTION_HOST_STAGE
        and resolved_host_stage is _PRODUCTION_HOST_STAGE
        and actions._audit_clickhouse_host is _PRODUCTION_AUDIT_HOST
    )

    def _state_factory(_ctx: Any) -> actions.ClickHouseLifecycleState:
        return actions.ClickHouseLifecycleState()

    def _detect(ctx: Any) -> AuditRecord:
        return AuditRecord.from_mapping(
            actions.detect_clickhouse(ctx, options),
            module="clickhouse",
            service="clickhouse",
        )

    async def _detect_async(ctx: Any, http: Any) -> AuditRecord:
        return await async_detect.detect(ctx, http, options)

    def _auth(ctx: Any, record: Any) -> AuditRecord:
        return AuditRecord.from_mapping(
            actions.authenticate_clickhouse(ctx, record, options),
            module="clickhouse",
            service="clickhouse",
        )

    def _data(ctx: Any, record: Any) -> AuditRecord:
        return AuditRecord.from_mapping(
            actions.collect_clickhouse_data(ctx, record, options),
            module="clickhouse",
            service="clickhouse",
        )

    def _deep_gate(record: AuditRecord) -> tuple[bool, str]:
        status = str(record.status or "unknown")
        allowed = status in actions._CLICKHOUSE_DEEP_STATUSES
        return allowed, f"status={status}"

    return ModuleAuditSpec(
        module="clickhouse",
        label="CLICKHOUSE",
        default_port=_DEFAULT_PORT,
        host_stage=actions.host_stage,
        host_stage_options=host_stage_options,
        detect=_detect if use_lifecycle_hooks else None,
        detect_async=_detect_async if use_lifecycle_hooks else None,
        async_detect_sync_hook=_detect if use_lifecycle_hooks else None,
        auth=_auth if use_lifecycle_hooks else None,
        data=_data if use_lifecycle_hooks else None,
        cve_collect=collect_clickhouse_cves,
        lifecycle_state_factory=_state_factory if use_lifecycle_hooks else None,
        lifecycle_state_close=(lambda state: state.close()) if use_lifecycle_hooks else None,
        deep_gate=_deep_gate,
        render_module=render,
        colorize=render._render_colored_clickhouse_line,
        is_detected=lambda record: record.extra.get("is_clickhouse") is True,
        # E3 opt-in: ClickHouse anon-open (default_user w/ empty password) is
        # already confirmed by the detect probe.
        keep_anonymous_open_no_auth=True,
        suppress_undetected_records_in_text=True,
        continue_after_credential_error=bool(getattr(args, "defcreds", False)),
        continue_after_credential_success=bool(getattr(args, "defcreds", False)),
        credential_attempt_detail_fields=("credential_capabilities",),
        preserve_completed_frontier=bool(getattr(args, "discover", False)),
        materialize_completed_data_checkpoint=(
            completed_discovery.materialize_checkpoint if bool(getattr(args, "discover", False)) else None
        ),
        close_completed_data_checkpoint=(
            completed_discovery.close_checkpoint if bool(getattr(args, "discover", False)) else None
        ),
        structured_output_redact_fields=("_clickhouse_checkpoint_actor",),
    )


def run_clickhouse_stage(args: Any, logger: Any) -> int:
    cfg = AuditConfig.from_namespace(args)
    console = Console(debug=cfg.debug)
    if hasattr(console, "set_structured_output"):
        console.set_structured_output(cfg.output_format == "json")
    actions._configure_clickhouse_loggers()
    validation_rc = policy.validate_args(args, console)
    if validation_rc is not None:
        return int(validation_rc)
    try:
        plan = build_clickhouse_plan(args)
    except ValueError as exc:
        console.error(str(exc))
        return 2
    has_http_url = bool(
        plan.target_plan is not None and (plan.target_plan.has_scheme("http") or plan.target_plan.has_scheme("https"))
    )
    try:
        if _raw_protocol(args) in {"http", "auto"} or has_http_url:
            actions._load_clickhouse_connect_module()
        if _raw_protocol(args) in {"native", "auto"}:
            actions._load_clickhouse_driver_client()
    except RuntimeError as exc:
        console.error(str(exc))
        return 2
    if bool(getattr(args, "os_shell", False)):
        return _run_clickhouse_os_shell(args, logger, console)
    if bool(getattr(args, "sql_shell", False)):
        return _run_clickhouse_sql_shell(args, logger, console)
    _emit_debug_start(args, console, plan)
    try:
        runner = AuditCommandRunner(args=args, spec=build_clickhouse_spec(args), logger=logger, console=console)
        result = runner.run_plan(plan)
    except ValueError as exc:
        console.error(str(exc))
        return 2
    except OSError as exc:
        console.error(f"failed to process clickhouse output: {exc}")
        return 2
    if any(bool(record.get("requested_operation_failure")) for record in result.records):
        return 1
    return command_result_exit_code(result)


def _emit_debug_start(args: Any, console: Any, plan: AuditCommandPlan) -> None:
    cfg = AuditConfig.from_namespace(args)
    if not cfg.debug:
        return
    mode = "detect-only"
    if getattr(args, "password", None) is not None:
        mode = "provided-creds"
    elif bool(getattr(args, "defcreds", False)):
        mode = "default-creds"
    suffix = f" format={cfg.output_format}"
    if cfg.output:
        suffix += f" output={args.output}"
    console.info(
        "clickhouse audit started: "
        f"hosts={plan.target_count} ports={len(plan.ports) or len(plan.targets_by_port)} "
        f"timeout={getattr(args, 'timeout', 5.0)}s "
        f"workers={getattr(args, 'workers', 1)} retries={getattr(args, 'retries', 0)} mode={mode} "
        f"protocol={_raw_protocol(args)} database={getattr(args, 'database', 'default')}{suffix}"
    )


def _raw_protocol(args: Any) -> str:
    if bool(getattr(args, "http", False)):
        return "http"
    return str(getattr(args, "protocol", None) or "native")


def _clickhouse_transport_kwargs(args: Any) -> dict[str, Any]:
    tls = actions._ChTlsConfig(
        enabled=bool(getattr(args, "tls", False)),
        verify=bool(getattr(args, "tls_ca", None)),
        ca_file=getattr(args, "tls_ca", None),
        cert_file=getattr(args, "tls_cert", None),
        key_file=getattr(args, "tls_key", None),
        server_name=getattr(args, "tls_server_name", None),
    )
    proxy = getattr(args, "_proxy_config", getattr(args, "proxy", None))
    return actions._ch_transport_kwargs(tls, proxy)


def _check_clickhouse_shell_target(
    args: Any,
    cfg: AuditConfig,
    plan: AuditCommandPlan,
    *,
    host: str,
    port: int,
    protocol: str,
    table_targets: list[str],
    table_columns: list[str],
) -> dict[str, Any]:
    """Audit the shell target with the already-normalized credential plan."""

    credential_candidates = [
        {
            "username": credential.username,
            "password": credential.password,
            "source": credential.source,
        }
        for credential in plan.credential_runs
        if credential.username is not None or credential.password is not None
    ]
    return actions._audit_clickhouse_host(
        host=str(host),
        port=int(port),
        timeout=cfg.timeout,
        retries=cfg.retries,
        username=None,
        password=None,
        defcreds=False,
        database=str(getattr(args, "database", "default") or "default"),
        protocol=protocol,
        show_databases=bool(getattr(args, "show_databases", False)),
        show_tables=bool(getattr(args, "show_tables", False)),
        show_columns=bool(getattr(args, "show_columns", False)),
        table_targets=table_targets,
        table_columns=table_columns,
        dump_table_rows=bool(getattr(args, "dump", False)),
        execute_command=None,
        sql_command=None,
        credential_candidates=credential_candidates,
        **_clickhouse_transport_kwargs(args),
    )


def _run_clickhouse_sql_shell(args: Any, logger: Any, console: Any) -> int:
    cfg = AuditConfig.from_namespace(args)
    _force_single_default_port(args)
    try:
        plan = build_clickhouse_plan(args)
    except ValueError as exc:
        console.error(str(exc))
        return 2
    try:
        _idx, host, port, _target = plan.require_single_target_spec()
    except ValueError as exc:
        console.error(f"--sql-shell {exc}")
        return 2
    protocol = "http" if _raw_protocol(args) == "http" else "native"
    table_targets = actions._normalize_table_targets(list(getattr(args, "tables", None) or []))
    table_columns, _columns_error = actions._normalize_column_names(list(getattr(args, "columns", None) or []))
    record = _check_clickhouse_shell_target(
        args,
        cfg,
        plan,
        host=str(host),
        port=int(port),
        protocol=protocol,
        table_targets=table_targets,
        table_columns=table_columns,
    )
    _emit_clickhouse_record(record, "txt")
    if not bool(record.get("is_clickhouse")):
        return 1
    if str(record.get("status") or "") in {"auth_required", "fail"}:
        return 1

    shell_user = str(record.get("effective_username") or "default")
    effective_password = record.get("effective_password")
    shell_password = "" if effective_password is None else str(effective_password)
    shell_protocol = str(record.get("protocol") or protocol)
    readline_module = actions._load_readline_module()
    console.success("clickhouse sql-shell ready; type 'exit' or 'quit' to stop")
    shell_session: actions._ChSession | None = None
    try:
        while True:
            try:
                raw_query = input("ch-sql> ")
            except (EOFError, KeyboardInterrupt):
                console.plain("")
                break
            query = raw_query.strip()
            if not query:
                continue
            if query.lower() in {"exit", "quit"}:
                break
            actions._add_readline_history(readline_module, query)
            if shell_session is None:
                shell_session, connect_error = actions._open_shell_session(
                    host=str(host),
                    port=int(port),
                    timeout=cfg.timeout,
                    retries=cfg.retries,
                    protocol=shell_protocol,
                    username=shell_user,
                    password=shell_password,
                    database=str(record.get("effective_database") or getattr(args, "database", "default") or "default"),
                    **_clickhouse_transport_kwargs(args),
                )
                if shell_session is None:
                    console.error(connect_error or "failed to open ClickHouse shell session")
                    continue
            output, error = actions._run_sql_query(shell_session, query)
            if error and actions._probe_error_info(error).retryable:
                actions._close_client(shell_session.protocol, shell_session.client)
                shell_session = None
                error = f"{error}; connection will be restored before the next command"
            shell_record = dict(record)
            shell_record.update(
                {
                    "sql_command": query,
                    "sql_attempted": True,
                    "sql_ok": error is None,
                    "sql_output": output,
                    "sql_error": error,
                }
            )
            for line in render._format_sql_detail_records(shell_record, "txt"):
                print(line)
            if cfg.debug and hasattr(logger, "log"):
                logger.log(
                    "clickhouse",
                    (str(host), int(port)),
                    phase="sql_shell",
                    query=query,
                    sql_ok=error is None,
                    sql_error=error,
                )
    finally:
        if shell_session is not None:
            actions._close_client(shell_session.protocol, shell_session.client)
    return 0


def _run_clickhouse_os_shell(args: Any, logger: Any, console: Any) -> int:
    cfg = AuditConfig.from_namespace(args)
    _force_single_default_port(args)
    try:
        plan = build_clickhouse_plan(args)
    except ValueError as exc:
        console.error(str(exc))
        return 2
    try:
        _idx, host, port, _target = plan.require_single_target_spec()
    except ValueError as exc:
        console.error(f"--os-shell {exc}")
        return 2
    protocol = "http" if _raw_protocol(args) == "http" else "native"
    table_targets = actions._normalize_table_targets(list(getattr(args, "tables", None) or []))
    table_columns, _columns_error = actions._normalize_column_names(list(getattr(args, "columns", None) or []))
    record = _check_clickhouse_shell_target(
        args,
        cfg,
        plan,
        host=str(host),
        port=int(port),
        protocol=protocol,
        table_targets=table_targets,
        table_columns=table_columns,
    )
    _emit_clickhouse_record(record, "txt")
    if not bool(record.get("is_clickhouse")):
        return 1
    if str(record.get("status") or "") in {"auth_required", "fail"}:
        return 1

    shell_user = str(record.get("effective_username") or "default")
    effective_password = record.get("effective_password")
    shell_password = "" if effective_password is None else str(effective_password)
    shell_protocol = str(record.get("protocol") or protocol)
    readline_module = actions._load_readline_module()
    shell_session: actions._ChSession | None = None
    shell_view = ShellView()
    try:
        while True:
            try:
                raw_command = input("ch-os> ")
            except (EOFError, KeyboardInterrupt):
                console.plain("")
                break
            command = raw_command.strip()
            if not command:
                continue
            if command.lower() in {"exit", "quit"}:
                break
            handled, should_exit = shell_view.handle(raw_command, console)
            if should_exit:
                break
            if handled:
                continue
            actions._add_readline_history(readline_module, command)
            if shell_session is None:
                shell_session, connect_error = actions._open_shell_session(
                    host=str(host),
                    port=int(port),
                    timeout=cfg.timeout,
                    retries=cfg.retries,
                    protocol=shell_protocol,
                    username=shell_user,
                    password=shell_password,
                    database=str(record.get("effective_database") or getattr(args, "database", "default") or "default"),
                    **_clickhouse_transport_kwargs(args),
                )
                if shell_session is None:
                    console.error(connect_error or "failed to open ClickHouse shell session")
                    continue
            try:
                result = actions._run_execute_command_bytes(
                    shell_session, raw_command, max_bytes=shell_view.capture_bytes
                )
            except KeyboardInterrupt:
                result = CommandResult(error="interrupted locally", outcome_unknown=True)
            if result.outcome_unknown or (result.error and actions._probe_error_info(result.error).retryable):
                actions._close_client(shell_session.protocol, shell_session.client)
                shell_session = None
            shell_view.show(result, console)
            if cfg.debug and hasattr(logger, "log"):
                logger.log(
                    "clickhouse",
                    (str(host), int(port)),
                    phase="os_shell",
                    command=command,
                    execute_ok=result.exit_code == 0 and result.error is None,
                    execute_error=result.error,
                )
    finally:
        if shell_session is not None:
            actions._close_client(shell_session.protocol, shell_session.client)
    return 0


def _emit_clickhouse_record(record: dict[str, Any], output_format: str) -> None:
    if bool(record.get("is_clickhouse")) and str(record.get("status") or "") != "fail":
        print(render._format_detect_record(record, output_format))
    for formatter in (
        render._format_auth_attempt_detail_records,
        render._format_record,
        render._format_databases_detail_records,
        render._format_grouped_table_detail_records,
        render._format_table_columns_detail_records,
        render._format_discover_detail_records,
        render._format_execute_detail_records,
    ):
        lines = formatter(record, output_format)
        if isinstance(lines, str):
            lines = [lines]
        for line in lines:
            if line:
                print(line)


__all__ = [
    "build_clickhouse_plan",
    "build_clickhouse_spec",
    "_build_clickhouse_host_stage_options",
    "run_clickhouse_stage",
]
