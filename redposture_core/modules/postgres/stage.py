"""Runtime entrypoint for the postgres audit module."""

from __future__ import annotations

import ipaddress
import random
import threading
import time
from collections import deque
from collections.abc import Callable, Generator, Iterable, Iterator
from concurrent.futures import Future, InvalidStateError
from contextlib import AbstractContextManager, contextmanager, nullcontext
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from typing import Any

from ...audit_config import AuditConfig
from ...audit_models import AuditRecord
from ...clients.session_handoff import SessionHandoff
from ...console import Console
from ...cve_collectors import collect_postgres_cves
from ...detect_failures import note_detection_failure
from ...discovery_spool import contains_spooled
from ...scheduler import WorkPause, run_paused_sync
from ...shell_capture import CommandResult, ShellView, read_shell_command
from ...show_limits import dump_flag_enabled, dump_flag_limit, show_flag_enabled, show_flag_limit
from ...stage_runtime import (
    AuditCommandPlan,
    AuditCommandRunner,
    AuditCredentialRun,
    AuditHookContext,
    ModuleAuditSpec,
    build_basic_audit_plan,
    build_basic_credential_runs,
    command_result_exit_code,
    merge_audit_credential_runs,
    sort_default_audit_credential_runs,
)
from ...utils import is_signature_compat_typeerror
from . import actions, async_detect, policy, render
from .session import session_scope

_DEFAULT_PORT = 5432
_DEFAULT_PORTS: tuple[int, ...] | None = (5432, 6432, 15432, 16432, 25432, 26432, 80, 443, 3000)
_POSTGRES_HOST_STAGE = actions.host_stage
_POSTGRES_HOST_STAGE_NAME = actions.host_stage.__name__
_POSTGRES_HOST_STAGE_IMPL = getattr(actions, _POSTGRES_HOST_STAGE_NAME, actions.host_stage)
_POSTGRES_AUDIT_HOST_IMPL = actions._audit_postgres_host


@dataclass
class _PostgresLifecycleState:
    sessions: SessionHandoff = field(default_factory=SessionHandoff)
    detect_record: AuditRecord | None = None
    deep_records: dict[tuple[str | None, str | None, str], AuditRecord] = field(default_factory=dict)


@dataclass
class _PostgresHostCredentialState:
    lock: Any = field(default_factory=threading.Lock)
    last_finished_at: float | None = None
    cooldown_until: float = 0.0
    overload_streak: int = 0
    owner: _PostgresCredentialSlot | None = None
    waiters: deque[_PostgresCredentialSlot] = field(default_factory=deque)


class _PostgresCredentialSlot:
    """FIFO host lease, with socket-free admission expressed as waits."""

    def __init__(self, coordinator: _PostgresCredentialCoordinator, host: str):
        self.coordinator = coordinator
        self.host_key = coordinator._host_key(host)
        self.state = coordinator._state(host)
        self.granted: Future[None] = Future()
        self.ready = self.closed = False
        self.ready_at = self.wait_seconds = 0.0
        with self.state.lock:
            immediate = self.state.owner is None
            if immediate:
                self.state.owner = self
                self._grant_locked()
            else:
                self.state.waiters.append(self)
        if immediate:
            self._notify()

    def _grant_locked(self) -> None:
        now = self.coordinator._monotonic()
        paced_start = now
        if self.state.last_finished_at is not None:
            paced_start = self.state.last_finished_at + float(self.coordinator._uniform(0.10, 0.25))
        self.wait_seconds = max(0.0, max(paced_start, self.state.cooldown_until) - now)
        self.ready_at = now + self.wait_seconds

    def _notify(self) -> None:
        try:
            self.granted.set_result(None)
        except InvalidStateError:
            if not self.closed and not self.granted.cancelled():
                raise

    def steps(self) -> Generator[WorkPause, None, None]:
        if not self.granted.done():
            yield self.granted
        self.granted.result()
        delay = max(0.0, self.ready_at - self.coordinator._monotonic())
        if delay > 0:
            yield delay
        if self.closed:
            raise RuntimeError("postgres credential slot already closed")
        self.ready = True

    def close(self) -> None:
        notify = None
        with self.state.lock:
            if self.closed:
                return
            self.closed = True
            if self.state.owner is self:
                if self.ready:
                    self.state.last_finished_at = self.coordinator._monotonic()
                self.state.owner = None
                while self.state.waiters:
                    waiter = self.state.waiters.popleft()
                    if not waiter.closed and not waiter.granted.cancelled():
                        self.state.owner = waiter
                        waiter._grant_locked()
                        notify = waiter
                        break
            else:
                try:
                    self.state.waiters.remove(self)
                except ValueError:
                    if not self.granted.cancelled():
                        raise
        self.granted.cancel()
        if notify is not None:
            notify._notify()


_POSTGRES_CREDENTIAL_SLOT: ContextVar[_PostgresCredentialSlot | None] = ContextVar(
    "postgres_credential_slot", default=None
)


class _PostgresCredentialCoordinator:
    """Serialize and pace credential handshakes for each target host."""

    def __init__(
        self,
        *,
        monotonic: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        uniform: Callable[[float, float], float] = random.uniform,
    ) -> None:
        self._monotonic = monotonic
        self._sleep = sleep
        self._uniform = uniform
        self._states: dict[str, _PostgresHostCredentialState] = {}
        self._states_lock = threading.Lock()

    @staticmethod
    def _host_key(host: str) -> str:
        value = str(host or "").strip()
        try:
            return ipaddress.ip_address(value).compressed
        except ValueError:
            return value.rstrip(".").casefold()

    def _state(self, host: str) -> _PostgresHostCredentialState:
        key = self._host_key(host)
        with self._states_lock:
            state = self._states.get(key)
            if state is None:
                state = _PostgresHostCredentialState()
                self._states[key] = state
            return state

    @contextmanager
    def slot(self, host: str) -> Iterator[float]:
        """Yield after the host's previous credential attempt and cooldown."""

        slot = self.admission(host)
        try:
            run_paused_sync(slot.steps(), sleep=self._sleep)
            yield slot.wait_seconds
        finally:
            slot.close()

    def admission(self, host: str) -> _PostgresCredentialSlot:
        return _PostgresCredentialSlot(self, host)

    def observe(self, host: str, record: AuditRecord) -> float:
        """Apply a bounded host cooldown after an explicit overload response."""

        state = self._state(host)
        with state.lock:
            if not _postgres_is_transient_overload(record):
                state.overload_streak = 0
                return 0.0
            state.overload_streak += 1
            cooldown = min(2.0, 0.50 * (2 ** (state.overload_streak - 1)))
            state.cooldown_until = max(state.cooldown_until, self._monotonic() + cooldown)
            return cooldown


_POSTGRES_OVERLOAD_SQLSTATES = {"53300", "53400", "57P03"}
_POSTGRES_OVERLOAD_MARKERS = (
    "too many connections",
    "remaining connection slots are reserved",
    "max_client_conn",
    "no more connections allowed",
    "connection pool exhausted",
    "pooler is paused",
    "server login has been failing",
    "query_wait_timeout",
)


def _postgres_is_transient_overload(record: AuditRecord) -> bool:
    sqlstate = str(record.extra.get("sqlstate") or "").upper()
    if sqlstate in _POSTGRES_OVERLOAD_SQLSTATES:
        return True
    error = str(record.extra.get("error") or "").casefold()
    return any(marker in error for marker in _POSTGRES_OVERLOAD_MARKERS)


def build_postgres_plan(args: Any) -> AuditCommandPlan:
    return build_basic_audit_plan(args, default_port=_DEFAULT_PORT, default_ports=_DEFAULT_PORTS)


def _postgres_credential_key(ctx: AuditHookContext) -> tuple[str | None, str | None, str]:
    credential = ctx.credential
    return credential.username, credential.password, credential.source


def _postgres_lifecycle_state_factory(_ctx: AuditHookContext) -> _PostgresLifecycleState:
    return _PostgresLifecycleState(sessions=SessionHandoff(getattr(_ctx, "session_budget", None)))


def _postgres_record(payload: AuditRecord | dict[str, Any]) -> AuditRecord:
    if isinstance(payload, AuditRecord):
        return payload
    return AuditRecord.from_mapping(dict(payload), module="postgres", service="postgres")


def _postgres_tls_config_from_args(args: Any) -> actions._PgTlsConfig:
    return actions._pg_tls_config(
        str(getattr(args, "sslmode", "disable") or "disable"),
        getattr(args, "ssl_ca", None),
        getattr(args, "ssl_cert", None),
        getattr(args, "ssl_key", None),
        getattr(args, "ssl_server_name", None),
    )


def _postgres_tls_stage_kwargs(args: Any) -> dict[str, Any]:
    config = _postgres_tls_config_from_args(args)
    if config == actions._PgTlsConfig():
        return {}
    return {
        "sslmode": config.sslmode,
        "ssl_ca": config.ca_file,
        "ssl_cert": config.cert_file,
        "ssl_key": config.key_file,
        "ssl_server_name": config.server_name,
    }


def _resolved_postgres_host_stage() -> Any:
    if actions.host_stage is not _POSTGRES_HOST_STAGE:
        return actions.host_stage
    return getattr(actions, _POSTGRES_HOST_STAGE_NAME, actions.host_stage)


def _postgres_host_stage_is_replaced() -> bool:
    return (
        _resolved_postgres_host_stage() is not _POSTGRES_HOST_STAGE_IMPL
        or actions._audit_postgres_host is not _POSTGRES_AUDIT_HOST_IMPL
    )


def _postgres_detect(ctx: AuditHookContext) -> AuditRecord:
    """Classify PostgreSQL with one anonymous startup and no capability queries."""

    if _postgres_host_stage_is_replaced():
        record = _postgres_run_host_stage(ctx, run_deep_checks=False, username=None, password=None, source="anonymous")
        if isinstance(ctx.lifecycle_state, _PostgresLifecycleState):
            ctx.lifecycle_state.detect_record = record
        return record

    cfg = AuditConfig.from_namespace(ctx.args)
    target_database = actions._pg_selected_database(getattr(ctx.args, "database", None)) or "postgres"
    attempts = max(1, cfg.retries + 1)
    started = time.monotonic()
    last_error: str | None = None

    for attempt in range(attempts):
        try:
            with session_scope(
                ctx.host,
                ctx.port,
                cfg.timeout,
                username="postgres",
                password=None,
                database=target_database,
                tls_config=_postgres_tls_config_from_args(ctx.args),
                cache=getattr(getattr(ctx, "lifecycle_state", None), "sessions", None),
                retain=not bool(getattr(ctx, "credential_runs", ())),
            ) as (_sock, session):
                pass
            payload = {
                "timestamp": actions.utc_now_iso(),
                "host": ctx.host,
                "port": ctx.port,
                "service": "postgres",
                "module": "postgres",
                "database": target_database,
                "auth_database": target_database,
                "is_postgres": True,
                "status": "open_no_auth",
                "auth_required": session.auth_required,
                "auth_method": session.auth_method,
                "server_version": session.server_version,
                **actions._pg_startup_record_fields(session, username="postgres", database=target_database),
                "provided_credentials": False,
                "defcreds_enabled": False,
                "effective_username": "postgres",
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "error": None,
            }
            record = _postgres_record(payload)
            if isinstance(ctx.lifecycle_state, _PostgresLifecycleState):
                ctx.lifecycle_state.detect_record = record
            return record
        except actions._PgAuditError as exc:
            note_detection_failure(exc, operation="postgres_startup")
            status = (
                "auth_required"
                if exc.detected and exc.auth_required is True
                else ("unknown_auth" if exc.detected else "fail")
            )
            payload = {
                "timestamp": actions.utc_now_iso(),
                "host": ctx.host,
                "port": ctx.port,
                "service": "postgres",
                "module": "postgres",
                "database": target_database,
                "auth_database": target_database,
                "is_postgres": bool(exc.detected),
                "status": status,
                "auth_required": True if status == "auth_required" else exc.auth_required,
                "auth_method": exc.auth_method,
                "sqlstate": exc.sqlstate,
                "failure_phase": exc.failure_phase or ("startup" if exc.detected else "connect"),
                "error_kind": exc.error_kind or ("startup_rejected" if exc.detected else "connection_error"),
                **actions._pg_startup_record_fields(exc, username="postgres", database=target_database),
                "provided_credentials": False,
                "defcreds_enabled": False,
                "effective_username": "postgres",
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "error": str(exc),
            }
            record = _postgres_record(payload)
            if isinstance(ctx.lifecycle_state, _PostgresLifecycleState):
                ctx.lifecycle_state.detect_record = record
            return record
        except (OSError, ValueError, ConnectionError) as exc:
            note_detection_failure(exc, operation="postgres_startup")
            last_error = str(exc)
            if attempt < attempts - 1:
                time.sleep(actions._retry_delay(attempt))

    record = _postgres_record(
        {
            "timestamp": actions.utc_now_iso(),
            "host": ctx.host,
            "port": ctx.port,
            "service": "postgres",
            "module": "postgres",
            "database": target_database,
            "auth_database": target_database,
            "is_postgres": False,
            "status": "fail",
            "auth_required": None,
            "provided_credentials": False,
            "defcreds_enabled": False,
            "effective_username": "postgres",
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "error": last_error or "connection failed",
            "failure_phase": "connect",
            "error_kind": "transport_error",
            "password_sent": False,
            "credential_verified": None,
            "startup_username": "postgres",
            "startup_database": target_database,
        }
    )
    if isinstance(ctx.lifecycle_state, _PostgresLifecycleState):
        ctx.lifecycle_state.detect_record = record
    return record


def _postgres_run_host_stage(
    ctx: AuditHookContext,
    *,
    run_deep_checks: bool,
    username: str | None,
    password: str | None,
    source: str,
) -> AuditRecord:
    cfg = AuditConfig.from_namespace(ctx.args)
    resolved_stage = _resolved_postgres_host_stage()
    discovery_kwargs = (
        {
            "discover_ctx": ctx,
            "discover_implicit_dump": bool(getattr(ctx.args, "_discover_implicit_dump", False)),
        }
        if run_deep_checks
        and bool(getattr(ctx.args, "discover", False))
        and resolved_stage is _POSTGRES_HOST_STAGE_IMPL
        else {}
    )
    record = resolved_stage(
        host=ctx.host,
        port=ctx.port,
        timeout=cfg.timeout,
        retries=cfg.retries,
        username=username,
        password=password,
        defcreds=source == "default",
        database=actions._pg_selected_database(getattr(ctx.args, "database", None)),
        show_databases=run_deep_checks and show_flag_enabled(getattr(ctx.args, "show_databases", False)),
        show_tables=run_deep_checks and show_flag_enabled(getattr(ctx.args, "show_tables", False)),
        show_row_counts=run_deep_checks and bool(getattr(ctx.args, "show_row_counts", False)),
        show_columns=run_deep_checks and show_flag_enabled(getattr(ctx.args, "show_columns", False)),
        table_targets=list(getattr(ctx.args, "table_targets", []) or []) if run_deep_checks else [],
        table_targets_by_database=(
            dict(getattr(ctx.args, "table_targets_by_database", {}) or {}) if run_deep_checks else {}
        ),
        table_columns=list(getattr(ctx.args, "table_columns", []) or []) if run_deep_checks else [],
        dump_table_rows=run_deep_checks and bool(getattr(ctx.args, "dump_table_rows", False)),
        dump_row_limit=getattr(ctx.args, "dump_row_limit", None) if run_deep_checks else None,
        execute_command=str(getattr(ctx.args, "execute", "") or "").strip() or None if run_deep_checks else None,
        sql_command=str(getattr(ctx.args, "sql_cmd", "") or "").strip() or None if run_deep_checks else None,
        os_read_path=str(getattr(ctx.args, "os_read", "") or "").strip() or None if run_deep_checks else None,
        privesc_check=run_deep_checks and bool(getattr(ctx.args, "privesc_check", False)),
        show_databases_limit=(show_flag_limit(getattr(ctx.args, "show_databases", False)) if run_deep_checks else None),
        show_tables_limit=show_flag_limit(getattr(ctx.args, "show_tables", False)) if run_deep_checks else None,
        show_columns_limit=show_flag_limit(getattr(ctx.args, "show_columns", False)) if run_deep_checks else None,
        run_deep_checks=run_deep_checks,
        debug=cfg.debug,
        debug_emit=ctx.debug_emit,
        **_postgres_tls_stage_kwargs(ctx.args),
        **discovery_kwargs,
        **(
            {"session_cache": ctx.lifecycle_state.sessions}
            if isinstance(ctx.lifecycle_state, _PostgresLifecycleState) and not _postgres_host_stage_is_replaced()
            else {}
        ),
    )
    if (
        run_deep_checks
        and bool(getattr(ctx.args, "discover", False))
        and isinstance(record, dict)
        and cfg.output_format == "txt"
        and not getattr(ctx.args, "_discover_implicit_dump", False)
        and contains_spooled(record.get("table_dumps"))
    ):
        record["_stream_lines_file"] = render.spool_table_dump_details(record)
        record["_postgres_dump_streamed"] = True
    return _postgres_record(record)


def _postgres_auth_probe_record(
    ctx: AuditHookContext,
    record: AuditRecord,
) -> AuditRecord:
    """Normalize a compatibility host-stage result into an auth-only verdict."""

    payload = record.to_dict()
    status = str(record.status or "")
    verified = record.extra.get("credential_verified")
    if not isinstance(verified, bool):
        verified = None
    if _postgres_host_stage_is_replaced() and status in {"valid_credentials", "weak_default_creds"}:
        # Test/embedding replacements often omit a truthful auth_required
        # value. Their accepted status remains the compatibility contract.
        verified = True
    verification: str
    if status == "open_no_auth" or (record.auth_required is False and not verified):
        status = "invalid_credentials_anonymous"
        verified = None
        verification = "unverified"
    elif verified and ctx.credential.source == "default":
        status = "weak_default_creds"
        verification = "verified"
    elif verified:
        verification = "verified"
    elif verified is False:
        verification = "rejected"
    elif status == "unknown_auth":
        verification = actions._pg_credential_verification(None, record.extra.get("error_kind"))
        verified = None
    elif status == "fail":
        verification = "error"
        verified = None
    else:
        verification = actions._pg_credential_verification(verified, record.extra.get("error_kind"))
        if verification == "unavailable":
            status = "unknown_auth"
    payload.update(
        {
            "status": status,
            "credential_verified": verified,
            "credential_verification": verification,
        }
    )
    return _postgres_record(payload)


def _postgres_probe_credential(ctx: AuditHookContext) -> AuditRecord:
    """Verify one identity and collect its read-only capability summary."""

    cfg = AuditConfig.from_namespace(ctx.args)
    target_database = actions._pg_selected_database(getattr(ctx.args, "database", None)) or "postgres"
    username = ctx.credential.username or "postgres"
    password = ctx.credential.password
    is_default = ctx.credential.source == "default"
    provided_credentials = not is_default
    attempts = max(1, cfg.retries + 1)
    started = time.monotonic()
    last_error: str | None = None

    for attempt in range(attempts):
        try:
            capability_fields: dict[str, Any] = {}

            def can_retain(fields: dict[str, Any] = capability_fields) -> bool:
                return not bool(fields.get("query_error") or fields.get("implementation_probe_error"))

            with session_scope(
                ctx.host,
                ctx.port,
                cfg.timeout,
                username=username,
                password=password,
                database=target_database,
                tls_config=_postgres_tls_config_from_args(ctx.args),
                cache=getattr(getattr(ctx, "lifecycle_state", None), "sessions", None),
                retain=can_retain,
            ) as (sock, session):
                if session.auth_required is not False and (
                    session.credential_verified is True or bool(getattr(ctx.args, "_spray_capabilities", False))
                ):
                    try:
                        superuser, can_execute, can_read, readable_tables, query_error = (
                            actions._collect_postgres_privileges(sock, probe_readable_table_sample=False)
                        )
                        capability_fields.update(
                            {
                                "superuser": superuser,
                                "can_execute_commands": can_execute,
                                "can_read_tables": can_read,
                                "readable_tables": readable_tables,
                                "query_error": query_error,
                            }
                        )
                        databases, database_error = actions._pg_query_databases(sock)
                        capability_fields.update(actions._pg_database_catalogue_fields(databases, database_error))
                        capability_fields["query_error"] = (
                            "; ".join(error for error in (query_error, database_error) if error) or None
                        )
                    except Exception as exc:
                        capability_fields["query_error"] = f"capability probe: {type(exc).__name__}: {exc}"
                if session.credential_verified is True:
                    capability_fields.update(actions._pg_server_implementation(sock, session, database=target_database))
            credential_verified = session.credential_verified
            status = (
                "invalid_credentials_anonymous"
                if session.auth_required is False
                else "weak_default_creds"
                if credential_verified is True and is_default
                else "valid_credentials"
                if credential_verified is True
                else "unknown_auth"
            )
            return _postgres_record(
                {
                    "timestamp": actions.utc_now_iso(),
                    "host": ctx.host,
                    "port": ctx.port,
                    "service": "postgres",
                    "module": "postgres",
                    "database": target_database,
                    "auth_database": target_database,
                    "is_postgres": True,
                    "status": status,
                    "auth_required": session.auth_required,
                    "auth_method": session.auth_method,
                    "server_version": session.server_version,
                    **actions._pg_startup_record_fields(session, username=username, database=target_database),
                    "provided_credentials": provided_credentials,
                    "provided_username": ctx.credential.username,
                    "provided_password": password if provided_credentials else None,
                    "defcreds_enabled": is_default,
                    "effective_username": username,
                    "credential_verified": credential_verified,
                    "credential_verification": (
                        "unverified"
                        if session.auth_required is False
                        else actions._pg_credential_verification(credential_verified)
                    ),
                    **capability_fields,
                    "credential_capabilities": dict(capability_fields),
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "error": None,
                }
            )
        except actions._PgAuditError as exc:
            status = (
                "auth_required" if exc.credential_verified is False else ("unknown_auth" if exc.detected else "fail")
            )
            verification = actions._pg_credential_verification(exc.credential_verified, exc.error_kind)
            if status == "fail":
                verification = "error"
            return _postgres_record(
                {
                    "timestamp": actions.utc_now_iso(),
                    "host": ctx.host,
                    "port": ctx.port,
                    "service": "postgres",
                    "module": "postgres",
                    "database": target_database,
                    "auth_database": target_database,
                    "is_postgres": bool(exc.detected),
                    "status": status,
                    "auth_required": True if status == "auth_required" else exc.auth_required,
                    "auth_method": exc.auth_method,
                    "sqlstate": exc.sqlstate,
                    "failure_phase": exc.failure_phase or ("startup" if exc.detected else "connect"),
                    "error_kind": exc.error_kind or ("authentication_failed" if exc.detected else "connection_error"),
                    **actions._pg_startup_record_fields(exc, username=username, database=target_database),
                    "provided_credentials": provided_credentials,
                    "provided_username": ctx.credential.username,
                    "provided_password": password if provided_credentials else None,
                    "defcreds_enabled": is_default,
                    "effective_username": username,
                    "credential_verified": exc.credential_verified,
                    "credential_verification": verification,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "error": str(exc),
                }
            )
        except (OSError, ValueError, ConnectionError) as exc:
            last_error = str(exc)
            if attempt < attempts - 1:
                time.sleep(actions._retry_delay(attempt))

    return _postgres_record(
        {
            "timestamp": actions.utc_now_iso(),
            "host": ctx.host,
            "port": ctx.port,
            "service": "postgres",
            "module": "postgres",
            "database": target_database,
            "auth_database": target_database,
            "is_postgres": False,
            "status": "fail",
            "auth_required": None,
            "provided_credentials": provided_credentials,
            "provided_username": ctx.credential.username,
            "provided_password": password if provided_credentials else None,
            "defcreds_enabled": is_default,
            "effective_username": username,
            "credential_verified": None,
            "credential_verification": "error",
            "failure_phase": "connect",
            "error_kind": "transport_error",
            "password_sent": False,
            "startup_username": username,
            "startup_database": target_database,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "error": last_error or "connection failed",
        }
    )


@contextmanager
def _postgres_auth_wait(ctx: AuditHookContext, detect_record: AuditRecord) -> Iterator[Iterable[WorkPause]]:
    coordinator = getattr(ctx.args, "_postgres_credential_coordinator", None)
    if (
        not isinstance(coordinator, _PostgresCredentialCoordinator)
        or detect_record.extra.get("surface") == "ui"
        or not any(
            value is not None for value in (ctx.credential.username, ctx.credential.password, ctx.credential.token)
        )
    ):
        yield ()
        return
    slot = coordinator.admission(ctx.host)
    token: Token[_PostgresCredentialSlot | None] | None = None

    def wait() -> Generator[WorkPause, None, None]:
        nonlocal token
        yield from slot.steps()
        token = _POSTGRES_CREDENTIAL_SLOT.set(slot)

    try:
        yield wait()
    finally:
        if token is not None:
            _POSTGRES_CREDENTIAL_SLOT.reset(token)
        slot.close()


def _postgres_auth(ctx: AuditHookContext, detect_record: AuditRecord) -> AuditRecord:
    if ctx.credential.username is None and ctx.credential.password is None and ctx.credential.token is None:
        return _postgres_record(
            {
                **detect_record.to_dict(),
                "credential_verified": None,
                "credential_verification": "anonymous",
            }
        )

    def _probe() -> AuditRecord:
        if _postgres_host_stage_is_replaced():
            record = _postgres_run_host_stage(
                ctx,
                run_deep_checks=False,
                username=ctx.credential.username,
                password=ctx.credential.password,
                source=ctx.credential.source,
            )
            result = _postgres_auth_probe_record(ctx, record)
        else:
            result = _postgres_probe_credential(ctx)
        debug_emit = getattr(ctx, "debug_emit", None)
        if callable(debug_emit) and (
            result.extra.get("server_implementation") or result.extra.get("implementation_probe_error")
        ):
            debug_emit(
                f"postgres implementation host={actions._pg_startup_text(ctx.host)} port={ctx.port} "
                f"evidence={actions._pg_startup_text(result.extra.get('server_implementation'))} "
                f"error={actions._pg_startup_text(result.extra.get('implementation_probe_error') or '')}"
            )
        if callable(debug_emit) and result.extra.get("credential_verification") in {
            "unavailable",
            "unverified",
            "error",
        }:
            details = result.extra
            text = actions._pg_startup_text
            debug_emit(
                f"postgres credential verification host={text(ctx.host)} port={ctx.port} "
                f"username={text(ctx.credential.username)} "
                f"verification={text(details.get('credential_verification'))} "
                f"reason={text(details.get('error_kind'))} sqlstate={text(details.get('sqlstate'))} "
                f"startup user={text(details.get('startup_username'))} "
                f"database={text(details.get('startup_database'))} error={text(details.get('error') or '')}"
            )
        return result

    coordinator = getattr(ctx.args, "_postgres_credential_coordinator", None)
    if not isinstance(coordinator, _PostgresCredentialCoordinator):
        return _probe()

    def run_admitted(wait_seconds: float) -> AuditRecord:
        if wait_seconds > 0 and ctx.debug_emit is not None:
            ctx.debug_emit(f"postgres credential pacing host={ctx.host} wait={wait_seconds:.3f}s")
        record = _probe()
        cooldown = coordinator.observe(ctx.host, record)
        if cooldown > 0 and ctx.debug_emit is not None:
            ctx.debug_emit(f"postgres credential cooldown host={ctx.host} wait={cooldown:.3f}s")
        return record

    slot = _POSTGRES_CREDENTIAL_SLOT.get()
    if (
        slot is not None
        and slot.ready
        and slot.coordinator is coordinator
        and slot.host_key == coordinator._host_key(ctx.host)
    ):
        return run_admitted(slot.wait_seconds)
    with coordinator.slot(ctx.host) as wait_seconds:
        return run_admitted(wait_seconds)


def _postgres_credential_gate(
    _credential: AuditCredentialRun,
    record: AuditRecord,
) -> tuple[bool, str]:
    verified = record.extra.get("credential_verified") is True and record.extra.get("startup_complete") is not False
    return verified, "credential verified" if verified else "credential unverified"


def _postgres_data(ctx: AuditHookContext, _record: AuditRecord) -> AuditRecord:
    if isinstance(ctx.lifecycle_state, _PostgresLifecycleState):
        cached = ctx.lifecycle_state.deep_records.get(_postgres_credential_key(ctx))
        if cached is not None:
            return cached
    deep_record = _postgres_run_host_stage(
        ctx,
        run_deep_checks=True,
        username=ctx.credential.username,
        password=ctx.credential.password,
        source=ctx.credential.source,
    )
    if isinstance(ctx.lifecycle_state, _PostgresLifecycleState):
        ctx.lifecycle_state.deep_records[_postgres_credential_key(ctx)] = deep_record
    return deep_record


def build_postgres_spec(args: Any) -> ModuleAuditSpec:
    return ModuleAuditSpec(
        module="postgres",
        label="POSTGRES",
        default_port=_DEFAULT_PORT,
        host_stage=actions.host_stage,
        detect=_postgres_detect,
        detect_async=async_detect.detect,
        async_detect_sync_hook=_postgres_detect,
        auth=_postgres_auth,
        auth_wait=_postgres_auth_wait
        if isinstance(getattr(args, "_postgres_credential_coordinator", None), _PostgresCredentialCoordinator)
        else None,
        data=_postgres_data,
        lifecycle_state_factory=_postgres_lifecycle_state_factory,
        lifecycle_state_close=lambda state: state.sessions.close(),
        render_module=render,
        colorize=render._render_colored_postgres_line,
        is_detected=lambda record: record.extra.get("is_postgres") is True,
        keep_anonymous_open_no_auth=True,
        credential_gate=_postgres_credential_gate,
        fallback_to_anonymous_detect_record=True,
        continue_after_credential_error=bool(getattr(args, "defcreds", False)),
        continue_after_credential_success=bool(getattr(args, "defcreds", False))
        and not bool(getattr(args, "stop_on_success", False)),
        record_all_credential_attempts=bool(getattr(args, "defcreds", False)),
        credential_attempt_detail_fields=(
            "credential_capabilities",
            "credential_verified",
            "credential_verification",
            "sqlstate",
            "failure_phase",
            "error_kind",
            "auth_required",
            "auth_method",
            "server_version",
            "password_sent",
            "startup_username",
            "startup_database",
            "protocol_evidence",
            "service_identity",
            "server_implementation",
            "implementation_probe_error",
            "startup_complete",
        ),
        defer_phase_output_until_final=True,
        defer_discovery_findings_until_final=True,
        cve_collect=collect_postgres_cves,
    )


def run_postgres_stage(args: Any, logger: Any) -> int:
    cfg = AuditConfig.from_namespace(args)
    console = Console(debug=cfg.debug)
    if hasattr(console, "set_structured_output"):
        console.set_structured_output(cfg.output_format == "json")
    if getattr(args, "password", None) is not None and getattr(args, "username", None) is None:
        args.username = "postgres"
    validation_rc = policy.validate_args(args, console)
    if validation_rc is not None:
        return int(validation_rc)
    _normalize_postgres_action_args(args)
    try:
        supplied_runs = build_basic_credential_runs(args)
    except ValueError as exc:
        console.error(str(exc))
        return 2
    default_runs = (
        sort_default_audit_credential_runs(
            AuditCredentialRun(username=username, password=password, source="default")
            for username, password in actions._POSTGRES_DEFAULT_CREDENTIALS
        )
        if bool(getattr(args, "defcreds", False))
        else ()
    )
    args._audit_credential_runs = merge_audit_credential_runs(supplied_runs, default_runs)
    args._postgres_credential_coordinator = _PostgresCredentialCoordinator()
    if bool(getattr(args, "os_shell", False)) or bool(getattr(args, "sql_shell", False)):
        return _run_postgres_shell(args, console)
    try:
        plan = build_postgres_plan(args)
    except ValueError as exc:
        console.error(str(exc))
        return 2
    if cfg.debug and not getattr(args, "debug_emit", None):
        args.debug_emit = console.info
    if cfg.debug:
        suffix = f" format={cfg.output_format}"
        if cfg.output:
            suffix += f" output={args.output}"
        console.info("postgres audit started:" + suffix)
    runner = AuditCommandRunner(args=args, spec=build_postgres_spec(args), logger=logger, console=console)
    try:
        result = runner.run_plan(plan)
    except OSError as exc:
        console.error(f"failed to process postgres output: {exc}")
        return 2
    if cfg.debug and result.detected_count == 0 and hasattr(console, "warn"):
        console.warn("all postgres targets are unreachable")
    return command_result_exit_code(result)


__all__ = ["build_postgres_plan", "build_postgres_spec", "run_postgres_stage"]


def _normalize_postgres_action_args(args: Any) -> None:
    table_values = actions._pg_split_csv_identifiers(
        [str(item) for item in (getattr(args, "tables", None) or getattr(args, "table", None) or [])]
    )
    normalized_tables, grouped_tables, _table_error = actions._pg_group_table_targets(
        table_values,
        getattr(args, "database", None),
    )
    columns, _column_error = actions._pg_normalize_column_names(
        [str(item) for item in (getattr(args, "columns", None) or getattr(args, "column", None) or [])]
    )
    args.table_targets = normalized_tables
    args.table_targets_by_database = grouped_tables
    args.table_columns = columns
    args.show_row_counts = bool(getattr(args, "rows", False) or getattr(args, "show_row_counts", False))
    args.dump_table_rows = dump_flag_enabled(getattr(args, "dump", False))
    args.dump_row_limit = dump_flag_limit(getattr(args, "dump", None))


def _force_single_default_port(args: Any) -> None:
    if getattr(args, "port", None) is None and getattr(args, "ports", None) is None:
        args.port = _DEFAULT_PORT


def _run_postgres_shell(args: Any, console: Any) -> int:
    cfg = AuditConfig.from_namespace(args)
    _force_single_default_port(args)
    try:
        plan = build_postgres_plan(args)
    except ValueError as exc:
        console.error(str(exc))
        return 2
    mode = "--os-shell" if bool(getattr(args, "os_shell", False)) else "--sql-shell"
    try:
        _idx, host, port, _target = plan.require_single_target_spec()
    except ValueError as exc:
        console.error(f"{mode} {exc}")
        return 2
    credential_runs = getattr(plan, "credential_runs", None)
    if credential_runs is None:
        try:
            supplied_runs = build_basic_credential_runs(args)
        except ValueError as exc:
            console.error(str(exc))
            return 2
        default_runs = (
            sort_default_audit_credential_runs(
                AuditCredentialRun(username=username, password=password, source="default")
                for username, password in actions._POSTGRES_DEFAULT_CREDENTIALS
            )
            if bool(getattr(args, "defcreds", False))
            else ()
        )
        credential_runs = merge_audit_credential_runs(supplied_runs, default_runs)
    record: dict[str, Any] | None = None
    winning_credential: AuditCredentialRun | None = None
    detection_emitted = False

    def emit(line: str) -> None:
        if line and not (hasattr(console, "_paint") and render._render_colored_postgres_line(console, line)):
            console.plain(line)

    coordinator = getattr(args, "_postgres_credential_coordinator", None)
    for credential in credential_runs:
        credential_slot: AbstractContextManager[float]
        if isinstance(coordinator, _PostgresCredentialCoordinator):
            credential_slot = coordinator.slot(str(host))
        else:
            credential_slot = nullcontext(0.0)
        with credential_slot as wait_seconds:
            if wait_seconds > 0 and cfg.debug:
                console.info(f"postgres credential pacing host={host} wait={wait_seconds:.3f}s")
            candidate_record = actions._audit_postgres_host(
                host=str(host),
                port=int(port),
                timeout=cfg.timeout,
                retries=cfg.retries,
                username=credential.username,
                password=credential.password,
                defcreds=False,
                database=str(getattr(args, "database", "postgres") or "postgres"),
                show_databases=False,
                show_tables=False,
                show_row_counts=False,
                show_columns=False,
                table_targets=[],
                table_targets_by_database={},
                table_columns=[],
                dump_table_rows=False,
                dump_row_limit=None,
                execute_command=None,
                sql_command=None,
                **_postgres_tls_stage_kwargs(args),
            )
            if isinstance(coordinator, _PostgresCredentialCoordinator):
                cooldown = coordinator.observe(str(host), _postgres_record(candidate_record))
                if cooldown > 0 and cfg.debug:
                    console.info(f"postgres credential cooldown host={host} wait={cooldown:.3f}s")
        if (
            credential.source == "default"
            and str(candidate_record.get("status") or "") == "valid_credentials"
            and candidate_record.get("auth_required") is not False
        ):
            candidate_record = {
                **candidate_record,
                "status": "weak_default_creds",
                "provided_credentials": False,
                "provided_username": credential.username,
                "provided_password": None,
                "defcreds_enabled": True,
            }
        record = candidate_record
        display_record = {**record, "host": str(host), "port": int(port)}
        if bool(record.get("is_postgres")) and not detection_emitted:
            emit(render._format_detect_record(display_record, "txt"))
            detection_emitted = True
        if credential.username is not None or credential.password is not None:
            display_record.update(
                effective_username=credential.username or record.get("effective_username") or "postgres",
                provided_password=credential.password,
                provided_credentials=True,
            )
            if display_record.get("status") == "weak_default_creds":
                display_record["status"] = "valid_credentials"
        emit(render._format_record(display_record, "txt"))
        if bool(record.get("is_postgres")) and str(record.get("status") or "") in {
            "open_no_auth",
            "valid_credentials",
            "weak_default_creds",
        }:
            winning_credential = credential
            break
    if record is None or winning_credential is None:
        return 1
    username = str(record.get("effective_username") or winning_credential.username or "postgres")
    password = winning_credential.password
    database = str(getattr(args, "database", "postgres") or "postgres")
    if bool(getattr(args, "os_shell", False)):
        shell_view = ShellView()
        while True:
            try:
                command = read_shell_command("postgres-os> ")
            except (EOFError, KeyboardInterrupt):
                console.plain("")
                break
            if not command.strip():
                continue
            if command.strip().lower() in {"exit", "quit"}:
                break
            handled, should_exit = shell_view.handle(command, console)
            if should_exit:
                break
            if handled:
                continue
            shell_view.remember(command)
            try:
                result = actions._pg_execute_remote_command_bytes(
                    host=str(host),
                    port=int(port),
                    timeout=cfg.timeout,
                    retries=cfg.retries,
                    username=username,
                    password=password,
                    database=database,
                    command=command,
                    tls_config=_postgres_tls_config_from_args(args),
                    max_bytes=shell_view.capture_bytes,
                )
            except TypeError as exc:
                if not is_signature_compat_typeerror(exc, expected_keywords={"tls_config", "max_bytes"}):
                    raise
                result = actions._pg_execute_remote_command_bytes(
                    host=str(host),
                    port=int(port),
                    timeout=cfg.timeout,
                    retries=cfg.retries,
                    username=username,
                    password=password,
                    database=database,
                    command=command,
                )
            except KeyboardInterrupt:
                shell_view.show(CommandResult(error="interrupted locally", outcome_unknown=True), console)
                continue
            shell_view.show(result, console)
        return 0
    while True:
        try:
            query = input("pg-sql> ").strip()
        except (EOFError, KeyboardInterrupt):
            console.plain("")
            break
        if not query:
            continue
        if query.lower() in {"exit", "quit"}:
            break
        output, query_error = actions._pg_execute_sql_query(
            host=str(host),
            port=int(port),
            timeout=cfg.timeout,
            retries=cfg.retries,
            username=username,
            password=password,
            database=database,
            query=query,
            tls_config=_postgres_tls_config_from_args(args),
        )
        for line in output or []:
            console.plain(str(line))
        if query_error:
            console.error(query_error)
    return 0
