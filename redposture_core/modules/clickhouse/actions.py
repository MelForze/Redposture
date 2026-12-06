"""ClickHouse audit stage."""

from __future__ import annotations

import base64
import datetime as dt
import json
import logging
import random
import re
import secrets
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from decimal import Decimal
from pathlib import Path
from typing import Any
from uuid import UUID

from ...clients import transport
from ...clients.http_api import infer_http_base_path
from ...console import Console
from ...credential_evidence import attempt_capabilities
from ...detect_failures import mark_detection_failure_incomplete, note_detection_failure
from ...detection_io import DetectCall, DetectDelay, run_sync
from ...discovery_options import DEFAULT_DISCOVER_TIME
from ...discovery_paths import concat_discovery_text
from ...discovery_rendering import discovery_color_spans, format_discovery_finding_line
from ...discovery_values import DiskBackedText
from ...rendering import (
    BooleanColorRule,
    CountColorRule,
    format_count_value,
    render_colored_marker_line,
    render_tagged_detail_line,
)
from ...shell_capture import (
    DEFAULT_CAPTURE_BYTES,
    CommandResult,
    build_capture_command,
    is_binary,
    parse_capture_lines,
    result_text_lines,
)
from ...show_limits import (
    limit_metadata,
    limit_sequence,
)
from ...stage_runtime import (
    StageTelemetryBuilder,
    format_retry_decision,
    merge_stage_records,
)
from ...utils import (
    is_signature_compat_typeerror,
    utc_now_iso,
)
from .completed_discovery import DiscoveryCheckpoint, actor_descriptor_digest, actor_proof
from .discover import DiscoverConfig, run_discovery
from .discover.reader import native_query_deadline, read_chunk

# Connection-error classification + framed reads are shared via the transport layer.
_is_timeout_error = transport.is_connection_timeout
_is_connection_refused_error = transport.is_connection_refused
_is_connection_timeout_fail_record = transport.is_connection_timeout_fail_record
_is_connection_refused_fail_record = transport.is_connection_refused_fail_record

_CH_DEFAULT_NATIVE_PORT = 9000
_CH_DEFAULT_HTTP_PORT = 8123
_CH_MAX_SQL_LINES = 500
_CH_MAX_DUMP_ROWS = 100
_CH_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_CH_EXEC_SCRIPT = "redposture_exec.sh"
_STAGE_DETECT_PROTOCOL = "detect_protocol"
_STAGE_AUTH_INFERENCE = "auth_inference_credentials"
_STAGE_ACCESS_CAPABILITIES = "access_capabilities"
_STAGE_DATA = "data"
_CLICKHOUSE_DEEP_STATUSES = {
    "open_no_auth",
    "anonymous_limited",
    "weak_default_creds",
    "valid_credentials",
    "invalid_credentials_anonymous",
}
_CLICKHOUSE_AUTH_ERROR_CODES = {192, 193, 194, 195, 516}
_CLICKHOUSE_ACCESS_DENIED_CODE = 497
_CLICKHOUSE_UNKNOWN_DATABASE_CODE = 81
_CLICKHOUSE_HTTP_EXCEPTION_MARKER = "received clickhouse exception, code:"
_CLICKHOUSE_ERROR_CODE_RE = re.compile(r"\bcode:\s*(\d+)\b", re.IGNORECASE)


class _ChProbeError(str):
    """String-compatible probe error with evidence retained for detection."""

    kind: str
    confirms_service: bool
    retryable: bool
    auth_required: bool | None
    access_limited: bool
    code: int | None
    protocol_evidence: dict[str, Any] | None

    def __new__(
        cls,
        message: str,
        *,
        kind: str,
        confirms_service: bool = False,
        retryable: bool = False,
        auth_required: bool | None = None,
        access_limited: bool = False,
        code: int | None = None,
        protocol_evidence: dict[str, Any] | None = None,
    ) -> _ChProbeError:
        instance = str.__new__(cls, message)
        instance.kind = kind
        instance.confirms_service = confirms_service
        instance.retryable = retryable
        instance.auth_required = auth_required
        instance.access_limited = access_limited
        instance.code = code
        instance.protocol_evidence = protocol_evidence
        return instance


@dataclass
class _ChSession:
    protocol: str
    client: Any
    username: str
    password: str
    database: str
    check_grant_supported: bool | None = None


@dataclass
class _ChProbeResult:
    """Typed result of opening and validating one ClickHouse session."""

    kind: str
    code: int | None = None
    confirms_service: bool = False
    retryable: bool = False
    auth_required: bool | None = None
    access_limited: bool = False
    session: _ChSession | None = None
    error: _ChProbeError | None = None

    def __iter__(self):
        """Keep tuple-unpacking compatibility for older internal callers/tests."""

        yield self.session
        yield self.error


def _probe_result(session: _ChSession | None, error: Any = None) -> _ChProbeResult:
    """Normalize a session/error pair into the public internal probe model."""

    if error is None and session is not None:
        return _ChProbeResult(kind="success", confirms_service=True, session=session)
    info = _probe_error_info(error)
    return _ChProbeResult(
        kind=info.kind,
        code=info.code,
        confirms_service=info.confirms_service,
        retryable=info.retryable,
        auth_required=info.auth_required,
        access_limited=info.access_limited,
        session=session,
        error=info,
    )


def _coerce_probe_result(value: Any) -> _ChProbeResult:
    if isinstance(value, _ChProbeResult):
        return value
    if isinstance(value, tuple) and len(value) == 2:
        return _probe_result(value[0], value[1])
    raise TypeError("invalid ClickHouse probe result")


@dataclass(frozen=True)
class _ChTlsConfig:
    enabled: bool = False
    verify: bool = True
    ca_file: str | None = None
    cert_file: str | None = None
    key_file: str | None = None
    server_name: str | None = None
    proxy_path: str = ""


def _ch_transport_kwargs(
    tls_config: _ChTlsConfig | None,
    proxy: Any | None,
) -> dict[str, Any]:
    kwargs: dict[str, Any] = {}
    if tls_config is not None and (
        tls_config.enabled
        or tls_config.ca_file
        or tls_config.cert_file
        or tls_config.key_file
        or tls_config.server_name
        or tls_config.proxy_path
    ):
        kwargs["tls_config"] = tls_config
    if proxy is not None and str(getattr(proxy, "raw_url", proxy) or "").strip():
        kwargs["proxy"] = proxy
    return kwargs


def _ch_transport_from_context(ctx: Any) -> tuple[_ChTlsConfig | None, Any | None]:
    args = ctx.args
    target = getattr(ctx, "target", None)
    target_scheme = str(getattr(target, "scheme", "") or "").lower()
    tls = _ChTlsConfig(
        enabled=bool(getattr(args, "tls", False)) or target_scheme == "https",
        verify=bool(getattr(args, "tls_ca", None)),
        ca_file=getattr(args, "tls_ca", None),
        cert_file=getattr(args, "tls_cert", None),
        key_file=getattr(args, "tls_key", None),
        server_name=getattr(args, "tls_server_name", None),
        proxy_path=infer_http_base_path(str(getattr(target, "path", "") or "")),
    )
    proxy = getattr(args, "_proxy_config", getattr(args, "proxy", None))
    return tls, proxy


@dataclass
class ClickHouseLifecycleState:
    """Per-target sessions shared across detect/auth/data hooks."""

    anonymous_session: _ChSession | None = None
    credential_sessions: dict[tuple[str | None, str | None, str], _ChSession] = field(default_factory=dict)
    auth_attempts: list[dict[str, Any]] = field(default_factory=list)
    selected_protocol: str | None = None
    auth_required: bool | None = None
    anonymous_access_limited: bool = False
    credential_limited: set[tuple[str | None, str | None, str]] = field(default_factory=set)
    discovery_report: dict[str, Any] | None = None
    server_version: str | None = None

    def take_session(self, username: str | None, password: str | None, source: str) -> _ChSession | None:
        return self.credential_sessions.pop((username, password, source), None)

    def close(self) -> None:
        sessions = list(self.credential_sessions.values())
        self.credential_sessions.clear()
        self.credential_limited.clear()
        if self.anonymous_session is not None:
            sessions.append(self.anonymous_session)
            self.anonymous_session = None
        seen: set[int] = set()
        for session in sessions:
            marker = id(session.client)
            if marker in seen:
                continue
            seen.add(marker)
            _close_client(session.protocol, session.client)


def _configure_clickhouse_loggers() -> None:
    """Suppress noisy third-party connection warnings/tracebacks.

    clickhouse-driver and clickhouse-connect log connection failures as warnings
    (often with traceback) for each retry attempt. We keep these internals out of
    regular CLI output and use redposture's own formatted status lines instead.
    """
    logger_names = (
        "clickhouse_driver",
        "clickhouse_driver.connection",
        "clickhouse_connect",
        "clickhouse_connect.driver",
        "clickhouse_connect.driver.httpclient",
    )
    for logger_name in logger_names:
        logger_obj = logging.getLogger(logger_name)
        if not any(isinstance(handler, logging.NullHandler) for handler in logger_obj.handlers):
            logger_obj.addHandler(logging.NullHandler())
        logger_obj.propagate = False
        if logger_obj.level in {logging.NOTSET} or logger_obj.level < logging.ERROR:
            logger_obj.setLevel(logging.ERROR)


def _clip(text: str, width: int = 80) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _retry_delay(
    attempt_index: int,
    *,
    jitter: Callable[[float, float], float] | None = None,
) -> float:
    jitter_fn = jitter or random.uniform
    return min(1.50, 0.20 * (2**attempt_index) * float(jitter_fn(0.8, 1.2)))


def _load_readline_module() -> Any | None:
    try:
        import readline  # noqa: PLC0415
    except Exception:
        return None
    try:
        readline.parse_and_bind("set bell-style none")
    except Exception:
        pass
    return readline


def _add_readline_history(readline_module: Any | None, line: str) -> None:
    if readline_module is None:
        return
    value = str(line or "").strip()
    if not value:
        return
    try:
        history_length = int(readline_module.get_current_history_length())
        if history_length > 0 and readline_module.get_history_item(history_length) == value:
            return
        readline_module.add_history(value)
    except Exception:
        return


def _friendly_error_from_exception(exc: BaseException, *, full: bool = False) -> str:
    text = str(exc or "").strip() or exc.__class__.__name__
    lower = text.lower()
    class_name = exc.__class__.__name__
    if class_name == "SocketTimeoutError":
        message = f"connection timeout: {text}"
        return message if full else _clip(message, 180)
    if class_name == "NetworkError":
        message = f"network error: {text}"
        return message if full else _clip(message, 180)
    if isinstance(exc, TimeoutError) or "timed out" in lower or "timeout" in lower:
        return f"connection timeout: {text}" if full else "connection timeout"
    if "connection refused" in lower or "[errno 111]" in lower:
        message = "connection refused (service is not listening on target port)"
        return message + ": " + text if full else message
    return text if full else _clip(text, 180)


def _should_emit_status_line(record: dict[str, Any], output_format: str) -> bool:
    if output_format != "txt":
        return True
    return str(record.get("status") or "") not in {"auth_required", "open_no_auth"}


def _is_auth_error(value: Any) -> bool:
    if isinstance(value, _ChProbeError):
        return value.auth_required is True
    text = str(value or "").strip()
    code = _error_code(text)
    return bool(
        code in _CLICKHOUSE_AUTH_ERROR_CODES
        and any(marker in text.lower() for marker in ("authentication", "password", "user", "access denied"))
    )


def _looks_like_clickhouse_error(value: Any) -> bool:
    return _probe_error_info(value).confirms_service


def _error_code(value: Any) -> int | None:
    raw_code = getattr(value, "code", None)
    if isinstance(raw_code, int):
        return raw_code
    match = _CLICKHOUSE_ERROR_CODE_RE.search(str(value or ""))
    return int(match.group(1)) if match else None


def _probe_error_info(value: Any) -> _ChProbeError:
    if isinstance(value, _ChProbeError):
        return value
    text = str(value or "").strip() or "connection failed"
    lower = text.lower()
    code = _error_code(text)
    if _CLICKHOUSE_HTTP_EXCEPTION_MARKER in lower:
        access_limited = code == _CLICKHOUSE_ACCESS_DENIED_CODE
        auth_required = True if code in _CLICKHOUSE_AUTH_ERROR_CODES else None
        return _ChProbeError(
            text,
            kind="access_limited" if access_limited else "auth" if auth_required else "server_exception",
            confirms_service=True,
            auth_required=auth_required,
            access_limited=access_limited,
            code=code,
        )
    retryable_markers = (
        "connection reset",
        "connection closed",
        "broken pipe",
        "unexpected eof",
        "temporarily unavailable",
        "network unreachable",
        "no route to host",
    )
    reason = transport.classify_failure_reason(text)
    if (
        transport.is_escalating_reason(reason)
        or reason == "refused"
        or any(marker in lower for marker in retryable_markers)
    ):
        return _ChProbeError(text, kind="transport", retryable=True, code=code)
    return _ChProbeError(text, kind="client_error", code=code)


def _classify_clickhouse_exception(exc: BaseException, protocol: str) -> _ChProbeError:
    text = _friendly_error_from_exception(exc, full=True)
    lower = str(exc or "").lower()
    class_name = exc.__class__.__name__
    module_name = exc.__class__.__module__
    code = _error_code(exc)

    # The native driver raises built-in EOFError when a peer closes halfway
    # through its Hello/packet decoder. It has not proved a wrong protocol.
    if protocol == "native" and isinstance(exc, EOFError):
        return _ChProbeError(text, kind="transport", retryable=True, code=code)

    if module_name.startswith("clickhouse_driver"):
        if class_name == "ServerException":
            access_limited = code == _CLICKHOUSE_ACCESS_DENIED_CODE
            auth_required = True if code in _CLICKHOUSE_AUTH_ERROR_CODES else None
            return _ChProbeError(
                text,
                kind="access_limited" if access_limited else "auth" if auth_required else "server_exception",
                confirms_service=True,
                auth_required=auth_required,
                access_limited=access_limited,
                code=code,
            )
        if class_name in {"UnexpectedPacketFromServerError", "UnknownPacketFromServerError"}:
            return _ChProbeError(text, kind="protocol_mismatch", code=code)
        if class_name in {"SocketTimeoutError", "NetworkError"}:
            return _ChProbeError(text, kind="transport", retryable=True, code=code)

    # Modern Connect releases retain the actual ClickHouse exception code
    # independently of display/redaction settings. HTTP status codes are not
    # stored in this attribute by that driver.
    driver_http_error = (
        protocol == "http"
        and module_name.startswith("clickhouse_connect")
        and class_name in {"DatabaseError", "OperationalError"}
    )
    structured_code = getattr(exc, "code", None)
    if driver_http_error and type(structured_code) is int and structured_code > 0:
        access_limited = structured_code == _CLICKHOUSE_ACCESS_DENIED_CODE
        auth_required = True if structured_code in _CLICKHOUSE_AUTH_ERROR_CODES else None
        return _ChProbeError(
            text,
            kind="access_limited" if access_limited else "auth" if auth_required else "server_exception",
            confirms_service=True,
            auth_required=auth_required,
            access_limited=access_limited,
            code=structured_code,
        )

    legacy_http_exception = (
        module_name.startswith("clickhouse_connect")
        and class_name in {"DatabaseError", "OperationalError"}
        and re.search(r"\bCode:\s*\d+\.\s*DB::Exception:", str(exc), re.IGNORECASE) is not None
    )
    if protocol == "http" and (_CLICKHOUSE_HTTP_EXCEPTION_MARKER in lower or legacy_http_exception):
        access_limited = code == _CLICKHOUSE_ACCESS_DENIED_CODE
        auth_required = True if code in _CLICKHOUSE_AUTH_ERROR_CODES else None
        return _ChProbeError(
            text,
            kind="access_limited" if access_limited else "auth" if auth_required else "server_exception",
            confirms_service=True,
            auth_required=auth_required,
            access_limited=access_limited,
            code=code,
        )
    if driver_http_error:
        status = next(
            (
                value
                for name in ("http_status", "status_code", "status")
                if type(value := getattr(exc, name, None)) is int
            ),
            None,
        )
        if status is None:
            # Older SDKs expose no HTTP status attribute. This text can only
            # WITHHOLD a negative verdict; it never creates service identity
            # or proves that a different protocol/API is absent.
            match = re.search(r"\bHTTP driver received HTTP status\s+([1-5]\d{2})\b", str(exc), re.I)
            if match is None:
                # Connect 0.8 has no status attribute and uses this older
                # envelope. Like the current spelling, it can only withhold a
                # negative classification, never prove product identity.
                match = re.match(r"HTTPDriver for [^\r\n]+ returned response code\s+([1-5]\d{2})\)", str(exc), re.I)
            status = int(match.group(1)) if match else None
        if status in {401, 403, 407, 429} or isinstance(status, int) and 500 <= status <= 599:
            return _ChProbeError(
                text,
                kind="identity_unconfirmed",
                retryable=class_name == "OperationalError" and "http driver received http status" not in lower,
                code=code,
            )
    if (
        protocol == "http"
        and module_name.startswith("clickhouse_connect")
        and ("http driver received http status" in lower or class_name == "DatabaseError")
    ):
        return _ChProbeError(text, kind="not_clickhouse", code=code)
    if (
        isinstance(exc, (TimeoutError, ConnectionError, OSError))
        or _is_timeout_error(text)
        or _is_connection_refused_error(text)
        or (module_name.startswith("clickhouse_connect") and class_name == "OperationalError")
    ):
        return _ChProbeError(text, kind="transport", retryable=True, code=code)
    return _ChProbeError(text, kind="client_error", code=code)


def _load_clickhouse_driver_client() -> Any:
    try:
        from clickhouse_driver import Client as DriverClient

        return DriverClient
    except Exception as exc:  # pragma: no cover - exercised in runtime only
        raise RuntimeError("clickhouse-driver is required for native protocol support") from exc


def _load_clickhouse_connect_module() -> Any:
    try:
        import clickhouse_connect

        return clickhouse_connect
    except Exception as exc:  # pragma: no cover - exercised in runtime only
        raise RuntimeError("clickhouse-connect is required for http protocol support") from exc


def _close_client(protocol: str, client: Any) -> None:
    if client is None:
        return
    if protocol == "native":
        disconnect = getattr(client, "disconnect", None)
        if callable(disconnect):
            try:
                disconnect()
            except Exception:
                return
        return
    close = getattr(client, "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            return


def _open_clickhouse_client(
    protocol: str,
    host: str,
    port: int,
    timeout: float,
    username: str,
    password: str,
    database: str,
    *,
    tls_config: _ChTlsConfig | None = None,
    proxy: Any | None = None,
) -> Any:
    tls = tls_config or _ChTlsConfig()
    if protocol == "native":
        driver_client = _load_clickhouse_driver_client()
        kwargs: dict[str, Any] = {
            "host": host,
            "port": int(port),
            "user": username,
            "password": password,
            "database": database,
            "connect_timeout": float(timeout),
            "send_receive_timeout": float(timeout),
            "sync_request_timeout": float(timeout),
        }
        if tls.enabled:
            kwargs.update(
                {
                    "secure": True,
                    "verify": tls.verify,
                    "ca_certs": tls.ca_file,
                    "certfile": tls.cert_file,
                    "keyfile": tls.key_file,
                    "server_hostname": tls.server_name or host,
                }
            )
            kwargs = {key: value for key, value in kwargs.items() if value is not None}
        try:
            return driver_client(**kwargs)
        except TypeError as exc:
            if not is_signature_compat_typeerror(exc, expected_keywords={"sync_request_timeout"}):
                raise
            kwargs.pop("sync_request_timeout", None)
            return driver_client(**kwargs)

    if protocol == "http":
        clickhouse_connect = _load_clickhouse_connect_module()
        from ...clients.clickhouse_http import constructor_headers
        from ...http_headers import merge_custom_http_headers

        kwargs = {
            "host": host,
            "port": int(port),
            "username": username,
            "password": password,
            "database": database,
            "interface": "https" if tls.enabled else "http",
            "secure": tls.enabled,
            "connect_timeout": float(timeout),
            "send_receive_timeout": float(timeout),
        }
        custom_headers = constructor_headers(merge_custom_http_headers({}))
        if custom_headers:
            kwargs["headers"] = custom_headers
        if tls.proxy_path:
            kwargs["proxy_path"] = tls.proxy_path
        if tls.enabled:
            kwargs.update(
                {
                    "verify": tls.verify,
                    "ca_cert": tls.ca_file,
                    "client_cert": tls.cert_file,
                    "client_cert_key": tls.key_file,
                    "server_host_name": tls.server_name or host,
                }
            )
        raw_proxy = str(getattr(proxy, "raw_url", proxy) or "").strip()
        if raw_proxy:
            kwargs["https_proxy" if tls.enabled else "http_proxy"] = raw_proxy
        kwargs = {key: value for key, value in kwargs.items() if value is not None}
        from ...clients.clickhouse_timeout_compat import create_http_client_precise_timeouts, needs_precise_http_timeout

        if needs_precise_http_timeout(kwargs):
            from clickhouse_connect.driver import create_client

            if clickhouse_connect.get_client is create_client:
                return create_http_client_precise_timeouts(kwargs)
        try:
            return clickhouse_connect.get_client(**kwargs)
        except TypeError as exc:
            if custom_headers and is_signature_compat_typeerror(exc, expected_keywords={"headers"}):
                from ...clients.clickhouse_http import create_http_client_with_headers

                return create_http_client_with_headers(kwargs, custom_headers)
            if not is_signature_compat_typeerror(exc, expected_keywords={"connect_timeout", "send_receive_timeout"}):
                raise
            unsupported = "send_receive_timeout" if "send_receive_timeout" in str(exc) else "connect_timeout"
            kwargs.pop(unsupported, None)
            return clickhouse_connect.get_client(**kwargs)

    raise ValueError(f"unsupported protocol: {protocol}")


def _query_rows(
    session: _ChSession, query: str, *, max_execution_time: float | None = None, discovery: bool = False
) -> tuple[list[list[Any]] | None, str | None]:
    if discovery:
        if max_execution_time is not None and max_execution_time <= 0:
            return [], "discover_time"
        result = read_chunk(
            session,
            query,
            deadline=time.monotonic() + max_execution_time if max_execution_time is not None else None,
        )
        return result.rows, result.error
    mark_detection_failure_incomplete("clickhouse_sdk_internal_attempts")
    expired = None
    try:
        settings = (
            {
                "max_execution_time": max(0.001, float(max_execution_time)),
                "timeout_before_checking_execution_speed": 0,
            }
            if max_execution_time is not None
            else None
        )
        if session.protocol == "native":
            deadline = time.monotonic() + max_execution_time if max_execution_time is not None else None
            with native_query_deadline(session.client, deadline) as expired:
                raw_rows = session.client.execute(query, **({"settings": settings} if settings is not None else {}))
            if expired.is_set():
                return None, "discover_time"
        else:
            result = session.client.query(query, **({"settings": settings} if settings is not None else {}))
            raw_rows = getattr(result, "result_rows", None)
    except Exception as exc:
        note_detection_failure(exc, operation="clickhouse_query")
        if expired is not None and expired.is_set():
            disconnect = getattr(session.client, "disconnect", None)
            if callable(disconnect):
                try:
                    disconnect()
                except Exception:
                    pass
            return None, "discover_time"
        return None, _friendly_error_from_exception(exc, full=True)

    if not isinstance(raw_rows, Sequence) or isinstance(raw_rows, (str, bytes, bytearray)):
        return None, "invalid query result matrix"
    rows: list[list[Any]] = []
    invalid = False
    for row in raw_rows:
        if not isinstance(row, Sequence) or isinstance(row, (str, bytes, bytearray)):
            invalid = True
            continue
        rows.append(list(row))
    if invalid:
        return (rows if rows else None), "invalid query result row"
    return rows, None


def _read_clickhouse_version(session: _ChSession) -> str | None:
    rows, error = _query_rows(session, "SELECT version()")
    if error or not rows or not rows[0]:
        return None
    value = str(rows[0][0] or "").strip()
    return value or None


def _connect_and_probe(
    protocol: str,
    host: str,
    port: int,
    timeout: float,
    username: str,
    password: str,
    *,
    database: str = "default",
    tls_config: _ChTlsConfig | None = None,
    proxy: Any | None = None,
) -> _ChProbeResult:
    mark_detection_failure_incomplete("clickhouse_sdk_internal_attempts")
    client: Any | None = None
    try:
        client = _open_clickhouse_client(
            protocol,
            host,
            port,
            timeout,
            username,
            password,
            database,
            **_ch_transport_kwargs(tls_config, proxy),
        )
        session = _ChSession(
            protocol=protocol,
            client=client,
            username=username,
            password=password,
            database=database,
        )
        try:
            if protocol == "native":
                client.execute("SELECT 1")
            else:
                client.query("SELECT 1")
        except Exception as exc:
            note_detection_failure(exc, operation="clickhouse_probe")
            error = _classify_clickhouse_exception(exc, protocol)
            if error.access_limited:
                return _probe_result(session, error)
            _close_client(protocol, client)
            return _probe_result(None, error)
        return _probe_result(session)
    except Exception as exc:
        note_detection_failure(exc, operation="clickhouse_connect")
        if client is not None:
            _close_client(protocol, client)
        return _probe_result(None, _classify_clickhouse_exception(exc, protocol))


def _bool_text(value: bool | None) -> str:
    if value is True:
        return "true"
    if value is False:
        return "false"
    return "unknown"


def _password_text(value: Any) -> str:
    if value == "":
        return "<empty>"
    if value is None:
        return "<none>"
    return str(value)


def _build_credential_candidates(
    username: str | None,
    password: str | None,
    defcreds: bool,
) -> list[tuple[str, str, str]]:
    candidates: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()

    if password is not None:
        user = str(username or "default")
        pair = (user, password)
        candidates.append((user, password, "provided"))
        seen.add(pair)

    if defcreds:
        defaults = (
            ("admin", "admin"),
            ("admin", "changeme"),
            ("admin", "password"),
            ("clickhouse", "clickhouse"),
            ("clickhouse", "password"),
            ("default", ""),
            ("default", "changeme"),
            ("default", "clickhouse"),
            ("default", "default"),
            ("default", "password"),
            ("default", "12345678"),
            ("root", "password"),
            ("root", "root"),
            ("user", "password"),
            ("user", "user"),
        )
        for user, secret in defaults:
            pair = (user, secret)
            if pair in seen:
                continue
            candidates.append((user, secret, "default"))
            seen.add(pair)

    return candidates


def _normalize_credential_candidates(
    username: str | None,
    password: str | None,
    defcreds: bool,
    credential_candidates: list[dict[str, Any]] | None,
) -> list[tuple[str, str, str]]:
    """Use a caller-owned ordered batch without expanding defaults again."""

    if credential_candidates is None:
        return _build_credential_candidates(username, password, defcreds)

    normalized: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for candidate in credential_candidates:
        raw_username = candidate.get("username")
        raw_password = candidate.get("password")
        if raw_username is None and raw_password is None:
            continue
        effective_username = str(raw_username or "default")
        effective_password = "" if raw_password is None else str(raw_password)
        source = str(candidate.get("source") or "provided")
        if source == "anonymous":
            source = "provided"
        pair = (effective_username, effective_password)
        if pair in seen:
            continue
        seen.add(pair)
        normalized.append((effective_username, effective_password, source))
    return normalized


def _quote_ident(name: str) -> str:
    return "`" + name.replace("`", "``") + "`"


def _quote_literal(value: str) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


def _split_quoted(raw: str, *, separator: str) -> list[str] | None:
    parts: list[str] = []
    current: list[str] = []
    in_quote = False
    idx = 0
    while idx < len(raw):
        ch = raw[idx]
        if ch == "`":
            current.append(ch)
            if in_quote and idx + 1 < len(raw) and raw[idx + 1] == "`":
                current.append("`")
                idx += 2
                continue
            in_quote = not in_quote
            idx += 1
            continue
        if ch == separator and not in_quote:
            parts.append("".join(current).strip())
            current = []
            idx += 1
            continue
        current.append(ch)
        idx += 1
    if in_quote:
        return None
    parts.append("".join(current).strip())
    return parts


def _parse_identifier_part(value: str) -> str | None:
    raw = str(value or "").strip()
    if not raw:
        return None
    if raw.startswith("`"):
        if not raw.endswith("`") or len(raw) < 2:
            return None
        inner = raw[1:-1]
        out: list[str] = []
        idx = 0
        while idx < len(inner):
            ch = inner[idx]
            if ch == "`":
                if idx + 1 < len(inner) and inner[idx + 1] == "`":
                    out.append("`")
                    idx += 2
                    continue
                return None
            out.append(ch)
            idx += 1
        parsed = "".join(out)
        return parsed if parsed else None
    if not _CH_IDENT_RE.fullmatch(raw):
        return None
    return raw


def _parse_identifier_path(value: str) -> list[str] | None:
    parts = _split_quoted(str(value or "").strip(), separator=".")
    if parts is None or not parts:
        return None
    parsed: list[str] = []
    for part in parts:
        item = _parse_identifier_part(part)
        if item is None:
            return None
        parsed.append(item)
    return parsed


def _split_csv_values(raw_values: list[str]) -> list[str]:
    values: list[str] = []
    for raw in raw_values:
        parts = _split_quoted(str(raw), separator=",")
        if parts is None:
            parts = [str(raw)]
        for part in parts:
            item = part.strip()
            if item:
                values.append(item)
    return values


def _normalize_column_names(raw_values: list[str]) -> tuple[list[str], str | None]:
    normalized: list[str] = []
    seen: set[str] = set()
    for part in _split_csv_values(raw_values):
        name = _parse_identifier_part(part)
        if name is None:
            return [], f"invalid column name: {part}"
        if name in seen:
            continue
        seen.add(name)
        normalized.append(name)
    return normalized, None


def _normalize_table_targets(raw_values: list[str]) -> list[str]:
    tables: list[str] = []
    seen: set[str] = set()
    for target in _split_csv_values(raw_values):
        key = target
        if key in seen:
            continue
        seen.add(key)
        tables.append(target)
    return tables


def _split_table_name(value: str, fallback_database: str) -> tuple[str, str] | tuple[None, None]:
    raw = str(value or "").strip()
    if not raw:
        return None, None
    parts = _parse_identifier_path(raw)
    if parts is None:
        return None, None
    if len(parts) == 1:
        fallback_parts = _parse_identifier_path(fallback_database)
        if fallback_parts is None or len(fallback_parts) != 1:
            return None, None
        db_name, table_name = fallback_parts[0], parts[0]
    elif len(parts) == 2:
        db_name, table_name = parts
    else:
        return None, None
    return db_name, table_name


def _server_limit_clause(limit: int | None) -> str:
    return f" LIMIT {max(0, int(limit)) + 1}" if isinstance(limit, int) else ""


def _query_database_names(
    session: _ChSession,
    limit: int | None = None,
) -> tuple[list[str] | None, str | None]:
    rows, error = _query_rows(
        session,
        "SELECT name FROM system.databases ORDER BY name" + _server_limit_clause(limit),
    )
    if not isinstance(rows, list):
        return None, error or "invalid database catalogue response"
    names: list[str] = []
    invalid = False
    for row in rows:
        if (
            not isinstance(row, (list, tuple))
            or len(row) != 1
            or any(not isinstance(value, str) or not value for value in row)
        ):
            invalid = True
            continue
        names.append(row[0])
    if invalid:
        error = "; ".join(reason for reason in (error, "invalid database catalogue row") if reason)
    return (names if names or not error else None), error


def _query_database_count(session: _ChSession) -> tuple[int | None, str | None]:
    rows, error = _query_rows(session, "SELECT count() FROM system.databases")
    if error:
        return None, error
    if (
        not isinstance(rows, list)
        or len(rows) != 1
        or not isinstance(rows[0], (list, tuple))
        or len(rows[0]) != 1
        or type(rows[0][0]) is not int
        or rows[0][0] < 0
    ):
        return None, "invalid database count response"
    return rows[0][0], None


def _query_visible_tables(
    session: _ChSession,
    limit: int | None = None,
) -> tuple[list[str] | None, str | None]:
    rows, error = _query_rows(
        session,
        (
            "SELECT database, name FROM system.tables "
            "WHERE database NOT IN ('system','information_schema','INFORMATION_SCHEMA') "
            "ORDER BY database, name" + _server_limit_clause(limit)
        ),
    )
    if not isinstance(rows, list):
        return None, error or "invalid table catalogue response"
    tables: list[str] = []
    invalid = False
    for row in rows:
        if (
            not isinstance(row, (list, tuple))
            or len(row) != 2
            or any(not isinstance(value, str) or not value for value in row)
        ):
            invalid = True
            continue
        tables.append(".".join(part if _CH_IDENT_RE.fullmatch(part) else _quote_ident(part) for part in row))
    if invalid:
        error = "; ".join(reason for reason in (error, "invalid table catalogue row") if reason)
    return (tables if tables or not error else None), error


def _is_access_denied_error(error: Any) -> bool:
    text = str(error or "").lower()
    return _error_code(error) == _CLICKHOUSE_ACCESS_DENIED_CODE or any(
        marker in text for marker in ("not enough privileges", "required grant", "access denied")
    )


def _check_table_read_access(
    session: _ChSession,
    db_name: str,
    table_name: str,
) -> tuple[bool | None, str | None]:
    table_ref = f"{_quote_ident(db_name)}.{_quote_ident(table_name)}"
    if session.check_grant_supported is not False:
        rows, error = _query_rows(session, f"CHECK GRANT SELECT ON {table_ref}")
        if error is None:
            if (
                not isinstance(rows, list)
                or len(rows) != 1
                or not isinstance(rows[0], (list, tuple))
                or len(rows[0]) != 1
                or type(rows[0][0]) is not int
                or rows[0][0] not in (0, 1)
            ):
                return None, "invalid CHECK GRANT response"
            session.check_grant_supported = True
            return rows[0][0] == 1, None
        if _is_access_denied_error(error):
            session.check_grant_supported = True
            return False, None
        if _error_code(error) in {48, 62}:
            session.check_grant_supported = False
        else:
            return None, error

    _rows, fallback_error = _query_rows(session, f"SELECT * FROM {table_ref} LIMIT 0")
    if fallback_error is None:
        return True, None
    if _is_access_denied_error(fallback_error):
        return False, None
    return None, fallback_error


def _query_readable_tables_result(
    session: _ChSession,
    limit: int | None = None,
) -> tuple[list[str] | None, list[dict[str, Any]], bool, list[str]]:
    visible, error = _query_visible_tables(session, limit)
    if visible is None:
        return None, [], False, [error or "invalid table catalogue response"]
    raw_visible = list(visible or [])
    truncated = isinstance(limit, int) and len(raw_visible) > limit
    checked = raw_visible[:limit] if isinstance(limit, int) else raw_visible
    readable: list[str] = []
    access: list[dict[str, Any]] = []
    errors: list[str] = [error] if error else []
    for full_name in checked:
        db_name, table_name = _split_table_name(full_name, session.database)
        if db_name is None or table_name is None:
            access.append({"table": full_name, "readable": "unknown"})
            errors.append(f"invalid table name returned by server: {full_name}")
            continue
        verdict, access_error = _check_table_read_access(session, db_name, table_name)
        access.append({"table": full_name, "readable": verdict if verdict is not None else "unknown"})
        if verdict is True:
            readable.append(full_name)
        if access_error:
            errors.append(f"{full_name}: {access_error}")
    return readable, access, truncated, errors


def _query_readable_tables(
    session: _ChSession,
    limit: int | None = None,
    *,
    detailed: bool = False,
) -> Any:
    result = _query_readable_tables_result(session, limit)
    if detailed:
        return result
    readable, _access, _truncated, errors = result
    return readable, "; ".join(errors) if errors else None


def _query_table_columns(
    session: _ChSession,
    db_name: str,
    table_name: str,
    *,
    only_columns: list[str] | None = None,
) -> tuple[list[str] | None, str | None]:
    sql = (
        "SELECT name FROM system.columns WHERE database = "
        f"{_quote_literal(db_name)} AND table = {_quote_literal(table_name)} ORDER BY position"
    )
    rows, error = _query_rows(session, sql)
    if not isinstance(rows, list):
        return None, error or "invalid column catalogue response"
    columns: list[str] = []
    invalid = False
    allowed = set(only_columns or [])
    for row in rows:
        if (
            not isinstance(row, (list, tuple))
            or len(row) != 1
            or any(not isinstance(value, str) or not value for value in row)
        ):
            invalid = True
            continue
        if not allowed or row[0] in allowed:
            columns.append(row[0])
    if invalid:
        error = "; ".join(reason for reason in (error, "invalid column catalogue row") if reason)
    return (columns if columns or not error else None), error


def _row_text(values: list[Any]) -> str:
    def _normalize_value(value: Any) -> Any:
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
        if isinstance(value, (str, int, float, bool)) or value is None:
            return value
        if isinstance(value, dt.datetime):
            return value.isoformat()
        if isinstance(value, (dt.date, dt.time)):
            return value.isoformat()
        if isinstance(value, dt.timedelta):
            return str(value)
        if isinstance(value, (Decimal, UUID)):
            return str(value)
        if isinstance(value, dict):
            return {str(key): _normalize_value(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [_normalize_value(item) for item in value]
        if isinstance(value, set):
            return [_normalize_value(item) for item in sorted(value, key=lambda item: str(item))]
        return str(value)

    normalized = [_normalize_value(item) for item in values]
    return json.dumps(normalized, ensure_ascii=False)


def _query_table_rows(
    session: _ChSession,
    db_name: str,
    table_name: str,
    *,
    columns: list[str] | None = None,
    max_rows: int = _CH_MAX_DUMP_ROWS,
) -> tuple[list[str] | None, str | None]:
    if columns:
        select_part = ", ".join(_quote_ident(column) for column in columns)
    else:
        select_part = "*"
    sql = f"SELECT {select_part} FROM {_quote_ident(db_name)}.{_quote_ident(table_name)} LIMIT {max(1, int(max_rows))}"
    rows, error = _query_rows(session, sql)
    if error:
        return None, error
    return [_row_text(row) for row in rows or []], None


def _query_show_grants(session: _ChSession) -> tuple[list[str] | None, str | None]:
    rows, error = _query_rows(session, "SHOW GRANTS")
    if not isinstance(rows, list):
        return None, error or "invalid SHOW GRANTS response"
    grants: list[str] = []
    invalid = False
    for row in rows:
        if (
            not isinstance(row, (list, tuple))
            or len(row) != 1
            or any(not isinstance(value, str) or not value for value in row)
        ):
            invalid = True
            continue
        grants.append(row[0])
    if invalid:
        error = "; ".join(reason for reason in (error, "invalid SHOW GRANTS row") if reason)
    return (grants if grants or not error else None), error


def _grant_tokens(text: str) -> list[str] | None:
    """Split canonical SHOW GRANTS outside quoted identifiers and columns."""
    tokens: list[str] = []
    pending: list[str] = []
    quote: str | None = None
    depth = 0
    index = 0
    while index < len(text):
        char = text[index]
        if quote is not None:
            pending.append(char)
            if char == "\\" and index + 1 < len(text):
                index += 1
                pending.append(text[index])
            elif char == quote:
                if index + 1 < len(text) and text[index + 1] == quote:
                    index += 1
                    pending.append(text[index])
                else:
                    quote = None
        elif char in {"`", '"', "'"}:
            quote = char
            pending.append(char)
        elif char == "(":
            depth += 1
            pending.append(char)
        elif char == ")":
            depth -= 1
            if depth < 0:
                return None
            pending.append(char)
        elif depth == 0 and (char.isspace() or char == ","):
            if pending:
                tokens.append("".join(pending))
                pending = []
            if char == ",":
                tokens.append(char)
        else:
            pending.append(char)
        index += 1
    if quote is not None or depth:
        return None
    if pending:
        tokens.append("".join(pending))
    return tokens


def _is_role_grant(text: str) -> bool:
    tokens = _grant_tokens(text)
    if not tokens or tokens[0].upper() != "GRANT":
        return False
    keywords = [token.upper() for token in tokens]
    if "ON" in keywords or "TO" not in keywords:
        return False
    end = keywords.index("TO")
    if end < 2 or end + 1 >= len(tokens):
        return False
    names = tokens[1:end]
    if len(names) % 2 == 0:
        return False
    identifier = r"""(?:`(?:``|\\.|[^`\\])+`|"(?:""|\\.|[^"\\])+"|'(?:''|\\.|[^'\\])+'|[A-Za-z_][A-Za-z_0-9]*)"""
    recipient = tokens[end + 1 :]
    if re.fullmatch(identifier, recipient[0]) is None or [token.upper() for token in recipient[1:]] not in (
        [],
        ["WITH", "ADMIN", "OPTION"],
    ):
        return False
    return all(token == "," if i % 2 else re.fullmatch(identifier, token) is not None for i, token in enumerate(names))


def _query_effective_role_grants(session: _ChSession, grants: list[str]) -> tuple[list[str], str | None]:
    """Resolve only enabled roles, including nested ones, in this same session.

    SHOW GRANTS lists assignments, which may be inactive. SHOW ENABLED ROLES
    supplies the effective closure; querying every assigned role would invent
    rights. Failed lookups retain unresolved assignments alongside known proof.
    """
    assignments = [grant for grant in grants if _is_role_grant(grant)]
    if not assignments:
        return grants, None
    rows, error = _query_rows(session, "SHOW ENABLED ROLES")
    if error:
        return grants, "SHOW ENABLED ROLES: " + error
    if not isinstance(rows, list) or any(
        not isinstance(row, (list, tuple))
        or len(row) < 4
        or not isinstance(row[0], str)
        or not row[0]
        or any(type(value) not in (bool, int) or value not in (0, 1) for value in row[1:4])
        for row in rows
    ):
        return grants, "SHOW ENABLED ROLES: malformed effective-role catalogue"

    effective = [grant for grant in grants if not _is_role_grant(grant)]
    errors: list[str] = []
    seen: set[str] = set()
    for row in rows:
        role = row[0]
        if role in seen:
            continue
        seen.add(role)
        # Escape both backslash and quote, including names returned by a server.
        sql = "SHOW GRANTS FOR " + _quote_ident(role.replace("\\", "\\\\"))
        role_rows, role_error = _query_rows(session, sql)
        if role_error:
            errors.append(sql + ": " + role_error)
            continue
        if not isinstance(role_rows, list):
            errors.append(sql + ": malformed role grants")
            continue
        for item in role_rows:
            if not isinstance(item, (list, tuple)) or len(item) != 1 or not isinstance(item[0], str) or not item[0]:
                errors.append(sql + ": malformed role grant row")
            elif not _is_role_grant(item[0]):
                # Nested role assignments are already represented by the full
                # enabled-role catalogue; no recursive queries or SET ROLE.
                effective.append(item[0])
    if errors:
        effective.extend(assignments)
    return effective, "; ".join(errors) or None


def _parse_clickhouse_grants(grants: list[str]) -> tuple[bool | None, bool | None]:
    """Return (user_data_read, administrative) from structured GRANT parts.

    Privileges are parsed only from the segment between GRANT and ON.  This is
    deliberately different from substring matching: ``system.tables`` is an
    object scope and must not be interpreted as the ``SYSTEM`` privilege.
    """

    can_read_user_data = False
    administrative = False
    unresolved = False
    revocation = False
    for raw in grants:
        tokens = _grant_tokens(str(raw or "").strip())
        if tokens and tokens[0].upper() == "REVOKE":
            revocation = True
        if not tokens or tokens[0].upper() != "GRANT":
            unresolved = True
            continue
        keywords = [token.upper() for token in tokens]
        if "ON" not in keywords:
            unresolved = True  # A role name does not reveal its effective rights.
            continue
        on = keywords.index("ON")
        to = keywords.index("TO", on + 1) if "TO" in keywords[on + 1 :] else len(tokens)
        scope_name = "".join(tokens[on + 1 : to])
        scope = re.fullmatch(r'(?:`((?:``|[^`])+)`|"((?:""|[^"])+)"|([^.`"\s]+))(?:\..+)?', scope_name)
        if on <= 1 or scope is None:
            unresolved = True
            continue
        database = next(value for value in scope.groups() if value is not None)
        system_only = database == "system"
        global_scope = scope_name in {"*", "*.*"}
        privileges: list[str] = []
        current: list[str] = []
        for token in tokens[1:on]:
            if token == ",":
                privileges.append(" ".join(current))
                current = []
            else:
                current.append(token)
        privileges.append(" ".join(current))
        for privilege in privileges:
            normalized = privilege.upper().removesuffix(" WITH GRANT OPTION").strip()
            if (
                normalized in {"ACCESS MANAGEMENT", "ROLE ADMIN", "SYSTEM"}
                or normalized.startswith("SYSTEM ")
                or (normalized in {"ALL", "ALL PRIVILEGES"} and global_scope)
            ):
                administrative = True
            read = (
                normalized in {"ALL", "ALL PRIVILEGES", "SELECT", "READ"}
                or re.fullmatch(r"(?:SELECT|READ)\s*\(.+\)", normalized) is not None
            )
            if read and not system_only:
                can_read_user_data = True
    if revocation:
        return None, None
    return (
        True if can_read_user_data else None if unresolved else False,
        True if administrative else None if unresolved else False,
    )


def _collect_capabilities(
    session: _ChSession,
    *,
    include_database_names: bool = True,
    probe_execute: bool = True,
) -> tuple[bool | None, bool | None, bool | None, int | None, list[str] | None, str | None]:
    if include_database_names:
        db_names, db_error = _query_database_names(session)
        db_count = len(db_names) if isinstance(db_names, list) and not db_error else None
    else:
        db_count, db_error = _query_database_count(session)
        db_names = None

    grants, grants_error = _query_show_grants(session)
    read_cap: bool | None = None
    execute_cap: bool | None = None
    admin_cap: bool | None = None

    if isinstance(grants, list):
        grants, role_error = _query_effective_role_grants(session, grants)
        if role_error:
            grants_error = "; ".join(error for error in (grants_error, role_error) if error)
        read_cap, admin_cap = _parse_clickhouse_grants(grants)
        if grants_error:
            # A completed positive survives an unread grant; missing rows do
            # not prove the absence of another privilege in this same session.
            read_cap = None if read_cap is False else read_cap
            admin_cap = None if admin_cap is False else admin_cap
        if read_cap is None or admin_cap is None:
            grants_error = grants_error or "effective privileges are unresolved: role or unsupported SHOW GRANTS syntax"
    else:
        read_cap = None

    # Validate read capability with a lightweight probe to avoid false negatives
    # when SHOW GRANTS output does not explicitly include SELECT/READ text.
    read_probe_error: str | None = None
    probe_rows, probe_error = _query_rows(session, "SELECT name FROM system.tables LIMIT 1")
    if probe_error is None:
        _ = probe_rows
        read_probe_capability: bool | None = True
    else:
        lowered_probe_error = str(probe_error).lower()
        if (
            _is_auth_error(probe_error)
            or "not enough privileges" in lowered_probe_error
            or "required grant" in lowered_probe_error
        ):
            read_probe_capability = False
        else:
            read_probe_capability = None
            read_probe_error = str(probe_error)

    # system.tables is metadata, not proof that user tables are readable.  It
    # can enrich diagnostics but must not promote read_capability to True.
    if read_cap is None and read_probe_capability is False:
        read_probe_error = read_probe_error or "system.tables metadata probe denied"

    exec_error = None
    execute_cap = None
    if probe_execute:
        marker = "redposture_exec_probe_" + secrets.token_hex(12)
        command_result = _run_execute_command_bytes(session, f"printf '%s' {marker}", max_bytes=4096)
        verified = (
            command_result.error is None
            and type(command_result.exit_code) is int
            and command_result.exit_code == 0
            and not command_result.outcome_unknown
            and not command_result.truncated
            and marker.encode() in command_result.stdout.splitlines()
        )
        if verified:
            execute_cap = True
        else:
            exec_error = (
                command_result.error or "active command completion did not contain the expected successful marker"
            )
    if probe_execute and exec_error is not None:
        lowered_exec_error = str(exec_error).lower()
        if not command_result.outcome_unknown and (
            _is_auth_error(exec_error)
            or "not enough privileges" in lowered_exec_error
            or "required grant" in lowered_exec_error
            or "unknown table function executable" in lowered_exec_error
            or "unknown function executable" in lowered_exec_error
            or "does not exist inside user scripts folder" in lowered_exec_error
            or "table function executable does not exist" in lowered_exec_error
        ):
            execute_cap = False
        else:
            execute_cap = None

    merged_errors: list[str] = []
    for err in (
        db_error,
        grants_error,
        read_probe_error if read_cap is None else None,
        exec_error if execute_cap is None else None,
    ):
        if not err:
            continue
        clean = str(err).strip()
        if clean and clean not in merged_errors:
            merged_errors.append(clean)

    return read_cap, execute_cap, admin_cap, db_count, db_names, "; ".join(merged_errors) if merged_errors else None


def _run_sql_query(
    session: _ChSession, query: str, *, max_lines: int = _CH_MAX_SQL_LINES
) -> tuple[list[str], str | None]:
    output: list[str] = []
    stream: Any = None
    stream_owner: Any = None
    try:
        if session.protocol == "native" and callable(getattr(session.client, "execute_iter", None)):
            stream = session.client.execute_iter(query)
        elif session.protocol == "http" and callable(getattr(session.client, "query_rows_stream", None)):
            stream_owner = session.client.query_rows_stream(query)
            stream = stream_owner.__enter__() if hasattr(stream_owner, "__enter__") else stream_owner
        else:
            rows, error = _query_rows(session, query)
            if error:
                return [], error
            stream = iter(rows or [])

        for row_number, row in enumerate(stream):
            if row_number >= max_lines:
                output.append(f"<output truncated at {max_lines} lines>")
                break
            values = list(row) if isinstance(row, (list, tuple)) else [row]
            output.append(_row_text(values))
        return output, None
    except Exception as exc:
        return output, _friendly_error_from_exception(exc, full=True)
    finally:
        if stream_owner is not None and hasattr(stream_owner, "__exit__"):
            try:
                stream_owner.__exit__(None, None, None)
            except Exception:
                pass
        elif stream is not None:
            close = getattr(stream, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass


def _normalize_execute_command(command: str) -> str:
    normalized = str(command or "").strip().rstrip(";")
    return normalized


def _quote_sql_literal(value: str) -> str:
    escaped = str(value).replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def _build_os_exec_query(command: str) -> str:
    return (
        "SELECT output FROM executable("
        f"'{_CH_EXEC_SCRIPT}', "
        "'LineAsString', "
        "'output String', "
        f"(SELECT {_quote_sql_literal(command)})"
        ")"
    )


def _run_execute_command(
    session: _ChSession, command: str, *, max_lines: int = _CH_MAX_SQL_LINES
) -> tuple[list[str], str | None]:
    query = _normalize_execute_command(command)
    if not query:
        return [], "empty command"
    if query.upper().startswith("SYSTEM "):
        sql = query
    else:
        sql = _build_os_exec_query(query)
    rows, error = _query_rows(session, sql)
    if error:
        return [], error
    output: list[str] = []
    for row in rows or []:
        output.append(_row_text(row))
        if len(output) >= max_lines:
            output.append(f"<output truncated at {max_lines} lines>")
            break
    return output, None


def _run_execute_command_bytes(
    session: _ChSession, command: str, *, max_bytes: int = DEFAULT_CAPTURE_BYTES
) -> CommandResult:
    """Use the existing executable() transport with framed, byte-safe output."""
    started = time.monotonic()
    clean_command = _normalize_execute_command(command)
    if not clean_command:
        return CommandResult(error="empty command")
    if clean_command.upper().startswith("SYSTEM "):
        output, error = _run_execute_command(session, clean_command)
        return CommandResult(
            stdout="\n".join(output).encode("utf-8"),
            exit_code=0 if error is None else None,
            error=error,
            duration_ms=int((time.monotonic() - started) * 1000),
        )
    token = secrets.token_hex(6)
    try:
        wrapped = build_capture_command(clean_command, token, max_bytes=max_bytes)
    except ValueError as exc:
        return CommandResult(error=str(exc))
    try:
        rows, error = _query_rows(session, _build_os_exec_query(wrapped))
    except (OSError, ConnectionError, ValueError) as exc:
        return CommandResult(error=str(exc), outcome_unknown=True, duration_ms=int((time.monotonic() - started) * 1000))
    duration_ms = int((time.monotonic() - started) * 1000)
    if error:
        return CommandResult(
            error=str(error), outcome_unknown=_probe_error_info(error).retryable, duration_ms=duration_ms
        )
    try:
        return replace(
            parse_capture_lines([str(row[0]) for row in rows or [] if row], token, max_bytes=max_bytes),
            duration_ms=duration_ms,
        )
    except ValueError as exc:
        return CommandResult(error=str(exc), outcome_unknown=True, duration_ms=duration_ms)


def _open_operational_session(
    protocol: str,
    host: str,
    port: int,
    timeout: float,
    username: str,
    password: str,
    database: str,
    *,
    tls_config: _ChTlsConfig | None = None,
    proxy: Any | None = None,
) -> tuple[_ChSession | None, str | None]:
    result = _coerce_probe_result(
        _connect_and_probe(
            protocol,
            host,
            port,
            timeout,
            username,
            password,
            database=database,
            **_ch_transport_kwargs(tls_config, proxy),
        )
    )
    session, error = result.session, result.error
    if session is not None:
        return session, str(error) if result.access_limited and error else None

    if database != "default" and result.code == _CLICKHOUSE_UNKNOWN_DATABASE_CODE:
        fallback_result = _coerce_probe_result(
            _connect_and_probe(
                protocol,
                host,
                port,
                timeout,
                username,
                password,
                database="default",
                **_ch_transport_kwargs(tls_config, proxy),
            )
        )
        fallback, fallback_error = fallback_result.session, fallback_result.error
        if fallback is not None:
            return fallback, f"database '{database}' unavailable; connected to default"
        return None, str(fallback_error or error)

    return None, str(error) if error else None


def _protocol_attempt_order(protocol: str, port: int | None = None) -> tuple[str, ...]:
    normalized = str(protocol or "native").strip().lower()
    if normalized == "http":
        return ("http",)
    if normalized == "auto":
        if int(port or 0) in {_CH_DEFAULT_HTTP_PORT, 18123, 8443}:
            return ("http", "native")
        return ("native", "http")
    return ("native", "http")


def _run_clickhouse_actions_on_session(
    operation_session: _ChSession,
    *,
    database: str,
    show_databases: bool = False,
    show_tables: bool,
    show_columns: bool,
    table_targets: list[str],
    table_columns: list[str],
    dump_table_rows: bool,
    dump_row_limit: int | None,
    execute_command: str | None,
    sql_command: str | None,
    show_databases_limit: int | None = None,
    show_tables_limit: int | None = None,
    limited_session: bool = False,
) -> dict[str, Any]:
    if limited_session:
        read_capability = execute_capability = admin_capability = None
        database_count = None
        capability_error = None
    else:
        try:
            capability_values = _collect_capabilities(operation_session, include_database_names=False)
        except TypeError as exc:
            if "include_database_names" not in str(exc):
                raise
            capability_values = _collect_capabilities(operation_session)
        (
            read_capability,
            execute_capability,
            admin_capability,
            database_count,
            _unused_database_names,
            capability_error,
        ) = capability_values

    database_names: list[str] | None = None
    table_names: list[str] | None = None
    table_access: list[dict[str, Any]] = []
    table_columns_info: list[dict[str, Any]] = []
    table_dumps: list[dict[str, Any]] = []
    sql_attempted = False
    sql_ok: bool | None = None
    sql_output: list[str] | None = None
    sql_error: str | None = None
    execute_attempted = False
    execute_ok: bool | None = None
    execute_output: list[str] | None = None
    execute_error: str | None = None
    execute_result: CommandResult | None = None
    action_statuses = {
        "databases": "not_requested",
        "tables": "not_requested",
        "columns": "not_requested",
        "dump": "not_requested",
        "sql": "not_requested",
        "execute": "not_requested",
        "discover": "not_requested",
    }
    partial_reasons: list[str] = []

    def _reason(message: str) -> None:
        clean = str(message or "").strip()
        if clean and clean not in partial_reasons:
            partial_reasons.append(clean)

    if show_databases:
        database_names, database_error = _query_database_names(operation_session, show_databases_limit)
        if database_error:
            action_statuses["databases"] = "error"
            _reason(f"databases: {database_error}")
        else:
            db_truncated = bool(
                isinstance(show_databases_limit, int)
                and isinstance(database_names, list)
                and len(database_names) > show_databases_limit
            )
            if db_truncated:
                database_names = list(database_names or [])[:show_databases_limit]
                action_statuses["databases"] = "partial"
                _reason("databases: result truncated by requested limit")
            else:
                action_statuses["databases"] = "ok"
            if database_count is None and isinstance(database_names, list) and not db_truncated:
                database_count = len(database_names)

    if show_tables or (dump_table_rows and not table_targets):
        effective_table_limit = show_tables_limit if show_tables else None
        table_result = _query_readable_tables(operation_session, effective_table_limit, detailed=True)
        if len(table_result) == 2:
            legacy_tables, legacy_error = table_result
            table_names = legacy_tables
            table_access = [{"table": name, "readable": True} for name in (legacy_tables or [])]
            tables_truncated = False
            table_errors = [str(legacy_error)] if legacy_error else []
        else:
            table_names, table_access, tables_truncated, table_errors = table_result
        if show_tables:
            if table_errors and not table_access:
                action_statuses["tables"] = "error"
            elif table_errors or tables_truncated:
                action_statuses["tables"] = "partial"
            else:
                action_statuses["tables"] = "ok"
            for table_error in table_errors:
                _reason(f"tables: {table_error}")
            if tables_truncated:
                _reason("tables: result truncated by requested limit")
        if table_errors and not capability_error:
            capability_error = "; ".join(table_errors)
        if table_names:
            read_capability = True
        elif read_capability is not True:
            # A full-table CHECK GRANT does not negate SELECT(column) already
            # established by this same operational session's direct grants.
            if (
                table_access
                and not tables_truncated
                and not table_errors
                and all(item.get("readable") is False for item in table_access)
            ):
                read_capability = False
            elif table_access or table_errors or tables_truncated:
                read_capability = None

    normalized_targets: list[str] = []
    normalized_target_pairs: list[tuple[str, str]] = []
    if table_targets:
        for raw_target in table_targets:
            db_name, table_name = _split_table_name(raw_target, database)
            if db_name is None or table_name is None:
                table_columns_info.append(
                    {
                        "table": raw_target,
                        "columns": [],
                        "error": f"invalid table name: {raw_target}",
                    }
                )
                _reason(f"columns: invalid table name: {raw_target}")
                continue
            normalized_target_pairs.append((db_name, table_name))
            normalized_targets.append(f"{db_name}.{table_name}")
    elif dump_table_rows and isinstance(table_names, list):
        for table_name_full in table_names:
            db_name, table_name = _split_table_name(table_name_full, database)
            if db_name is None or table_name is None:
                continue
            normalized_target_pairs.append((db_name, table_name))
            normalized_targets.append(f"{db_name}.{table_name}")

    if show_columns:
        for db_name, table_name in normalized_target_pairs:
            columns, columns_error = _query_table_columns(
                operation_session,
                db_name,
                table_name,
                only_columns=table_columns,
            )
            table_columns_info.append(
                {
                    "table": f"{db_name}.{table_name}",
                    "columns": columns or [],
                    "error": columns_error,
                }
            )
            if columns_error:
                _reason(f"columns {db_name}.{table_name}: {columns_error}")
        column_errors = [item for item in table_columns_info if item.get("error")]
        if column_errors and len(column_errors) == len(table_columns_info):
            action_statuses["columns"] = "error"
        elif column_errors:
            action_statuses["columns"] = "partial"
        else:
            action_statuses["columns"] = "ok"

    if dump_table_rows:
        for db_name, table_name in normalized_target_pairs:
            dump_columns: list[str] | None = []
            dump_columns_error: str | None = None
            if table_columns:
                dump_columns = [str(column) for column in table_columns]
            else:
                dump_columns, dump_columns_error = _query_table_columns(
                    operation_session,
                    db_name,
                    table_name,
                    only_columns=None,
                )
            rows, dump_error = _query_table_rows(
                operation_session,
                db_name,
                table_name,
                columns=table_columns,
                max_rows=dump_row_limit if dump_row_limit is not None else _CH_MAX_DUMP_ROWS,
            )
            combined_dump_error = dump_error
            if dump_columns_error:
                if combined_dump_error:
                    combined_dump_error = f"{combined_dump_error}; columns: {dump_columns_error}"
                else:
                    combined_dump_error = f"columns: {dump_columns_error}"
            table_dumps.append(
                {
                    "table": f"{db_name}.{table_name}",
                    "columns": dump_columns or [],
                    "rows": rows or [],
                    "error": combined_dump_error,
                }
            )
            if combined_dump_error:
                _reason(f"dump {db_name}.{table_name}: {combined_dump_error}")
        dump_errors = [item for item in table_dumps if item.get("error")]
        if dump_errors and len(dump_errors) == len(table_dumps):
            action_statuses["dump"] = "error"
        elif dump_errors:
            action_statuses["dump"] = "partial"
        else:
            action_statuses["dump"] = "ok"

    if sql_command:
        sql_attempted = True
        sql_output, sql_error = _run_sql_query(operation_session, sql_command)
        sql_ok = sql_error is None
        action_statuses["sql"] = "ok" if sql_ok else "error"
        if sql_error:
            _reason(f"sql: {sql_error}")

    if execute_command:
        execute_attempted = True
        if execute_capability is False:
            execute_ok = False
            execute_output = []
            execute_error = "insufficient privileges for OS command execution"
        else:
            execute_result = _run_execute_command_bytes(operation_session, execute_command)
            execute_output = result_text_lines(execute_result)
            execute_error = execute_result.error
            if execute_error is None and execute_result.exit_code not in (None, 0):
                execute_error = f"exit code {execute_result.exit_code}"
            execute_ok = execute_result.exit_code == 0 and execute_error is None
        action_statuses["execute"] = "ok" if execute_ok else "error"
        if execute_error:
            _reason(f"execute: {execute_error}")

    resolved_targets = list(table_targets)
    if not resolved_targets and normalized_targets:
        resolved_targets = normalized_targets

    return {
        "database_names": database_names,
        "database_count": database_count,
        "table_names": table_names,
        "table_access": table_access,
        "table_targets": resolved_targets,
        "table_columns_info": table_columns_info,
        "table_dumps": table_dumps,
        "sql_attempted": sql_attempted,
        "sql_ok": sql_ok,
        "sql_output": sql_output,
        "sql_error": sql_error,
        "execute_attempted": execute_attempted,
        "execute_ok": execute_ok,
        "execute_output": execute_output,
        "execute_error": execute_error,
        **(
            {
                "execute_exit_code": execute_result.exit_code,
                "execute_truncated": execute_result.truncated,
                **(
                    {"execute_stdout_base64": base64.b64encode(execute_result.stdout).decode("ascii")}
                    if is_binary(execute_result.stdout)
                    else {}
                ),
                **(
                    {"execute_stderr_base64": base64.b64encode(execute_result.stderr).decode("ascii")}
                    if is_binary(execute_result.stderr)
                    else {}
                ),
            }
            if execute_result is not None
            else {}
        ),
        "read_capability": read_capability,
        "execute_capability": execute_capability,
        "admin_capability": admin_capability,
        "capability_error": capability_error,
        "action_statuses": action_statuses,
        "partial_reasons": partial_reasons,
        "partial": bool(partial_reasons),
        "requested_operation_failure": any(value in {"partial", "error"} for value in action_statuses.values()),
    }


def _normalize_action_result(value: Mapping[str, Any]) -> dict[str, Any]:
    result = dict(value)
    defaults: dict[str, Any] = {
        "database_names": None,
        "database_count": None,
        "table_names": None,
        "table_access": [],
        "table_targets": [],
        "table_columns_info": [],
        "table_dumps": [],
        "sql_attempted": False,
        "sql_ok": None,
        "sql_output": None,
        "sql_error": None,
        "execute_attempted": False,
        "execute_ok": None,
        "execute_output": None,
        "execute_error": None,
        "read_capability": None,
        "execute_capability": None,
        "admin_capability": None,
        "capability_error": None,
        "partial_reasons": [],
        "partial": False,
        "requested_operation_failure": False,
        "action_statuses": {
            "databases": "not_requested",
            "tables": "not_requested",
            "columns": "not_requested",
            "dump": "not_requested",
            "sql": "not_requested",
            "execute": "not_requested",
            "discover": "not_requested",
        },
    }
    for key, default in defaults.items():
        result.setdefault(key, default)
    return result


def _clickhouse_lifecycle_payload(
    ctx: Any,
    options: Mapping[str, Any],
    *,
    protocol: str,
    status: str,
    auth_required: bool | None,
    error: str | None = None,
    detection_error_kind: str | None = None,
    operational_failure: bool = False,
    attempts: int = 1,
    max_attempts_total: int | None = None,
) -> dict[str, Any]:
    credential = ctx.credential
    provided = credential.username is not None or credential.password is not None
    return {
        "timestamp": utc_now_iso(),
        "host": str(ctx.host),
        "port": int(ctx.port),
        "protocol": protocol,
        "server_version": getattr(ctx.lifecycle_state, "server_version", None),
        "is_clickhouse": status not in {"fail", "not_clickhouse"},
        "status": status,
        "auth_required": auth_required,
        "auth_status": (
            "anonymous_open"
            if status == "open_no_auth"
            else "limited"
            if status == "anonymous_limited"
            else "not_requested"
        ),
        "database": str(options["database"]),
        "requested_database": str(options["database"]),
        "effective_database": None,
        "database_fallback": False,
        "partial": False,
        "partial_reasons": [],
        "action_statuses": {
            "databases": "not_requested",
            "tables": "not_requested",
            "columns": "not_requested",
            "dump": "not_requested",
            "sql": "not_requested",
            "execute": "not_requested",
            "discover": "not_requested",
        },
        "requested_operation_failure": False,
        "provided_credentials": provided,
        "provided_username": credential.username,
        "provided_password": credential.password if provided else None,
        "provided_credentials_ok": None,
        "defcreds_enabled": credential.source == "default",
        "default_credentials": False,
        "credential_attempt_count": 0,
        "credential_attempts": [],
        "credentials_source": None,
        "effective_username": None,
        "effective_password": None,
        "show_databases": bool(options["show_databases"]),
        "database_names": None,
        "database_count": None,
        "show_tables": bool(options["show_tables"]),
        "table_names": None,
        "show_columns": bool(options["show_columns"]),
        "table_targets": list(options["table_targets"]),
        "table_columns": list(options["table_columns"]),
        "table_columns_info": [],
        "table_dump_enabled": bool(options["dump_table_rows"]),
        "table_dump_limit": options["dump_row_limit"],
        "table_dumps": [],
        "execute_command": options["execute_command"],
        "execute_attempted": False,
        "execute_ok": None,
        "execute_output": None,
        "execute_error": None,
        "sql_command": options["sql_command"],
        "sql_attempted": False,
        "sql_ok": None,
        "sql_output": None,
        "sql_error": None,
        "discover_requested": bool(options.get("discover")),
        "discover_report": None,
        "read_capability": None,
        "execute_capability": None,
        "admin_capability": None,
        "show_databases_limit": options["show_databases_limit"],
        "show_tables_limit": options["show_tables_limit"],
        "show_columns_limit": options["show_columns_limit"],
        "attempts": attempts,
        "max_attempts": max_attempts_total
        if max_attempts_total is not None
        else max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1),
        "stages": [],
        "stage_durations_ms": {},
        "stage_attempts": {},
        "stage_failed_at": None,
        "debug_events": [],
        "debug_events_streamed": False,
        "detection_error_kind": detection_error_kind,
        "operational_failure": operational_failure,
        "error": error,
    }


def _record_payload(record: Any) -> dict[str, Any]:
    if hasattr(record, "to_dict"):
        return dict(record.to_dict())
    return dict(record)


def detect_clickhouse(ctx: Any, options: Mapping[str, Any]) -> dict[str, Any]:
    """Use one decision continuation for synchronous and native detection."""
    return run_sync(detect_clickhouse_steps(ctx, options))


def detect_clickhouse_steps(
    ctx: Any,
    options: Mapping[str, Any],
) -> Any:
    state = ctx.lifecycle_state
    if not isinstance(state, ClickHouseLifecycleState):
        raise TypeError("clickhouse lifecycle state is unavailable")

    tls_config, proxy = _ch_transport_from_context(ctx)
    max_attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    protocol_evidence: list[dict[str, Any]] = []
    protocol_evidence_count = 0

    def _probe_protocol(protocol: str) -> Any:
        nonlocal protocol_evidence_count
        last_result = _probe_result(None, _ChProbeError("connection failed", kind="client_error"))
        for attempt in range(max_attempts):
            result = _coerce_probe_result(
                (
                    yield DetectCall(
                        _connect_and_probe,
                        (
                            protocol,
                            str(ctx.host),
                            int(ctx.port),
                            float(getattr(ctx.args, "timeout", 5.0)),
                            "default",
                            "",
                        ),
                        {"database": "default", **_ch_transport_kwargs(tls_config, proxy)},
                    )
                )
            )
            if result.error is not None and result.error.protocol_evidence is not None:
                protocol_evidence_count += 1
                protocol_evidence.append(dict(result.error.protocol_evidence))
                del protocol_evidence[:-8]
            if result.session is not None or result.confirms_service:
                return result, attempt + 1
            last_result = result
            if not result.retryable or attempt >= max_attempts - 1:
                return result, attempt + 1
            yield DetectDelay(_retry_delay(attempt))
        return last_result, max_attempts

    requested_protocol = str(options["protocol"] or "native").lower()
    target_scheme = str(getattr(getattr(ctx, "target", None), "scheme", "") or "").lower()
    if target_scheme in {"http", "https"} and not bool(
        getattr(ctx.args, "_clickhouse_protocol_explicit", False) or getattr(ctx.args, "http", False)
    ):
        requested_protocol = "http"
    protocol_order = _protocol_attempt_order(requested_protocol, int(ctx.port))
    primary_protocol = protocol_order[0]
    probe, used_attempts = yield from _probe_protocol(primary_protocol)
    selected_protocol = primary_protocol
    fallback_used = False

    if len(protocol_order) > 1 and probe.session is None and probe.kind == "protocol_mismatch":
        fallback_used = True
        selected_protocol = protocol_order[1]
        probe, fallback_attempts = yield from _probe_protocol(selected_protocol)
        used_attempts += fallback_attempts

    state.selected_protocol = selected_protocol
    if probe.session is not None:
        state.anonymous_session = probe.session
        if bool(getattr(ctx.args, "enum_cve", False)):
            state.server_version = yield DetectCall(_read_clickhouse_version, (probe.session,), {})
        state.anonymous_access_limited = probe.access_limited
        state.auth_required = False
        return _clickhouse_lifecycle_payload(
            ctx,
            options,
            protocol=selected_protocol,
            status="anonymous_limited" if probe.access_limited else "open_no_auth",
            auth_required=False,
            error=str(probe.error) if probe.access_limited and probe.error else None,
            detection_error_kind=probe.kind if probe.access_limited else None,
            attempts=used_attempts,
            max_attempts_total=max_attempts * (2 if fallback_used else 1),
        )

    if probe.confirms_service:
        state.auth_required = probe.auth_required
        status = "auth_required" if probe.auth_required is True else "detected"
        return _clickhouse_lifecycle_payload(
            ctx,
            options,
            protocol=selected_protocol,
            status=status,
            auth_required=probe.auth_required,
            error=None if status == "auth_required" else str(probe.error or ""),
            detection_error_kind=probe.kind,
            attempts=used_attempts,
            max_attempts_total=max_attempts * (2 if fallback_used else 1),
        )

    operational_failure = probe.kind == "transport"
    status = (
        "unverified" if probe.kind == "identity_unconfirmed" else "fail" if operational_failure else "not_clickhouse"
    )

    payload = _clickhouse_lifecycle_payload(
        ctx,
        options,
        protocol=selected_protocol,
        status=status,
        auth_required=None,
        error=str(probe.error or "connection failed"),
        detection_error_kind=probe.kind,
        operational_failure=operational_failure,
        attempts=used_attempts,
        max_attempts_total=max_attempts * (2 if fallback_used else 1),
    )
    if status == "unverified":
        payload["is_clickhouse"] = False
    if protocol_evidence:
        payload["detection_protocol_evidence"] = protocol_evidence
        payload["detection_protocol_evidence_count"] = protocol_evidence_count
    return payload


def _credential_capabilities(session: _ChSession) -> dict[str, Any]:
    """Read-only per-identity summary; execution stays with the selected session."""
    try:
        read, execute, admin, count, _names, error = _collect_capabilities(
            session, include_database_names=False, probe_execute=False
        )
        return {
            "read_capability": read,
            "execute_capability": execute,
            "execute_capability_reason": "active command proof is reserved for the selected identity",
            "admin_capability": admin,
            "database_count": count,
            "capability_error": error,
        }
    except Exception as exc:
        return {"capability_error": str(exc)}


def authenticate_clickhouse(
    ctx: Any,
    detect_record: Any,
    options: Mapping[str, Any],
) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, ClickHouseLifecycleState):
        raise TypeError("clickhouse lifecycle state is unavailable")
    payload = _record_payload(detect_record)
    credential = ctx.credential
    if credential.username is None and credential.password is None:
        return payload

    username = credential.username or "default"
    password = credential.password or ""
    source = str(credential.source or "provided")
    protocol = state.selected_protocol or str(options["protocol"])
    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    session: _ChSession | None = None
    error: str | None = None
    transport_attempts = 0
    definitive_rejection = False
    access_limited = False
    tls_config, proxy = _ch_transport_from_context(ctx)
    for attempt in range(attempts):
        transport_attempts += 1
        session, error = _open_operational_session(
            protocol,
            str(ctx.host),
            int(ctx.port),
            float(getattr(ctx.args, "timeout", 5.0)),
            username,
            password,
            str(options["database"]),
            **_ch_transport_kwargs(tls_config, proxy),
        )
        if session is not None:
            access_limited = _error_code(error) == _CLICKHOUSE_ACCESS_DENIED_CODE
            break
        if _is_auth_error(error):
            definitive_rejection = True
            break
        retryable = _probe_error_info(error).retryable
        if not retryable or attempt >= attempts - 1:
            break
        time.sleep(_retry_delay(attempt))
    ok = session is not None
    capability_evidence: dict[str, Any] = {}
    if session is not None:
        capability_evidence = _credential_capabilities(session)
        from ...server_implementation import clickhouse_implementation

        rows, identity_error = _query_rows(
            session, "SELECT version(), value FROM system.build_options WHERE name = 'VERSION_FULL'"
        )
        implementation = clickhouse_implementation(rows)
        if implementation is not None:
            capability_evidence["server_implementation"] = implementation
        if identity_error is not None:
            capability_evidence["implementation_probe_error"] = str(identity_error)
        if bool(getattr(ctx.args, "enum_cve", False)) and state.server_version is None:
            state.server_version = (
                implementation["version"] if implementation is not None else _read_clickhouse_version(session)
            )
            payload["server_version"] = state.server_version
        session_key = (credential.username, credential.password, source)
        state.credential_sessions[session_key] = session
        if access_limited:
            state.credential_limited.add(session_key)
    state.auth_attempts.append(
        {
            "username": username,
            "password": password,
            "source": source,
            "ok": True if ok else False if definitive_rejection else None,
            "error": str(error or ""),
            "credential_capabilities": capability_evidence,
        }
    )
    detect_status = str(payload.get("status") or "")
    if ok:
        status = "weak_default_creds" if source == "default" else "valid_credentials"
    elif definitive_rejection and detect_status == "open_no_auth":
        status = "invalid_credentials_anonymous"
    elif not definitive_rejection:
        status = detect_status or "detected"
    else:
        status = "auth_required"

    payload.update(
        {
            "timestamp": utc_now_iso(),
            "status": status,
            "is_clickhouse": True,
            "auth_required": state.auth_required,
            "auth_status": (
                "limited" if access_limited else "valid" if ok else "rejected" if definitive_rejection else "error"
            ),
            "provided_credentials": source != "default",
            "provided_username": credential.username,
            "provided_password": credential.password if source != "default" else None,
            "provided_credentials_ok": (
                True if ok and source != "default" else False if definitive_rejection and source != "default" else None
            ),
            "defcreds_enabled": source == "default",
            "default_credentials": bool(ok and source == "default"),
            "credential_attempt_count": len(state.auth_attempts),
            "credential_capabilities": capability_evidence,
            "auth_transport_attempts": transport_attempts,
            "credentials_source": source if ok else None,
            "effective_username": username if ok else None,
            "effective_password": password if ok else None,
            "effective_database": session.database if session is not None else None,
            "database_fallback": bool(session is not None and session.database != str(options["database"])),
            "partial": bool(session is not None and session.database != str(options["database"])),
            "credential_attempts": list(state.auth_attempts),
            "requested_operation_failure": bool(not ok and not definitive_rejection),
            "error": error if ok and error else None if status == "invalid_credentials_anonymous" else error,
        }
    )
    return _normalize_clickhouse_record_schema(payload)


def collect_clickhouse_data(
    ctx: Any,
    record: Any,
    options: Mapping[str, Any],
) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, ClickHouseLifecycleState):
        raise TypeError("clickhouse lifecycle state is unavailable")
    payload = _record_payload(record)
    tls_config, proxy = _ch_transport_from_context(ctx)
    runtime_attempts = payload.get("attempted_credentials") or payload.get("credential_attempts")
    merged_attempts = list(state.auth_attempts)
    if isinstance(runtime_attempts, list):
        actual_by_key = {
            (
                str(attempt.get("username") or "default"),
                "" if attempt.get("password") is None else str(attempt.get("password")),
                str(attempt.get("source") or "provided"),
            ): attempt
            for attempt in state.auth_attempts
        }
        merged_attempts = []
        for runtime_attempt in runtime_attempts:
            if not isinstance(runtime_attempt, Mapping):
                continue
            key = (
                str(runtime_attempt.get("username") or "default"),
                "" if runtime_attempt.get("password") is None else str(runtime_attempt.get("password")),
                str(runtime_attempt.get("source") or "provided"),
            )
            actual_attempt = actual_by_key.get(key)
            if actual_attempt is not None:
                merged_attempts.append(dict(actual_attempt))
                continue
            merged_attempts.append(
                {
                    "username": key[0],
                    "password": key[1],
                    "source": key[2],
                    "ok": str(runtime_attempt.get("status") or "") in {"valid_credentials", "weak_default_creds"},
                    "error": str(runtime_attempt.get("error") or ""),
                }
            )
    payload.pop("attempted_credentials", None)
    payload.pop("auth_attempts", None)
    payload["credential_attempts"] = merged_attempts
    payload["credential_attempt_count"] = len(merged_attempts)
    payload["defcreds_enabled"] = bool(payload.get("defcreds_enabled")) or any(
        str(attempt.get("source") or "") == "default" for attempt in merged_attempts
    )
    credential = ctx.credential
    source = str(credential.source or "provided")
    session_key = (credential.username, credential.password, source)
    limited_session = session_key in state.credential_limited
    state.credential_limited.discard(session_key)
    session = state.take_session(credential.username, credential.password, source)
    if session is None and str(payload.get("status") or "") in {
        "open_no_auth",
        "anonymous_limited",
        "invalid_credentials_anonymous",
    }:
        session = state.anonymous_session
        state.anonymous_session = None
        limited_session = state.anonymous_access_limited
    if session is None:
        return payload
    desired_database = str(options["database"])
    database_warning: str | None = None
    if session.database != desired_database:
        _close_client(session.protocol, session.client)
        session, database_warning = _open_operational_session(
            state.selected_protocol or str(options["protocol"]),
            str(ctx.host),
            int(ctx.port),
            float(getattr(ctx.args, "timeout", 5.0)),
            session.username,
            session.password,
            desired_database,
            **_ch_transport_kwargs(tls_config, proxy),
        )
        if session is None:
            payload["error"] = database_warning or f"failed to open database {desired_database}"
            payload["requested_operation_failure"] = True
            return payload

    started = time.monotonic()
    discover_report: dict[str, Any] | None = state.discovery_report
    try:
        action_result = _normalize_action_result(
            _run_clickhouse_actions_on_session(
                session,
                database=session.database,
                show_databases=bool(options["show_databases"]),
                show_tables=bool(options["show_tables"]),
                show_columns=bool(options["show_columns"]),
                table_targets=list(options["table_targets"]),
                table_columns=list(options["table_columns"]),
                dump_table_rows=bool(options["dump_table_rows"]),
                dump_row_limit=options["dump_row_limit"],
                execute_command=options["execute_command"],
                sql_command=options["sql_command"],
                show_databases_limit=options["show_databases_limit"],
                show_tables_limit=options["show_tables_limit"],
                limited_session=limited_session,
            )
        )
        if bool(options.get("discover")) and discover_report is None:
            raw_checkpoint = options.get("discover_checkpoint")
            checkpoint = Path(str(raw_checkpoint)) if raw_checkpoint else None
            nested_scheduler = getattr(ctx, "nested_scheduler", None)
            nested_budget = int(getattr(ctx.args, "_audit_nested_workers", 1) or 1)
            discover_worker_count = min(4, nested_budget) if nested_scheduler is not None else 1
            discover_started_at = getattr(ctx, "discovery_started_at", None)
            discover_max_seconds = options.get("discover_max_seconds") or DEFAULT_DISCOVER_TIME
            discover_deadline = (
                discover_started_at + float(discover_max_seconds)
                if discover_started_at is not None and discover_max_seconds is not None
                else None
            )
            discover_sessions = [session]
            extra_sessions: list[_ChSession] = []
            try:
                for _index in range(1, discover_worker_count):
                    if discover_deadline is not None and time.monotonic() >= discover_deadline:
                        break
                    extra_session, extra_error = _open_operational_session(
                        session.protocol,
                        str(ctx.host),
                        int(ctx.port),
                        float(getattr(ctx.args, "timeout", 5.0)),
                        session.username,
                        session.password,
                        session.database,
                        **_ch_transport_kwargs(tls_config, proxy),
                    )
                    if extra_session is None:
                        if getattr(ctx, "debug_emit", None) is not None:
                            ctx.debug_emit(
                                f"{ctx.host}:{ctx.port} clickhouse discover worker unavailable: "
                                f"{extra_error or 'connection failed'}"
                            )
                        continue
                    extra_sessions.append(extra_session)
                    discover_sessions.append(extra_session)
                if getattr(ctx, "debug_emit", None) is not None:
                    ctx.debug_emit(f"{ctx.host}:{ctx.port} clickhouse discover workers={len(discover_sessions)}")
                discovery_checkpoint: DiscoveryCheckpoint | None = None
                publisher = getattr(ctx, "publish_completed_frontier", None)
                opener = getattr(ctx, "open_completed_data_checkpoint", None)
                if callable(publisher) and callable(opener):
                    proof = actor_proof(ctx, payload, session, tls_config, proxy)
                    for field_name in ("read_capability", "execute_capability", "admin_capability", "database_count"):
                        proof[field_name] = action_result.get(field_name)
                    if not publisher(proof):
                        from ...scheduler import NestedSchedulerCancelled

                        raise NestedSchedulerCancelled("ClickHouse cancelled before discovery checkpoint")
                    resource = opener(
                        proof,
                        lambda stopped: DiscoveryCheckpoint(
                            proof,
                            cancelled=stopped,
                            verify_actor=lambda: actor_descriptor_digest(ctx, payload, session, tls_config, proxy),
                        ),
                    )
                    if not isinstance(resource, DiscoveryCheckpoint):
                        from ...scheduler import NestedSchedulerCancelled

                        raise NestedSchedulerCancelled("ClickHouse discovery checkpoint not admitted")
                    discovery_checkpoint = resource
                live_discover_emit = getattr(ctx, "live_emit", None)
                live_ack = getattr(ctx, "live_emit_ack", None)
                disk_ack = getattr(ctx, "live_discovery_value_ack", None)
                if discovery_checkpoint is not None:
                    discovery_checkpoint.legacy_live(
                        callable(live_discover_emit) and not (callable(live_ack) and callable(disk_ack))
                    )

                def on_chunk_findings(_chunk: Any, discovered: list[dict[str, Any]]) -> None:
                    if live_discover_emit is None:
                        return
                    for item in discovered:
                        value = item.get("value")
                        if isinstance(value, DiskBackedText):
                            disk_emit = getattr(ctx, "live_discovery_value", None)
                            if not callable(disk_emit):
                                continue

                            def accepted_disk(item: dict[str, Any] = item, value: DiskBackedText = value) -> bool:
                                assert callable(disk_ack)
                                return disk_ack(
                                    "CLICKHOUSE",
                                    ctx.host,
                                    ctx.port,
                                    finding_type=item.get("type"),
                                    value=value,
                                    place=_clickhouse_discovery_place(item),
                                )

                            if discovery_checkpoint is not None and callable(disk_ack):
                                from ...secret_detection import fingerprint

                                discovery_checkpoint.emit("value:" + fingerprint(value), accepted_disk)
                            else:
                                disk_emit(
                                    "CLICKHOUSE",
                                    ctx.host,
                                    ctx.port,
                                    finding_type=item.get("type"),
                                    value=value,
                                    place=_clickhouse_discovery_place(item),
                                )
                        elif isinstance(value, str):
                            line = _format_discover_finding_line({"host": ctx.host, "port": ctx.port}, item)
                            if discovery_checkpoint is not None and callable(live_ack):
                                from ...secret_detection import fingerprint

                                def accepted_line(line: str = line) -> bool:
                                    assert callable(live_ack)
                                    return live_ack([line])

                                discovery_checkpoint.emit("value:" + fingerprint(value), accepted_line)
                            else:
                                live_discover_emit([line])

                discover_report = run_discovery(
                    session,
                    host=str(ctx.host),
                    port=int(ctx.port),
                    config=DiscoverConfig(
                        checkpoint=checkpoint,
                        resume=bool(options.get("discover_resume")),
                        chunk_rows=int(options.get("discover_chunk_rows") or 1000),
                        max_query_time=float(options.get("discover_max_query_time") or 10.0),
                        max_query_rows=int(options.get("discover_max_query_rows") or 100000),
                        max_query_bytes=int(options.get("discover_max_query_bytes") or 0),
                        max_memory=(
                            int(options["discover_max_memory"])
                            if options.get("discover_max_memory") is not None
                            else None
                        ),
                        max_threads=int(options.get("discover_max_threads") or 1),
                        exclusions=tuple(options.get("discover_exclusions") or ()),
                        detectors=tuple(options.get("discover_detectors") or ()),
                        redact=bool(options.get("discover_redact", False)),
                        max_seconds=discover_max_seconds,
                        max_total_bytes=options.get("discover_max_total_bytes"),
                    ),
                    query_rows=lambda query: _query_rows(
                        session,
                        query,
                        discovery=True,
                        max_execution_time=max(
                            0.001,
                            min(
                                float(options.get("discover_max_query_time") or 10.0),
                                discover_deadline - time.monotonic()
                                if discover_deadline is not None
                                else float(options.get("discover_max_query_time") or 10.0),
                            ),
                        ),
                    ),
                    sessions=tuple(discover_sessions),
                    nested_scheduler=nested_scheduler,
                    scheduler_key=("clickhouse-discover", ctx.host, ctx.port),
                    on_chunk_findings=on_chunk_findings if live_discover_emit is not None else None,
                    started_at=discover_started_at,
                    completed_checkpoint=discovery_checkpoint,
                    on_configuration_findings=(
                        (lambda rows: on_chunk_findings(None, rows)) if live_discover_emit is not None else None
                    ),
                )
            except (OSError, ValueError) as exc:
                discover_report = {
                    "status": "error",
                    "checkpoint": str(checkpoint) if checkpoint is not None else None,
                    "coverage_percent": 0.0,
                    "findings": [],
                    "finding_count": 0,
                    "occurrence_count": 0,
                    "tables_scanned": 0,
                    "scan_errors": [{"kind": "discovery_error", "error": str(exc)}],
                }
            finally:
                for extra_session in extra_sessions:
                    _close_client(extra_session.protocol, extra_session.client)
            state.discovery_report = discover_report
        if bool(options.get("discover")):
            discover_status = str((discover_report or {}).get("status") or "error")
            action_result["action_statuses"]["discover"] = "ok" if discover_status == "complete" else "partial"
            if discover_status != "complete":
                action_result["partial_reasons"].append(f"discover: {discover_status}")
                action_result["partial"] = True
                action_result["requested_operation_failure"] = True
    finally:
        _close_client(session.protocol, session.client)

    database_names = action_result["database_names"]
    table_names = action_result["table_names"]
    errors = [
        str(value).strip()
        for value in (
            action_result["capability_error"],
            action_result["execute_error"],
            action_result["sql_error"],
            database_warning,
        )
        if str(value or "").strip()
    ]
    combined_partial_reasons: list[str] = (
        [f"database fallback: {desired_database} -> {session.database}"] if session.database != desired_database else []
    ) + list(action_result["partial_reasons"])
    payload_update: dict[str, Any] = {
        "protocol": session.protocol,
        "requested_database": desired_database,
        "effective_database": session.database,
        "database_fallback": session.database != desired_database,
        "partial": bool(session.database != desired_database),
        "partial_reasons": list(dict.fromkeys(combined_partial_reasons)),
        "action_statuses": action_result["action_statuses"],
        "requested_operation_failure": bool(action_result["requested_operation_failure"]),
        "database_names": database_names,
        "database_count": action_result["database_count"],
        "table_names": table_names,
        "table_access": action_result["table_access"],
        "table_targets": action_result["table_targets"],
        "table_columns_info": action_result["table_columns_info"],
        "table_dumps": action_result["table_dumps"],
        "sql_attempted": action_result["sql_attempted"],
        "sql_ok": action_result["sql_ok"],
        "sql_output": action_result["sql_output"],
        "sql_error": action_result["sql_error"],
        "execute_attempted": action_result["execute_attempted"],
        "execute_ok": action_result["execute_ok"],
        "execute_output": action_result["execute_output"],
        "execute_error": action_result["execute_error"],
        **{
            key: action_result[key]
            for key in (
                "execute_exit_code",
                "execute_truncated",
                "execute_stdout_base64",
                "execute_stderr_base64",
            )
            if key in action_result
        },
        "read_capability": action_result["read_capability"],
        "execute_capability": action_result["execute_capability"],
        "admin_capability": action_result["admin_capability"],
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "error": "; ".join(dict.fromkeys(errors)) if errors else None,
        "discover_requested": bool(options.get("discover")),
        "discover_report": discover_report,
        "_discover_findings_streamed": bool(options.get("discover") and getattr(ctx, "live_emit", None)),
        "_clickhouse_disk_live_emitted": bool(
            options.get("discover") and getattr(ctx, "live_emit", None) and getattr(ctx, "live_discovery_value", None)
        ),
    }
    payload.update(payload_update)
    for attempt in payload.get("credential_attempts") or []:
        if (
            attempt.get("ok")
            and attempt.get("username") == (ctx.credential.username or "default")
            and attempt.get("password") == (ctx.credential.password or "")
            and attempt.get("source") == ctx.credential.source
        ):
            evidence = attempt.setdefault("credential_capabilities", {})
            evidence.update(
                {
                    key: payload_update[key]
                    for key in ("read_capability", "execute_capability", "admin_capability", "database_count")
                    if key in payload_update and payload_update[key] is not None
                }
            )
            payload["credential_capabilities"] = evidence
            if payload_update.get("execute_capability") is not None:
                evidence["execute_capability_reason"] = "active capability probe complete"
    payload["partial"] = bool(payload["partial_reasons"])
    return _normalize_clickhouse_record_schema(payload)


def _audit_clickhouse_host_on_protocol_legacy(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str | None,
    password: str | None,
    defcreds: bool,
    database: str,
    protocol: str,
    show_databases: bool,
    show_tables: bool,
    show_columns: bool,
    table_targets: list[str],
    table_columns: list[str],
    dump_table_rows: bool,
    execute_command: str | None,
    sql_command: str | None,
    dump_row_limit: int | None = None,
    credential_candidates: list[dict[str, Any]] | None = None,
    tls_config: _ChTlsConfig | None = None,
    proxy: Any | None = None,
) -> dict[str, Any]:
    attempts = max(1, retries + 1)
    candidates = _normalize_credential_candidates(
        username,
        password,
        defcreds,
        credential_candidates,
    )
    if credential_candidates is None:
        provided_username = username
        provided_password = password
        provided_credentials = password is not None
        defaults_enabled = bool(defcreds)
    else:
        provided_candidates = [candidate for candidate in candidates if candidate[2] != "default"]
        provided_username = provided_candidates[0][0] if provided_candidates else None
        provided_password = provided_candidates[0][1] if provided_candidates else None
        provided_credentials = bool(provided_candidates)
        defaults_enabled = any(source == "default" for _user, _secret, source in candidates)
    provided_credentials_ok: bool | None = None

    last_error: str | None = None
    last_error_kind: str | None = None

    for attempt in range(attempts):
        started = time.monotonic()
        auth_required: bool | None = None
        anonymous_ok = False
        anonymous_limited = False
        auth_attempts: list[dict[str, Any]] = []
        attempted_credentials = 0
        effective_username: str | None = None
        effective_password: str | None = None
        credentials_source: str | None = None
        default_credentials = False
        selected_credential_session: _ChSession | None = None
        selected_credential_limited = False
        service_confirmed_without_session = False

        anon_session, anon_error = _connect_and_probe(
            protocol,
            host,
            port,
            timeout,
            "default",
            "",
            database="default",
            **_ch_transport_kwargs(tls_config, proxy),
        )
        if anon_session is not None:
            anonymous_ok = True
            anonymous_limited = _error_code(anon_error) == _CLICKHOUSE_ACCESS_DENIED_CODE
            auth_required = False
            last_error = None
            last_error_kind = None
        else:
            last_error = anon_error or last_error
            error_info = _probe_error_info(anon_error)
            last_error_kind = error_info.kind
            if error_info.auth_required is True:
                auth_required = True
            elif error_info.confirms_service:
                auth_required = error_info.auth_required
                service_confirmed_without_session = True
            else:
                if not error_info.retryable or attempt >= attempts - 1:
                    break
                time.sleep(_retry_delay(attempt))
                continue

        for cand_user, cand_pass, source in candidates:
            attempted_credentials += 1
            cred_session, cred_error = _connect_and_probe(
                protocol,
                host,
                port,
                timeout,
                cand_user,
                cand_pass,
                database="default",
                **_ch_transport_kwargs(tls_config, proxy),
            )
            ok = cred_session is not None
            auth_attempts.append(
                {
                    "username": cand_user,
                    "password": cand_pass,
                    "source": source,
                    "ok": True if ok else False if _is_auth_error(cred_error) else None,
                    "error": str(cred_error or ""),
                    "credential_capabilities": _credential_capabilities(cred_session)
                    if cred_session is not None
                    else {},
                }
            )
            if ok and effective_username is None:
                effective_username = cand_user
                effective_password = cand_pass
                credentials_source = source
                selected_credential_session = cred_session
                selected_credential_limited = _error_code(cred_error) == _CLICKHOUSE_ACCESS_DENIED_CODE
            if ok and source == "default":
                default_credentials = True
            if source != "default" and ok:
                provided_credentials_ok = True
            elif source != "default":
                credential_error = _probe_error_info(cred_error)
                if credential_error.auth_required is True or credential_error.code in _CLICKHOUSE_AUTH_ERROR_CODES:
                    provided_credentials_ok = False
            if cred_session is not None and cred_session is not selected_credential_session:
                _close_client(protocol, cred_session.client)
            if ok and not defaults_enabled:
                break

        operation_session = selected_credential_session
        operation_session_error: str | None = None

        if operation_session is not None and database != "default":
            _close_client(protocol, operation_session.client)
            operation_session, operation_session_error = _open_operational_session(
                protocol,
                host,
                port,
                timeout,
                effective_username or "default",
                effective_password or "",
                database,
                **_ch_transport_kwargs(tls_config, proxy),
            )

        if operation_session is None and anonymous_ok and effective_username is None:
            if database == "default":
                operation_session = anon_session
            else:
                if anon_session is not None:
                    _close_client(protocol, anon_session.client)
                    anon_session = None
                operation_session, operation_session_error = _open_operational_session(
                    protocol,
                    host,
                    port,
                    timeout,
                    "default",
                    "",
                    database,
                    **_ch_transport_kwargs(tls_config, proxy),
                )
        elif anon_session is not None:
            _close_client(protocol, anon_session.client)
            anon_session = None

        action_result: dict[str, Any] = {
            "database_names": None,
            "database_count": None,
            "table_names": None,
            "table_targets": list(table_targets),
            "table_columns_info": [],
            "table_dumps": [],
            "sql_attempted": False,
            "sql_ok": None,
            "sql_output": None,
            "sql_error": None,
            "execute_attempted": False,
            "execute_ok": None,
            "execute_output": None,
            "execute_error": None,
            "read_capability": None,
            "execute_capability": None,
            "admin_capability": None,
            "capability_error": None,
            "table_access": [],
            "action_statuses": {
                "databases": "not_requested",
                "tables": "not_requested",
                "columns": "not_requested",
                "dump": "not_requested",
                "sql": "not_requested",
                "execute": "not_requested",
            },
            "partial_reasons": [],
            "partial": False,
            "requested_operation_failure": False,
        }
        if operation_session is not None:
            action_result = _normalize_action_result(
                _run_clickhouse_actions_on_session(
                    operation_session,
                    database=operation_session.database,
                    show_databases=show_databases,
                    show_tables=show_tables,
                    show_columns=show_columns,
                    table_targets=list(table_targets),
                    table_columns=list(table_columns),
                    dump_table_rows=dump_table_rows,
                    dump_row_limit=dump_row_limit,
                    execute_command=execute_command,
                    sql_command=sql_command,
                    limited_session=selected_credential_limited or (anonymous_limited and effective_username is None),
                )
            )
            _close_client(protocol, operation_session.client)

        for credential_attempt in auth_attempts:
            if (
                credential_attempt.get("ok")
                and credential_attempt.get("username") == effective_username
                and credential_attempt.get("password") == effective_password
                and credential_attempt.get("source") == credentials_source
            ):
                credential_attempt["credential_capabilities"].update(
                    {
                        key: action_result[key]
                        for key in ("read_capability", "execute_capability", "admin_capability", "database_count")
                        if action_result[key] is not None
                    }
                )
                if action_result.get("execute_capability") is not None:
                    credential_attempt["credential_capabilities"]["execute_capability_reason"] = (
                        "active capability probe complete"
                    )

        if effective_username is not None:
            status = "weak_default_creds" if credentials_source == "default" else "valid_credentials"
        elif anonymous_limited:
            status = "anonymous_limited"
        elif auth_required is False and attempted_credentials > 0 and (provided_credentials or defaults_enabled):
            status = "invalid_credentials_anonymous"
        elif auth_required is False:
            status = "open_no_auth"
        elif auth_required is True:
            status = "auth_required"
        elif service_confirmed_without_session:
            status = "detected"
        else:
            status = "fail"

        errors: list[str] = []
        for err in (
            last_error,
            action_result["capability_error"],
            operation_session_error,
            action_result["execute_error"],
            action_result["sql_error"],
        ):
            if not err:
                continue
            clean = str(err).strip()
            if clean and clean not in errors:
                errors.append(clean)

        return {
            "timestamp": utc_now_iso(),
            "host": host,
            "port": port,
            "protocol": protocol,
            "is_clickhouse": status != "fail",
            "status": status,
            "auth_required": auth_required,
            "auth_status": (
                "limited"
                if selected_credential_limited or anonymous_limited
                else "valid"
                if effective_username is not None
                else "error"
                if any(_probe_error_info(item.get("error")).retryable for item in auth_attempts)
                else "anonymous_open"
                if auth_required is False
                else "rejected"
                if auth_required is True and attempted_credentials
                else "not_requested"
            ),
            "database": database,
            "requested_database": database,
            "effective_database": operation_session.database if operation_session is not None else None,
            "database_fallback": bool(operation_session is not None and operation_session.database != database),
            "partial": bool(operation_session is not None and operation_session.database != database)
            or bool(action_result["partial"]),
            "partial_reasons": list(action_result["partial_reasons"]),
            "action_statuses": action_result["action_statuses"],
            "requested_operation_failure": bool(action_result["requested_operation_failure"])
            or any(_probe_error_info(item.get("error")).retryable for item in auth_attempts),
            "provided_credentials": provided_credentials,
            "provided_username": provided_username,
            "provided_password": provided_password,
            "provided_credentials_ok": provided_credentials_ok,
            "defcreds_enabled": defaults_enabled,
            "default_credentials": default_credentials,
            "attempted_credentials": attempted_credentials,
            "credentials_source": credentials_source,
            "effective_username": effective_username,
            "effective_password": effective_password,
            "auth_attempts": auth_attempts,
            "show_databases": show_databases,
            "database_names": action_result["database_names"],
            "database_count": action_result["database_count"],
            "show_tables": show_tables,
            "table_names": action_result["table_names"],
            "table_access": action_result["table_access"],
            "show_columns": show_columns,
            "table_targets": action_result["table_targets"],
            "table_columns": list(table_columns),
            "table_columns_info": action_result["table_columns_info"],
            "table_dump_enabled": dump_table_rows,
            "table_dump_limit": dump_row_limit,
            "table_dumps": action_result["table_dumps"],
            "execute_command": execute_command,
            "execute_attempted": action_result["execute_attempted"],
            "execute_ok": action_result["execute_ok"],
            "execute_output": action_result["execute_output"],
            "execute_error": action_result["execute_error"],
            **{
                key: action_result[key]
                for key in (
                    "execute_exit_code",
                    "execute_truncated",
                    "execute_stdout_base64",
                    "execute_stderr_base64",
                )
                if key in action_result
            },
            "sql_command": sql_command,
            "sql_attempted": action_result["sql_attempted"],
            "sql_ok": action_result["sql_ok"],
            "sql_output": action_result["sql_output"],
            "sql_error": action_result["sql_error"],
            "read_capability": action_result["read_capability"],
            "execute_capability": action_result["execute_capability"],
            "admin_capability": action_result["admin_capability"],
            "detection_error_kind": last_error_kind,
            "operational_failure": False,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "error": "; ".join(errors) if errors else None,
        }

    operational_failure = last_error_kind == "transport"
    return {
        "timestamp": utc_now_iso(),
        "host": host,
        "port": port,
        "protocol": protocol,
        "is_clickhouse": False,
        "status": "fail" if operational_failure else "not_clickhouse",
        "auth_required": None,
        "database": database,
        "provided_credentials": provided_credentials,
        "provided_username": provided_username,
        "provided_password": provided_password,
        "provided_credentials_ok": provided_credentials_ok,
        "defcreds_enabled": defaults_enabled,
        "default_credentials": None,
        "attempted_credentials": 0,
        "credentials_source": None,
        "effective_username": None,
        "effective_password": None,
        "auth_attempts": [],
        "show_databases": show_databases,
        "database_names": None,
        "database_count": None,
        "show_tables": show_tables,
        "table_names": None,
        "show_columns": show_columns,
        "table_targets": list(table_targets),
        "table_columns": list(table_columns),
        "table_columns_info": [],
        "table_dump_enabled": dump_table_rows,
        "table_dump_limit": dump_row_limit,
        "table_dumps": [],
        "execute_command": execute_command,
        "execute_attempted": False,
        "execute_ok": None,
        "execute_output": None,
        "execute_error": None,
        "sql_command": sql_command,
        "sql_attempted": False,
        "sql_ok": None,
        "sql_output": None,
        "sql_error": None,
        "read_capability": None,
        "execute_capability": None,
        "admin_capability": None,
        "detection_error_kind": last_error_kind,
        "operational_failure": operational_failure,
        "elapsed_ms": None,
        "error": last_error or "connection failed",
    }


def _normalize_clickhouse_record_schema(record: Mapping[str, Any]) -> dict[str, Any]:
    payload = dict(record)
    legacy_attempts = payload.pop("auth_attempts", None)
    legacy_count = payload.pop("attempted_credentials", None)
    attempts = payload.get("credential_attempts")
    if not isinstance(attempts, list):
        attempts = legacy_attempts if isinstance(legacy_attempts, list) else []
    payload["credential_attempts"] = attempts
    payload["credential_attempt_count"] = len(attempts) if attempts else int(legacy_count or 0)

    status = str(payload.get("status") or "")
    payload.setdefault(
        "auth_status",
        "anonymous_open"
        if status in {"open_no_auth", "invalid_credentials_anonymous"}
        else "limited"
        if status == "anonymous_limited"
        else "valid"
        if status in {"valid_credentials", "weak_default_creds"}
        else "rejected"
        if status == "auth_required" and payload["credential_attempt_count"]
        else "not_requested",
    )
    payload.setdefault("table_access", [])
    payload.setdefault("partial_reasons", [])
    payload.setdefault(
        "action_statuses",
        {
            "databases": "not_requested",
            "tables": "not_requested",
            "columns": "not_requested",
            "dump": "not_requested",
            "sql": "not_requested",
            "execute": "not_requested",
            "discover": "not_requested",
        },
    )
    payload.setdefault("requested_operation_failure", False)
    if bool(payload.get("is_clickhouse")) and status == "fail":
        payload["status"] = "detected"
    return payload


def _audit_clickhouse_host_on_protocol(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Compatibility adapter over the normalized ClickHouse target record."""

    return _normalize_clickhouse_record_schema(_audit_clickhouse_host_on_protocol_legacy(*args, **kwargs))


def _audit_clickhouse_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str | None,
    password: str | None,
    defcreds: bool,
    database: str,
    protocol: str,
    show_databases: bool,
    show_tables: bool,
    show_columns: bool,
    table_targets: list[str],
    table_columns: list[str],
    dump_table_rows: bool,
    execute_command: str | None,
    sql_command: str | None,
    dump_row_limit: int | None = None,
    credential_candidates: list[dict[str, Any]] | None = None,
    tls_config: _ChTlsConfig | None = None,
    proxy: Any | None = None,
) -> dict[str, Any]:
    normalized_protocol = str(protocol or "native").strip().lower()
    sequence = _protocol_attempt_order(normalized_protocol, port)
    last_record: dict[str, Any] | None = None
    for protocol_index, proto in enumerate(sequence):
        if (
            protocol_index > 0
            and last_record is not None
            and str(last_record.get("detection_error_kind") or "") != "protocol_mismatch"
        ):
            break
        optional_kwargs: dict[str, Any] = {"dump_row_limit": dump_row_limit}
        if credential_candidates is not None:
            optional_kwargs["credential_candidates"] = credential_candidates
        if tls_config is not None:
            optional_kwargs["tls_config"] = tls_config
        if proxy is not None:
            optional_kwargs["proxy"] = proxy
        while True:
            try:
                record = _audit_clickhouse_host_on_protocol(
                    host,
                    port,
                    timeout,
                    retries,
                    username,
                    password,
                    defcreds,
                    database,
                    proto,
                    show_databases,
                    show_tables,
                    show_columns,
                    list(table_targets),
                    list(table_columns),
                    dump_table_rows,
                    execute_command,
                    sql_command,
                    **optional_kwargs,
                )
                break
            except TypeError as exc:
                unsupported = next((key for key in optional_kwargs if key in str(exc)), None)
                if unsupported is None:
                    raise
                optional_kwargs.pop(unsupported)
        last_record = record
        if bool(record.get("is_clickhouse")) and str(record.get("status") or "") != "fail":
            return record
    if last_record is not None:
        return last_record

    return {
        "timestamp": utc_now_iso(),
        "host": host,
        "port": port,
        "protocol": protocol,
        "is_clickhouse": False,
        "status": "fail",
        "auth_required": None,
        "database": database,
        "provided_credentials": password is not None,
        "provided_username": username,
        "provided_password": password,
        "provided_credentials_ok": None,
        "defcreds_enabled": defcreds,
        "default_credentials": None,
        "attempted_credentials": 0,
        "credentials_source": None,
        "effective_username": None,
        "effective_password": None,
        "auth_attempts": [],
        "show_databases": show_databases,
        "database_names": None,
        "database_count": None,
        "show_tables": show_tables,
        "table_names": None,
        "show_columns": show_columns,
        "table_targets": list(table_targets),
        "table_columns": list(table_columns),
        "table_columns_info": [],
        "table_dump_enabled": dump_table_rows,
        "table_dump_limit": dump_row_limit,
        "table_dumps": [],
        "execute_command": execute_command,
        "execute_attempted": False,
        "execute_ok": None,
        "execute_output": None,
        "execute_error": None,
        "sql_command": sql_command,
        "sql_attempted": False,
        "sql_ok": None,
        "sql_output": None,
        "sql_error": None,
        "read_capability": None,
        "execute_capability": None,
        "admin_capability": None,
        "elapsed_ms": None,
        "error": "connection failed",
    }


def _nxc_prefix(record: dict[str, Any]) -> str:
    host = _clip(str(record.get("host") or "-"), 64)
    port = str(record.get("port") or "-")
    return f"{'CLICKHOUSE':<10}\t{host}\t{port}\t"


def _caps_suffix(record: dict[str, Any]) -> str:
    read_text = _bool_text(record.get("read_capability"))
    execute_text = _bool_text(record.get("execute_capability"))
    admin_text = _bool_text(record.get("admin_capability"))
    db_count = record.get("database_count")
    if type(db_count) is not int or db_count < 0:
        db_count = None
        db_names = record.get("database_names")
        actions = record.get("action_statuses")
        database_status = actions.get("databases") if isinstance(actions, dict) else None
        if (
            database_status in {None, "ok"}
            and not record.get("partial")
            and isinstance(db_names, list)
            and all(isinstance(name, str) and name for name in db_names)
        ):
            db_count = len(db_names)
    db_count_text = format_count_value(db_count)
    return f"(read:{read_text}) (rce:{execute_text}) (admin:{admin_text}) (DBs:{db_count_text})"


def _format_detect_record(record: dict[str, Any], output_format: str) -> str:
    auth_required_value = record.get("auth_required")
    auth_required_text = (
        "True" if auth_required_value is True else "False" if auth_required_value is False else "unknown"
    )
    if output_format == "json":
        return json.dumps(
            {
                "timestamp": record.get("timestamp"),
                "type": "detect",
                "host": record.get("host"),
                "port": record.get("port"),
                "service": "clickhouse",
                "protocol": record.get("protocol"),
                "detected": bool(record.get("is_clickhouse")),
                "auth_required": auth_required_value,
            },
            ensure_ascii=False,
        )
    if str(record.get("auth_status") or "") == "limited":
        return f"{_nxc_prefix(record)} [*] ClickHouse Database (access:limited)"
    return f"{_nxc_prefix(record)} [*] ClickHouse Database (auth required:{auth_required_text})"


def _format_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        payload = dict(record)
        payload.pop("provided_password", None)
        payload.pop("effective_password", None)
        payload.pop("auth_attempts", None)
        payload.pop("attempted_credentials", None)
        return json.dumps(payload, ensure_ascii=False)

    status = str(record.get("status") or "fail")
    prefix = _nxc_prefix(record)
    err = _clip(str(record.get("error") or "-"), 92)

    if status == "open_no_auth":
        return ""

    if status == "detected":
        return ""

    if status == "not_clickhouse":
        return f"{prefix} [-] not a ClickHouse service"

    if status == "weak_default_creds":
        attempts = record.get("credential_attempts", record.get("auth_attempts"))
        if isinstance(attempts, list) and any(
            isinstance(attempt, dict) and bool(attempt.get("ok")) for attempt in attempts
        ):
            return ""
        user = str(record.get("effective_username") or "default")
        password_text = _password_text(record.get("effective_password"))
        return f"{prefix} [+] {user}:{password_text} {_caps_suffix(record)}"

    if status == "valid_credentials":
        attempts = record.get("credential_attempts", record.get("auth_attempts"))
        if isinstance(attempts, list) and any(
            isinstance(attempt, dict) and bool(attempt.get("ok")) for attempt in attempts
        ):
            return ""
        user = str(record.get("effective_username") or "default")
        password_text = _password_text(record.get("effective_password"))
        return f"{prefix} [+] {user}:{password_text} {_caps_suffix(record)}"

    if status == "invalid_credentials_anonymous":
        attempts = record.get("credential_attempts", record.get("auth_attempts"))
        if isinstance(attempts, list) and attempts:
            return ""
        return f"{prefix} [-] credentials invalid (anonymous access) {_caps_suffix(record)}"

    if status == "auth_required":
        attempts = record.get("credential_attempts", record.get("auth_attempts"))
        if isinstance(attempts, list) and attempts:
            return ""
        if int(record.get("credential_attempt_count", record.get("attempted_credentials", 0)) or 0) > 0:
            return f"{prefix} [-] authentication required (credentials invalid)"
        return ""

    fail_line = f"{prefix} [!] connection failed"
    if err != "-":
        return f"{fail_line} err={err}"
    return fail_line


def _format_auth_attempt_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if output_format != "txt":
        return []

    attempts_raw = record.get("credential_attempts", record.get("auth_attempts"))
    if not isinstance(attempts_raw, list) or not attempts_raw:
        return []

    attempts = [item for item in attempts_raw if isinstance(item, dict)]
    if not attempts:
        return []

    prefix = _nxc_prefix(record)
    lines: list[str] = []
    effective_username = record.get("effective_username")
    effective_password = record.get("effective_password")
    credentials_source = str(record.get("credentials_source") or "")
    for attempt in attempts:
        user = str(attempt.get("username") or "default")
        raw_password = attempt.get("password")
        password = _password_text("" if raw_password is None else raw_password)
        if attempt.get("ok") is True:
            selected = (
                effective_username is not None
                and user == str(effective_username)
                and attempt.get("password") == effective_password
                and (
                    not attempt.get("source")
                    or not credentials_source
                    or str(attempt.get("source")) == credentials_source
                )
            )
            suffix = f" {_caps_suffix(attempt_capabilities(record, attempt, selected=selected))}"
            lines.append(f"{prefix} [+] {user}:{password}{suffix}")
        elif attempt.get("ok") is False:
            lines.append(f"{prefix} [-] {user}:{password}")
        else:
            lines.append(f"{prefix} [*] {user}:{password} (unverified:credential check unavailable)")
    return lines


def _format_database_fallback_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if output_format != "txt" or not bool(record.get("database_fallback")):
        return []
    requested = str(record.get("requested_database") or record.get("database") or "-")
    effective = str(record.get("effective_database") or "-")
    return [
        f"{_nxc_prefix(record)} [!] requested database={requested} unavailable; "
        f"actions used database={effective} (partial result)"
    ]


def _format_databases_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if not bool(record.get("show_databases")):
        return []

    database_names = record.get("database_names")
    if not isinstance(database_names, list) or not database_names:
        return []
    raw_limit = record.get("show_databases_limit")
    limit = raw_limit if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) else None
    database_meta = limit_metadata(database_names, limit)
    displayed_database_names = limit_sequence(database_names, limit)

    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "databases_dump",
                    "service": "clickhouse",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "database_count": len(database_names),
                    "databases": [str(item) for item in displayed_database_names],
                    "databases_shown": database_meta["shown"],
                    "databases_limit": database_meta["limit"],
                    "databases_truncated": database_meta["truncated"],
                },
                ensure_ascii=False,
            )
        ]

    prefix = _nxc_prefix(record)
    if limit is not None and len(database_names) > len(displayed_database_names):
        lines = [f"{prefix} [*] Dump Databases (showing:{len(displayed_database_names)} of {len(database_names)})"]
    else:
        lines = [f"{prefix} [*] Dump Databases"]
    for name in displayed_database_names:
        lines.append(f"{prefix} {str(name)}")
    return lines


def _format_tables_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if not bool(record.get("show_tables")):
        return []

    table_names = record.get("table_names")
    if not isinstance(table_names, list) or not table_names:
        return []
    raw_limit = record.get("show_tables_limit")
    limit = raw_limit if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) else None
    table_meta = limit_metadata(table_names, limit)
    displayed_table_names = limit_sequence(table_names, limit)

    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "tables_dump",
                    "service": "clickhouse",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "table_count": len(table_names),
                    "tables": [str(item) for item in displayed_table_names],
                    "tables_shown": table_meta["shown"],
                    "tables_limit": table_meta["limit"],
                    "tables_truncated": table_meta["truncated"],
                },
                ensure_ascii=False,
            )
        ]

    prefix = _nxc_prefix(record)
    if limit is not None and len(table_names) > len(displayed_table_names):
        lines = [f"{prefix} [*] Dump Tables (showing:{len(displayed_table_names)} of {len(table_names)})"]
    else:
        lines = [f"{prefix} [*] Dump Tables"]
    for name in displayed_table_names:
        lines.append(f"{prefix} {str(name)}")
    return lines


def _format_table_columns_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    table_columns_info = record.get("table_columns_info")
    if not isinstance(table_columns_info, list) or not table_columns_info:
        return []
    raw_limit = record.get("show_columns_limit")
    limit = raw_limit if isinstance(raw_limit, int) and not isinstance(raw_limit, bool) else None

    if output_format == "json":
        lines: list[str] = []
        for item in table_columns_info:
            if not isinstance(item, dict):
                continue
            columns = item.get("columns")
            column_names = [str(column) for column in columns] if isinstance(columns, list) else []
            column_meta = limit_metadata(column_names, limit)
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "table_columns",
                        "service": "clickhouse",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "table": str(item.get("table") or ""),
                        "columns": limit_sequence(column_names, limit),
                        "columns_shown": column_meta["shown"],
                        "columns_limit": column_meta["limit"],
                        "columns_truncated": column_meta["truncated"],
                        "error": str(item.get("error")) if item.get("error") else None,
                    },
                    ensure_ascii=False,
                )
            )
        return lines

    prefix = _nxc_prefix(record)
    lines = []
    for item in table_columns_info:
        if not isinstance(item, dict):
            continue
        table_name = str(item.get("table") or "").strip() or "<unknown>"
        lines.append(f"{prefix} [*] Table Columns {table_name}")
        item_error = item.get("error")
        if item_error:
            lines.append(f"{prefix} <error:{_clip(str(item_error), 160)}>")
            continue
        columns = item.get("columns")
        if isinstance(columns, list) and columns:
            column_names = [str(column) for column in columns]
            displayed_columns = limit_sequence(column_names, limit)
            if limit is not None and len(column_names) > len(displayed_columns):
                lines[-1] = (
                    f"{prefix} [*] Table Columns {table_name} (showing:{len(displayed_columns)} of {len(column_names)})"
                )
            for column in displayed_columns:
                lines.append(f"{prefix} {str(column)}")
        else:
            lines.append(f"{prefix} <no columns>")
    return lines


def _format_table_dump_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if not bool(record.get("table_dump_enabled")):
        return []

    table_dumps = record.get("table_dumps")
    if not isinstance(table_dumps, list) or not table_dumps:
        return []

    selected_columns = record.get("table_columns")
    selected_columns_text = (
        ",".join(str(item) for item in selected_columns)
        if isinstance(selected_columns, list) and selected_columns
        else ""
    )

    if output_format == "json":
        lines: list[str] = []
        for item in table_dumps:
            if not isinstance(item, dict):
                continue
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "table_dump",
                        "service": "clickhouse",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "table": str(item.get("table") or ""),
                        "columns": [str(col) for col in item.get("columns") or selected_columns or []],
                        "rows": [str(row) for row in item.get("rows") or []],
                        "error": str(item.get("error")) if item.get("error") else None,
                    },
                    ensure_ascii=False,
                )
            )
        return lines

    prefix = _nxc_prefix(record)
    lines = []
    for item in table_dumps:
        if not isinstance(item, dict):
            continue
        table_name = str(item.get("table") or "").strip() or "<unknown>"
        item_columns = [str(col) for col in item.get("columns") or []]
        header_columns = item_columns or [str(col) for col in selected_columns or []]
        if selected_columns_text:
            lines.append(f"{prefix} [*] Dump Table {table_name} (columns:{selected_columns_text})")
        elif item_columns:
            lines.append(f"{prefix} [*] Dump Table {table_name} (columns:auto)")
        else:
            lines.append(f"{prefix} [*] Dump Table {table_name}")
        if header_columns:
            lines.append(f"{prefix} [{', '.join(header_columns)}]")
        item_error = item.get("error")
        if item_error:
            lines.append(f"{prefix} <error:{_clip(str(item_error), 160)}>")
            continue
        rows = item.get("rows")
        if isinstance(rows, list) and rows:
            for row in rows:
                lines.append(f"{prefix} {str(row)}")
        else:
            lines.append(f"{prefix} <no rows>")
    return lines


def _format_execute_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    execute_command = record.get("execute_command")
    if not execute_command:
        return []
    if not bool(record.get("execute_attempted")):
        return []

    execute_ok = record.get("execute_ok")
    execute_output = record.get("execute_output")
    execute_error = record.get("execute_error")

    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "execute_dump",
                    "service": "clickhouse",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "command": str(execute_command),
                    "ok": execute_ok,
                    "output": [str(item) for item in execute_output] if isinstance(execute_output, list) else [],
                    "error": str(execute_error) if execute_error else None,
                    **({"exit_code": record["execute_exit_code"]} if "execute_exit_code" in record else {}),
                    **({"stdout_base64": record["execute_stdout_base64"]} if "execute_stdout_base64" in record else {}),
                    **({"stderr_base64": record["execute_stderr_base64"]} if "execute_stderr_base64" in record else {}),
                    **({"truncated": record["execute_truncated"]} if "execute_truncated" in record else {}),
                },
                ensure_ascii=False,
            )
        ]

    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [*] Execute Command", f"{prefix} command={str(execute_command)}"]
    if isinstance(execute_output, list) and execute_output:
        for line in execute_output:
            lines.append(f"{prefix} {line}")
    elif execute_ok is True:
        lines.append(f"{prefix} <ok>")
    if execute_ok is False:
        lines.append(f"{prefix} <error:{_clip(str(execute_error or 'execute failed'), 160)}>")
    elif execute_ok is None:
        lines.append(f"{prefix} <not attempted>")
    return lines


def _format_sql_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    sql_command = record.get("sql_command")
    if not sql_command:
        return []
    if not bool(record.get("sql_attempted")):
        return []

    sql_ok = record.get("sql_ok")
    sql_output = record.get("sql_output")
    sql_error = record.get("sql_error")

    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "sql_dump",
                    "service": "clickhouse",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "query": str(sql_command),
                    "ok": sql_ok,
                    "output": [str(item) for item in sql_output] if isinstance(sql_output, list) else [],
                    "error": str(sql_error) if sql_error else None,
                },
                ensure_ascii=False,
            )
        ]

    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [*] SQL Query", f"{prefix} query={str(sql_command)}"]
    if sql_ok is True:
        if isinstance(sql_output, list) and sql_output:
            for line in sql_output:
                lines.append(f"{prefix} {line}")
        else:
            lines.append(f"{prefix} <ok>")
    elif sql_ok is False:
        lines.append(f"{prefix} <error:{_clip(str(sql_error or 'query failed'), 160)}>")
    else:
        lines.append(f"{prefix} <not attempted>")
    return lines


def _format_discover_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if not bool(record.get("discover_requested")) or output_format != "txt":
        return []
    report = record.get("discover_report")
    prefix = _nxc_prefix(record)
    if not isinstance(report, dict):
        return [f"{prefix} [!] Discover Secrets unavailable"]
    status = str(report.get("status") or "unknown")
    coverage = float(report.get("coverage_percent") or 0.0)
    lines: list[str] = []
    findings = report.get("findings")
    if isinstance(findings, list) and not record.get("_discover_findings_streamed"):
        for finding in findings:
            if not isinstance(finding, dict) or isinstance(finding.get("value"), DiskBackedText):
                continue
            lines.append(_format_discover_finding_line(record, finding))
    lines.append(
        f"{prefix} [*] Discover Secrets "
        f"(status:{status}) (coverage:{coverage:.2f}%) "
        f"(findings:{int(report.get('finding_count') or 0)}) "
        f"(occurrences:{int(report.get('occurrence_count') or 0)}) "
        f"(tables:{int(report.get('tables_scanned') or 0)})"
    )
    errors = report.get("scan_errors")
    if isinstance(errors, list) and errors:
        lines.append(f"{prefix} [!] Discover incomplete chunks:{len(errors)}; resume with --resume")
    checkpoint_path = report.get("checkpoint")
    if checkpoint_path:
        lines.append(f"{prefix} [*] Checkpoint {checkpoint_path}")
    return lines


def _clickhouse_discovery_place(finding: dict[str, Any]) -> str | DiskBackedText:
    locations = finding.get("locations")
    first_location = locations[0] if isinstance(locations, list) and locations else {}
    if not isinstance(first_location, dict):
        first_location = {}
    source_kind = first_location.get("source_kind")
    if source_kind in {"table_configuration", "dictionary_source"}:
        location = (
            str(source_kind)
            + ":"
            + str(first_location.get("database") or "?")
            + "."
            + str(first_location.get("table") or "?")
            + "/"
            + str(first_location.get("configuration_field") or "?")
        )
    else:
        location = ".".join(str(first_location.get(key) or "?") for key in ("database", "table", "column"))
    object_path = first_location.get("object_path") or "$"
    return concat_discovery_text(location, object_path if isinstance(object_path, DiskBackedText) else str(object_path))


def _format_discover_finding_line(record: dict[str, Any], finding: dict[str, Any]) -> str:
    shown_value = finding.get("value")
    if shown_value is None:
        shown_value = "<unavailable>"
    return format_discovery_finding_line(
        "CLICKHOUSE",
        record.get("host"),
        record.get("port"),
        severity=finding.get("confidence"),
        score=finding.get("score"),
        finding_type=finding.get("type"),
        value=shown_value,
        place=_clickhouse_discovery_place(finding),
    )


_DISCOVER_STATUS_RE = re.compile(r"\(status:([^)]*)\)")
_DISCOVER_COVERAGE_RE = re.compile(r"\(coverage:([0-9.]+)%\)")
_DISCOVER_FINDINGS_RE = re.compile(r"\(findings:(\d+)\)")


def _clickhouse_finding_color_spans(_marker: str, payload: str) -> list[tuple[int, int, str]]:
    """Color ClickHouse discover output.

    Findings use the shared orange payload color. Discover summaries retain
    their status/count-specific colors.
    """

    shared = discovery_color_spans(_marker, payload)
    if shared:
        return shared
    if not payload.startswith("Discover Secrets"):
        return []
    spans: list[tuple[int, int, str]] = []
    status_match = _DISCOVER_STATUS_RE.search(payload)
    if status_match:
        status_value = status_match.group(1).strip().lower()
        status_color = (
            "bright_green" if status_value == "complete" else "yellow" if status_value == "partial" else "true_red"
        )
        spans.append((status_match.start(), status_match.end(), status_color))
    coverage_match = _DISCOVER_COVERAGE_RE.search(payload)
    if coverage_match:
        try:
            coverage_value = float(coverage_match.group(1))
        except ValueError:
            coverage_value = 0.0
        coverage_color = (
            "bright_green" if coverage_value >= 100.0 else "yellow" if coverage_value >= 50.0 else "true_red"
        )
        spans.append((coverage_match.start(), coverage_match.end(), coverage_color))
    findings_match = _DISCOVER_FINDINGS_RE.search(payload)
    if findings_match:
        findings_color = "bright_green" if findings_match.group(1) == "0" else "true_red"
        spans.append((findings_match.start(), findings_match.end(), findings_color))
    return spans


def _render_colored_clickhouse_line(console: Console, line: str) -> bool:
    if render_colored_marker_line(
        console,
        line,
        tag="CLICKHOUSE",
        literals=(("(unverified:credential check unavailable)", "orange"),),
        booleans=(
            BooleanColorRule("read", unknown_color="orange"),
            BooleanColorRule("rce", unknown_color="orange"),
            BooleanColorRule("admin", unknown_color="orange"),
        ),
        counts=(
            CountColorRule("DBs", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("occurrences", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("tables", "true_red", unknown_color="orange", zero_color="bright_green"),
        ),
        extra_spans=_clickhouse_finding_color_spans,
    ):
        return True
    if line.startswith("CLICKHOUSE") and "\t" in line:
        return render_tagged_detail_line(console, line, tag="CLICKHOUSE", default_color="orange")
    return False


def _call_audit_clickhouse_host_with_stage_debug(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str | None,
    password: str | None,
    defcreds: bool,
    database: str,
    protocol: str,
    show_databases: bool,
    show_tables: bool,
    show_columns: bool,
    table_targets: list[str],
    table_columns: list[str],
    dump_table_rows: bool,
    execute_command: str | None,
    sql_command: str | None,
    show_databases_limit: int | None = None,
    show_tables_limit: int | None = None,
    show_columns_limit: int | None = None,
    *,
    port_protocols: list[tuple[int, str]] | None,
    run_deep_checks: bool,
    debug: bool,
    debug_emit: Callable[[str], None] | None,
    dump_row_limit: int | None = None,
) -> dict[str, Any]:
    started = time.monotonic()
    if port_protocols:
        record = _audit_clickhouse_host_with_port_fallback(
            host=host,
            port_protocols=list(port_protocols),
            timeout=timeout,
            retries=retries,
            username=username,
            password=password,
            defcreds=defcreds,
            database=database,
            show_databases=show_databases if run_deep_checks else False,
            show_tables=show_tables if run_deep_checks else False,
            show_columns=show_columns if run_deep_checks else False,
            table_targets=list(table_targets) if run_deep_checks else [],
            table_columns=list(table_columns) if run_deep_checks else [],
            dump_table_rows=dump_table_rows if run_deep_checks else False,
            dump_row_limit=dump_row_limit if run_deep_checks else None,
            execute_command=execute_command if run_deep_checks else None,
            sql_command=sql_command if run_deep_checks else None,
        )
    else:
        record = _audit_clickhouse_host(
            host=host,
            port=port,
            timeout=timeout,
            retries=retries,
            username=username,
            password=password,
            defcreds=defcreds,
            database=database,
            protocol=protocol,
            show_databases=show_databases if run_deep_checks else False,
            show_tables=show_tables if run_deep_checks else False,
            show_columns=show_columns if run_deep_checks else False,
            table_targets=list(table_targets) if run_deep_checks else [],
            table_columns=list(table_columns) if run_deep_checks else [],
            dump_table_rows=dump_table_rows if run_deep_checks else False,
            dump_row_limit=dump_row_limit if run_deep_checks else None,
            execute_command=execute_command if run_deep_checks else None,
            sql_command=sql_command if run_deep_checks else None,
        )

    record["show_databases_limit"] = show_databases_limit if run_deep_checks else None
    record["show_tables_limit"] = show_tables_limit if run_deep_checks else None
    record["show_columns_limit"] = show_columns_limit if run_deep_checks else None
    # Apply `--show-X N` limits to the JSON payload as well, not only at TXT render time.
    # Without this the JSON artifact carries the full list while the console shows N --
    # `-o file.json` would silently disagree with the user's specified cap.
    if run_deep_checks:
        if isinstance(show_databases_limit, int) and isinstance(record.get("database_names"), list):
            record["database_names"] = limit_sequence(record["database_names"], show_databases_limit)
        if isinstance(show_tables_limit, int) and isinstance(record.get("table_names"), list):
            record["table_names"] = limit_sequence(record["table_names"], show_tables_limit)
    result: dict[str, Any] = dict(record)
    status = str(result.get("status") or "fail")
    is_clickhouse = bool(result.get("is_clickhouse"))
    attempts = max(1, retries + 1)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    # Use the post-fallback port (port_protocols may swap to a sibling port) so debug
    # lines reflect the port that was actually probed.
    resolved_port = int(result.get("port") or port)
    telemetry = StageTelemetryBuilder(
        host=host, port=resolved_port, attempts=attempts, debug=debug, debug_emit=debug_emit
    )
    if attempts > 1 and status == "fail":
        telemetry.debug(format_retry_decision(_STAGE_DETECT_PROTOCOL, 1, attempts, _retry_delay(0), "error"))

    detect_result = "ok" if is_clickhouse else ("error" if status == "fail" else "skip")
    detect_error = str(result.get("error") or "") if detect_result == "error" else None
    telemetry.stage(_STAGE_DETECT_PROTOCOL, detect_result, detect_error, 0)

    auth_result = (
        "ok" if is_clickhouse and status in _CLICKHOUSE_DEEP_STATUSES.union({"auth_required"}) else detect_result
    )
    telemetry.stage(_STAGE_AUTH_INFERENCE, auth_result, detect_error if auth_result == "error" else None, 0)

    if run_deep_checks and status in _CLICKHOUSE_DEEP_STATUSES:
        telemetry.stage(_STAGE_ACCESS_CAPABILITIES, "ok", None, 0)
        data_result = "error" if status == "fail" and result.get("error") else "ok"
        telemetry.stage(
            _STAGE_DATA, data_result, str(result.get("error") or "") if data_result == "error" else None, elapsed_ms
        )
    else:
        telemetry.stage(_STAGE_ACCESS_CAPABILITIES, "skip", "deep checks disabled", 0)
        telemetry.stage(_STAGE_DATA, "skip", "deep checks disabled", 0)

    stage_durations_ms = {
        str(item.get("stage_name") or ""): int(item.get("duration_ms") or 0) for item in telemetry.stages
    }
    telemetry.debug(
        f"stage_timing_summary status={status} attempts=1/{attempts} "
        f"detect_ms={stage_durations_ms.get(_STAGE_DETECT_PROTOCOL, 0)} "
        f"auth_ms={stage_durations_ms.get(_STAGE_AUTH_INFERENCE, 0)} "
        f"capabilities_ms={stage_durations_ms.get(_STAGE_ACCESS_CAPABILITIES, 0)} "
        f"data_ms={stage_durations_ms.get(_STAGE_DATA, 0)} total_ms={elapsed_ms}"
    )
    result = telemetry.attach(result, status=status, total_ms=elapsed_ms)
    return result


def _merge_stage2_record(detect_record: dict[str, Any], deep_record: dict[str, Any]) -> dict[str, Any]:
    return merge_stage_records(detect_record, deep_record)


def _run_sql_query_once(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    protocol: str,
    username: str,
    password: str,
    database: str,
    query: str,
    tls_config: _ChTlsConfig | None = None,
    proxy: Any | None = None,
) -> tuple[list[str], str | None]:
    attempts = max(1, retries + 1)
    last_error: str | None = None
    for attempt in range(attempts):
        session, error = _open_operational_session(
            protocol,
            host,
            port,
            timeout,
            username,
            password,
            database,
            **_ch_transport_kwargs(tls_config, proxy),
        )
        if session is None:
            last_error = error or last_error
            if attempt >= attempts - 1:
                break
            time.sleep(_retry_delay(attempt))
            continue
        output, query_error = _run_sql_query(session, query)
        _close_client(session.protocol, session.client)
        return output, query_error
    return [], last_error or "query failed"


def _open_shell_session(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    protocol: str,
    username: str,
    password: str,
    database: str,
    tls_config: _ChTlsConfig | None = None,
    proxy: Any | None = None,
) -> tuple[_ChSession | None, str | None]:
    """Open/reconnect a shell session; command execution is deliberately separate."""

    attempts = max(1, retries + 1)
    last_error: str | None = None
    for attempt in range(attempts):
        session, error = _open_operational_session(
            protocol,
            host,
            port,
            timeout,
            username,
            password,
            database,
            **_ch_transport_kwargs(tls_config, proxy),
        )
        if session is not None:
            return session, error
        last_error = error or last_error
        if not _probe_error_info(error).retryable or attempt >= attempts - 1:
            break
        time.sleep(_retry_delay(attempt))
    return None, last_error or "connection failed"


def _run_execute_command_once(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    protocol: str,
    username: str,
    password: str,
    database: str,
    command: str,
    tls_config: _ChTlsConfig | None = None,
    proxy: Any | None = None,
) -> tuple[list[str], str | None]:
    attempts = max(1, retries + 1)
    last_error: str | None = None
    for attempt in range(attempts):
        session, error = _open_operational_session(
            protocol,
            host,
            port,
            timeout,
            username,
            password,
            database,
            **_ch_transport_kwargs(tls_config, proxy),
        )
        if session is None:
            last_error = error or last_error
            if attempt >= attempts - 1:
                break
            time.sleep(_retry_delay(attempt))
            continue
        output, command_error = _run_execute_command(session, command)
        _close_client(session.protocol, session.client)
        return output, command_error
    return [], last_error or "execute failed"


def _resolve_port_protocols(protocol: str, base_port: int, multi_ports: list[int]) -> list[tuple[int, str]]:
    if multi_ports:
        return [(int(port), protocol) for port in dict.fromkeys(int(port) for port in multi_ports)]

    if protocol == "http":
        if int(base_port) == _CH_DEFAULT_NATIVE_PORT:
            return [(_CH_DEFAULT_HTTP_PORT, "http")]
        return [(int(base_port), "http")]

    return [(int(base_port), protocol)]


def _resolve_ports(protocol: str, base_port: int, multi_ports: list[int]) -> list[int]:
    return [port for port, _ in _resolve_port_protocols(protocol, base_port, multi_ports)]


def _audit_clickhouse_host_with_port_fallback(
    host: str,
    port_protocols: list[tuple[int, str]],
    timeout: float,
    retries: int,
    username: str | None,
    password: str | None,
    defcreds: bool,
    database: str,
    show_databases: bool,
    show_tables: bool,
    show_columns: bool,
    table_targets: list[str],
    table_columns: list[str],
    dump_table_rows: bool,
    execute_command: str | None,
    sql_command: str | None,
    dump_row_limit: int | None = None,
    tls_config: _ChTlsConfig | None = None,
    proxy: Any | None = None,
) -> dict[str, Any]:
    last_record: dict[str, Any] | None = None
    for port, protocol in port_protocols:
        if protocol in {"auto", "native"}:
            record = _audit_clickhouse_host(
                host=host,
                port=port,
                timeout=timeout,
                retries=retries,
                username=username,
                password=password,
                defcreds=defcreds,
                database=database,
                protocol=protocol,
                show_databases=show_databases,
                show_tables=show_tables,
                show_columns=show_columns,
                table_targets=list(table_targets),
                table_columns=list(table_columns),
                dump_table_rows=dump_table_rows,
                dump_row_limit=dump_row_limit,
                execute_command=execute_command,
                sql_command=sql_command,
                **_ch_transport_kwargs(tls_config, proxy),
            )
        else:
            dump_kwargs: dict[str, Any] = {"dump_row_limit": dump_row_limit} if dump_row_limit is not None else {}
            if tls_config is not None:
                dump_kwargs["tls_config"] = tls_config
            if proxy is not None:
                dump_kwargs["proxy"] = proxy
            record = _audit_clickhouse_host_on_protocol(
                host=host,
                port=port,
                timeout=timeout,
                retries=retries,
                username=username,
                password=password,
                defcreds=defcreds,
                database=database,
                protocol=protocol,
                show_databases=show_databases,
                show_tables=show_tables,
                show_columns=show_columns,
                table_targets=list(table_targets),
                table_columns=list(table_columns),
                dump_table_rows=dump_table_rows,
                execute_command=execute_command,
                sql_command=sql_command,
                **dump_kwargs,
            )
        last_record = record
        if bool(record.get("is_clickhouse")) and str(record.get("status") or "") != "fail":
            return record

    if last_record is not None:
        return last_record

    return {
        "timestamp": utc_now_iso(),
        "host": host,
        "port": port_protocols[0][0] if port_protocols else _CH_DEFAULT_NATIVE_PORT,
        "protocol": port_protocols[0][1] if port_protocols else "native",
        "is_clickhouse": False,
        "status": "fail",
        "auth_required": None,
        "database": database,
        "provided_credentials": password is not None,
        "provided_username": username,
        "provided_password": password,
        "provided_credentials_ok": None,
        "defcreds_enabled": defcreds,
        "default_credentials": None,
        "attempted_credentials": 0,
        "credentials_source": None,
        "effective_username": None,
        "effective_password": None,
        "auth_attempts": [],
        "show_databases": show_databases,
        "database_names": None,
        "database_count": None,
        "show_tables": show_tables,
        "table_names": None,
        "show_columns": show_columns,
        "table_targets": list(table_targets),
        "table_columns": list(table_columns),
        "table_columns_info": [],
        "table_dump_enabled": dump_table_rows,
        "table_dump_limit": dump_row_limit,
        "table_dumps": [],
        "execute_command": execute_command,
        "execute_attempted": False,
        "execute_ok": None,
        "execute_output": None,
        "execute_error": None,
        "sql_command": sql_command,
        "sql_attempted": False,
        "sql_ok": None,
        "sql_output": None,
        "sql_error": None,
        "read_capability": None,
        "execute_capability": None,
        "admin_capability": None,
        "elapsed_ms": None,
        "error": "connection failed",
    }


# Typed runner boundary -----------------------------------------------------
host_stage = _call_audit_clickhouse_host_with_stage_debug
