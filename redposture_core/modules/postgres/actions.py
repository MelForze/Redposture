"""postgres audit actions and compatibility helpers."""

from __future__ import annotations

import base64
import codecs
import hashlib
import hmac
import json
import re
import secrets
import socket
import ssl
import time
import unicodedata
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from typing import Any, cast

from ...clients import transport
from ...clients.tls_cache import shared_client_ssl_context
from ...console import Console
from ...credential_evidence import attempt_capabilities
from ...discovery_json import DiskJSONDocument
from ...discovery_spool import SpoolingValues
from ...discovery_values import DiskBackedText
from ...rendering import (
    BooleanColorRule,
    CountColorRule,
    format_count_value,
    render_colored_marker_line,
    render_tagged_detail_line,
)
from ...scheduler import NestedSchedulerCancelled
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
    merge_stage_records,
)
from ...storage_discovery import DiscoveryCollector
from ...utils import (
    utc_now_iso,
)

# Connection-error classification + framed reads are shared via the transport layer.
_is_timeout_error = transport.is_connection_timeout
_is_connection_timeout_fail_record = transport.is_connection_timeout_fail_record
_is_connection_refused_error = transport.is_connection_refused
_is_connection_refused_fail_record = transport.is_connection_refused_fail_record
_recv_exact = transport.recv_exact

_PG_PROTOCOL_VERSION = 196608
_PG_MAX_MESSAGE_SIZE = 16 * 1024 * 1024
_PG_HANDSHAKE_TYPES = {b"R", b"S", b"K", b"Z", b"E", b"N"}
_PG_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_$]*$")
_STAGE_DETECT_PROTOCOL = "detect_protocol"
_STAGE_AUTH_INFERENCE = "auth_inference_credentials"
_STAGE_ACCESS_CAPABILITIES = "access_capabilities"
_STAGE_DATA = "data"
_POSTGRES_DEEP_STATUSES = {"open_no_auth", "weak_default_creds", "valid_credentials", "invalid_credentials_anonymous"}
_PG_ACL_ITEMS = 200
_POSTGRES_DEFAULT_CREDENTIALS = (
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "postgres"),
    ("dev", "dev"),
    ("pgbouncer", "pgbouncer"),
    ("pgbouncer_exporter", "pgbouncer_exporter"),
    ("pgsql", "pgsql"),
    ("postgres", "admin"),
    ("postgres", "changeme"),
    ("postgres", "password"),
    ("postgres", "postgres"),
    ("postgres", "12345678"),
    ("service", "service"),
    ("test", "test"),
    ("user", "password"),
    ("user", "user"),
)


class _PgAuditError(Exception):
    def __init__(
        self,
        message: str,
        *,
        detected: bool = False,
        auth_required: bool | None = None,
        auth_method: str | None = None,
        sqlstate: str | None = None,
        failure_phase: str | None = None,
        error_kind: str | None = None,
        server_version: str | None = None,
        password_sent: bool = False,
        credential_verified: bool | None = None,
        startup_username: str | None = None,
        startup_database: str | None = None,
    ) -> None:
        super().__init__(message)
        self.detected = detected
        self.auth_required = auth_required
        self.auth_method = auth_method
        self.sqlstate = sqlstate
        self.failure_phase = failure_phase
        self.error_kind = error_kind
        self.server_version = server_version
        self.password_sent = password_sent
        self.credential_verified = credential_verified
        self.startup_username = startup_username
        self.startup_database = startup_database


@dataclass(frozen=True)
class _PgTlsConfig:
    sslmode: str = "disable"
    ca_file: str | None = None
    cert_file: str | None = None
    key_file: str | None = None
    server_name: str | None = None


def _pg_tls_config(
    sslmode: str = "disable",
    ca_file: str | None = None,
    cert_file: str | None = None,
    key_file: str | None = None,
    server_name: str | None = None,
) -> _PgTlsConfig:
    mode = str(sslmode or "disable").strip().lower()
    if mode not in {"disable", "prefer", "require", "verify-ca", "verify-full"}:
        raise ValueError(f"unsupported PostgreSQL sslmode: {sslmode}")
    return _PgTlsConfig(mode, ca_file, cert_file, key_file, server_name)


@contextmanager
def _pg_open_socket(
    host: str,
    port: int,
    timeout: float,
    *,
    tls_config: _PgTlsConfig | None = None,
) -> Iterator[socket.socket]:
    """Open a PostgreSQL socket and perform the protocol SSLRequest first.

    PostgreSQL TLS is not implicit TLS: the client must send the eight-byte
    SSLRequest and only wrap the socket after the server answers ``S``.
    """

    config = tls_config or _PgTlsConfig()
    raw = socket.create_connection((host, port), timeout=timeout)
    active: socket.socket | None = raw
    try:
        raw.settimeout(timeout)
        if config.sslmode != "disable":
            raw.sendall((8).to_bytes(4, "big") + (80877103).to_bytes(4, "big"))
            response = _recv_exact(raw, 1)
            if response == b"S":
                verify = config.sslmode in {"verify-ca", "verify-full"} or bool(config.ca_file)
                context = shared_client_ssl_context(
                    insecure=not verify,
                    ca_file=config.ca_file,
                    cert_file=config.cert_file,
                    key_file=config.key_file,
                    check_hostname=config.sslmode == "verify-full",
                )
                server_hostname = config.server_name or host
                active = context.wrap_socket(raw, server_hostname=server_hostname)
                active.settimeout(timeout)
            elif response == b"N":
                if config.sslmode != "prefer":
                    raise _PgAuditError(
                        "PostgreSQL server refused TLS",
                        detected=True,
                        failure_phase="tls",
                        error_kind="tls_required",
                    )
            else:
                raise _PgAuditError(
                    f"invalid PostgreSQL SSL negotiation response: {response!r}",
                    detected=False,
                    failure_phase="tls",
                    error_kind="protocol_error",
                )
        assert active is not None
        yield active
    finally:
        if active is not None:
            try:
                active.close()
            except OSError:
                pass
        if raw is not None and raw is not active:
            try:
                raw.close()
            except OSError:
                pass


@dataclass
class _PgSession:
    auth_required: bool | None
    auth_method: str | None
    server_version: str | None
    password_sent: bool = field(default=False, compare=False)
    credential_verified: bool | None = field(default=None, compare=False)
    startup_username: str | None = field(default=None, compare=False)
    startup_database: str | None = field(default=None, compare=False)
    implementation_fields: dict[str, Any] | None = field(default=None, compare=False, repr=False)


def _pg_startup_error_fields(payload: bytes) -> tuple[str, str]:
    """Validate startup errors without tightening the legacy query parser."""
    fields: dict[bytes, bytes] = {}
    offset = 0
    while offset < len(payload):
        key = payload[offset : offset + 1]
        offset += 1
        if key == b"\x00":
            if offset != len(payload):
                break
            if fields.get(b"S") and fields.get(b"M") and re.fullmatch(rb"[A-Z0-9]{5}", fields.get(b"C", b"")):
                return fields[b"C"].decode("ascii"), fields[b"M"].decode("utf-8", errors="replace")
            break
        end = payload.find(b"\x00", offset)
        if end < 0 or (key in {b"S", b"C", b"M"} and key in fields):
            break
        if key in {b"S", b"C", b"M"}:
            fields[key] = payload[offset:end]
        offset = end + 1
    raise _PgAuditError(
        "invalid PostgreSQL startup error payload", error_kind="protocol_error", failure_phase="startup"
    )


def _pg_startup_error_kind(sqlstate: str, message: str) -> str:
    normalized = message.casefold()
    if (
        "no such user" in normalized
        or "unknown user" in normalized
        or re.search(r"\b(?:role|user)\b.*\b(?:does not exist|not found)\b", normalized)
    ):
        return "unknown_user"
    if (
        sqlstate == "3D000"
        or "no such database" in normalized
        or re.search(r"\bdatabase\b.*\b(?:does not exist|not found|not configured|disabled)\b", normalized)
    ):
        return "database_unavailable"
    if any(
        marker in normalized
        for marker in (
            "no authentication method",
            "auth_query",
            "auth query",
            "auth_file",
            "auth_user",
            "auth_type",
            "bouncer config error",
            "authentication configuration",
        )
    ):
        return "auth_configuration_error"
    if sqlstate == "28P01" or any(
        marker in normalized
        for marker in ("password authentication failed", "password mismatch", "sasl authentication failed")
    ):
        return "authentication_failed"
    if sqlstate == "28000" or any(
        marker in normalized for marker in ("pg_hba.conf", "not permitted to log in", "not allowed to log in")
    ):
        return "auth_policy_denied"
    return "startup_rejected"


@dataclass
class _PgStartupEvidence:
    username: str
    database: str
    detected: bool = False
    auth_required: bool | None = None
    auth_method: str | None = None
    server_version: str | None = None
    password_sent: bool = False
    credential_verified: bool | None = None
    authentication_ok: bool = False

    def error(self, message: str, *, error_kind: str, sqlstate: str | None = None) -> _PgAuditError:
        return _PgAuditError(
            message,
            detected=self.detected,
            auth_required=self.auth_required,
            auth_method=self.auth_method,
            sqlstate=sqlstate,
            failure_phase="startup",
            error_kind=error_kind,
            server_version=self.server_version,
            password_sent=self.password_sent,
            credential_verified=self.credential_verified,
            startup_username=self.username,
            startup_database=self.database,
        )

    def enrich(self, error: _PgAuditError) -> _PgAuditError:
        error.detected = self.detected
        error.auth_required = self.auth_required
        error.auth_method = self.auth_method
        error.server_version = self.server_version
        error.password_sent = self.password_sent
        error.credential_verified = self.credential_verified
        error.startup_username = self.username
        error.startup_database = self.database
        error.failure_phase = error.failure_phase or "startup"
        error.error_kind = error.error_kind or "authentication_unavailable"
        return error

    def observe(self, kind: bytes, payload: bytes) -> None:
        """Only structurally valid backend messages establish wire evidence."""
        if kind == b"R":
            if len(payload) < 4:
                raise self.error("invalid authentication payload", error_kind="protocol_error")
            code = int.from_bytes(payload[:4], "big")
            exact_lengths = {0: 4, 2: 4, 3: 4, 4: 6, 5: 8, 6: 4, 7: 4, 9: 4}
            valid = len(payload) == exact_lengths[code] if code in exact_lengths else code in {8, 10, 11, 12}
            if code == 10:
                mechanisms = payload[4:]
                valid = mechanisms.endswith(b"\x00\x00") and all(
                    re.fullmatch(rb"[A-Z0-9_-]+", value) for value in mechanisms[:-2].split(b"\x00")
                )
            elif code in {11, 12}:
                valid = len(payload) > 4 and b"\x00" not in payload[4:]
            if code in {8, 11, 12} and not self.detected:
                valid = False  # Continuations cannot initiate authentication.
            if not valid:
                label = "invalid MD5 authentication payload" if code == 5 else "invalid authentication payload"
                raise self.error(label, error_kind="protocol_error")
            self.detected = True
            if code == 0:
                self.authentication_ok = True
                if self.auth_required is None:
                    self.auth_required = False
                if self.password_sent:
                    self.credential_verified = True
            else:
                self.auth_required = True
                self.auth_method = {
                    3: "cleartext",
                    5: "md5",
                    10: "scram-sha-256",
                    11: "scram-sha-256",
                    12: "scram-sha-256",
                }.get(code)
            return
        if kind == b"S":
            parts = payload.split(b"\x00")
            if len(parts) != 3 or not parts[0] or parts[-1]:
                raise self.error("invalid parameter status payload", error_kind="protocol_error")
            # ParameterStatus is metadata, not an initial startup decision.
            # Some compatible proxies send it before AuthenticationOk; keep
            # the observation without promoting an unrelated listener.
            if parts[0] == b"server_version":
                self.server_version = parts[1].decode("utf-8", errors="replace") or None
            return
        if kind == b"K":
            if len(payload) != 8:
                raise self.error("invalid backend key payload", error_kind="protocol_error")
            return
        if kind in {b"E", b"N"}:
            try:
                sqlstate, message = _pg_startup_error_fields(payload)
            except _PgAuditError as exc:
                self.enrich(exc)
                raise
            if kind == b"E":
                self.detected = True
                error_kind = _pg_startup_error_kind(sqlstate, message)
                if error_kind == "authentication_failed":
                    self.auth_required = True
                    if self.password_sent and self.credential_verified is not True:
                        self.credential_verified = False
                raise self.error(message, error_kind=error_kind, sqlstate=sqlstate)
            return
        if kind == b"Z":
            if payload not in {b"I", b"T", b"E"} or not self.authentication_ok:
                raise self.error("unexpected or invalid ready-for-query payload", error_kind="protocol_error")
            return
        raise self.error(f"unexpected handshake message: {kind!r}", error_kind="protocol_error")

    def session(self) -> _PgSession:
        return _PgSession(
            auth_required=self.auth_required,
            auth_method=self.auth_method,
            server_version=self.server_version,
            password_sent=self.password_sent,
            credential_verified=self.credential_verified,
            startup_username=self.username,
            startup_database=self.database,
        )


def _pg_startup_record_fields(
    evidence: _PgSession | _PgAuditError, *, username: str | None = None, database: str | None = None
) -> dict[str, Any]:
    detected = isinstance(evidence, _PgSession) or evidence.detected
    return {
        "server_version": evidence.server_version,
        "password_sent": evidence.password_sent,
        "credential_verified": evidence.credential_verified,
        "startup_username": evidence.startup_username or username,
        "startup_database": evidence.startup_database or database,
        "protocol_evidence": "postgresql_wire" if detected else None,
        "service_identity": "postgresql_compatible" if detected else None,
        "startup_complete": isinstance(evidence, _PgSession),
    }


def _pg_credential_verification(verified: bool | None, error_kind: str | None = None) -> str:
    if verified is True:
        return "verified"
    if verified is False:
        return "rejected"
    return "error" if error_kind in {"transport_error", "connection_error"} else "unavailable"


@dataclass
class _ScramState:
    client_first_bare: str
    client_nonce: str
    expected_server_signature: str | None = None


def _clip(text: str, width: int = 64) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _retry_delay(attempt_index: int) -> float:
    return min(1.50, 0.20 * (2**attempt_index))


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


def _pg_send_message(sock: socket.socket, message_type: bytes, payload: bytes) -> None:
    sock.sendall(message_type + (len(payload) + 4).to_bytes(4, "big") + payload)


def _pg_read_message(sock: socket.socket, *, max_data_bytes: int | None = None) -> tuple[bytes, bytes]:
    header = _recv_exact(sock, 5)
    message_type = header[:1]
    length = int.from_bytes(header[1:5], "big")
    if length < 4 or length > _PG_MAX_MESSAGE_SIZE:
        raise ValueError(f"invalid postgres message length: {length}")
    if message_type == b"D" and max_data_bytes is not None and length - 4 > max_data_bytes:
        raise ValueError("byte_budget")
    payload = _recv_exact(sock, length - 4)
    return message_type, payload


def _pg_send_startup(sock: socket.socket, username: str, database: str) -> None:
    user_raw = username.encode("utf-8", errors="replace")
    database_raw = database.encode("utf-8", errors="replace")
    body = (
        _PG_PROTOCOL_VERSION.to_bytes(4, "big")
        + b"user\x00"
        + user_raw
        + b"\x00"
        + b"database\x00"
        + database_raw
        + b"\x00"
        + b"client_encoding\x00UTF8\x00"
        + b"application_name\x00redposture\x00"
        + b"\x00"
    )
    sock.sendall((len(body) + 4).to_bytes(4, "big") + body)


def _pg_send_password(sock: socket.socket, password: str) -> None:
    _pg_send_message(sock, b"p", password.encode("utf-8", errors="replace") + b"\x00")


def _pg_send_sasl_initial(sock: socket.socket, mechanism: str, initial_response: str) -> None:
    mechanism_raw = mechanism.encode("utf-8", errors="replace")
    initial_raw = initial_response.encode("utf-8", errors="replace")
    payload = mechanism_raw + b"\x00" + len(initial_raw).to_bytes(4, "big") + initial_raw
    _pg_send_message(sock, b"p", payload)


def _pg_send_sasl_response(sock: socket.socket, response: str) -> None:
    _pg_send_message(sock, b"p", response.encode("utf-8", errors="replace"))


def _pg_send_query(sock: socket.socket, query: str) -> None:
    _pg_send_message(sock, b"Q", query.encode("utf-8", errors="replace") + b"\x00")


def _pg_send_terminate(sock: socket.socket) -> None:
    _pg_send_message(sock, b"X", b"")


def _pg_parse_error(payload: bytes) -> tuple[str | None, str]:
    sqlstate: str | None = None
    message: str | None = None
    idx = 0
    while idx < len(payload):
        key = payload[idx : idx + 1]
        idx += 1
        if key == b"\x00":
            break
        end = payload.find(b"\x00", idx)
        if end < 0:
            break
        value = payload[idx:end].decode("utf-8", errors="replace")
        idx = end + 1
        if key == b"C":
            sqlstate = value
        elif key == b"M":
            message = value
    return sqlstate, message or "postgres error"


def _pg_parse_parameter_status(payload: bytes) -> tuple[str | None, str | None]:
    try:
        key_raw, rest = payload.split(b"\x00", 1)
        value_raw, _ = rest.split(b"\x00", 1)
    except ValueError:
        return None, None
    return key_raw.decode("utf-8", errors="replace"), value_raw.decode("utf-8", errors="replace")


def _pg_parse_data_row(payload: bytes) -> list[str | None]:
    if len(payload) < 2:
        raise ValueError("invalid DataRow payload")
    columns = int.from_bytes(payload[0:2], "big")
    idx = 2
    row: list[str | None] = []
    for _ in range(columns):
        if idx + 4 > len(payload):
            raise ValueError("truncated DataRow payload")
        size = int.from_bytes(payload[idx : idx + 4], "big", signed=True)
        idx += 4
        if size == -1:
            row.append(None)
            continue
        if size < 0 or idx + size > len(payload):
            raise ValueError("invalid DataRow value length")
        row.append(payload[idx : idx + size].decode("utf-8", errors="replace"))
        idx += size
    if idx != len(payload):
        raise ValueError("unexpected bytes after DataRow values")
    return row


def _pg_read_discovery_message(
    sock: socket.socket,
    *,
    deadline: float | None = None,
    on_data_field: Callable[[int, Iterator[bytes]], None] | None = None,
) -> tuple[bytes, Any]:
    """Read DataRow values to disk while keeping ordinary control frames capped."""

    def read(size: int) -> bytes:
        parts = bytearray()
        while len(parts) < size:
            if deadline is not None:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError("time_budget")
                current = sock.gettimeout()
                sock.settimeout(min(current, left) if current is not None else left)
            block = sock.recv(min(size - len(parts), 65_536))
            if not block:
                raise ConnectionError("unexpected EOF in PostgreSQL message")
            parts.extend(block)
        return bytes(parts)

    header = read(5)
    kind = header[:1]
    length = int.from_bytes(header[1:], "big", signed=True)
    if length < 4 or (kind != b"D" and length > _PG_MAX_MESSAGE_SIZE):
        raise ValueError(f"invalid postgres message length: {length}")
    if kind != b"D":
        return kind, read(length - 4)
    remaining = length - 4
    if remaining < 2:
        raise ValueError("invalid DataRow payload")
    columns = int.from_bytes(read(2), "big")
    remaining -= 2
    row: list[Any] = []
    unfinished: DiskBackedText | None = None

    def field_chunks(size: int, value: DiskBackedText) -> Iterator[bytes]:
        decoder = codecs.getincrementaldecoder("utf-8")("strict")
        while size:
            block = read(min(size, 65_536))
            value.append_text(decoder.decode(block))
            size -= len(block)
            yield block
        value.append_text(decoder.decode(b"", final=True))

    try:
        for column in range(columns):
            if remaining < 4:
                raise ValueError("truncated DataRow payload")
            size = int.from_bytes(read(4), "big", signed=True)
            remaining -= 4
            if size == -1:
                row.append(None)
                continue
            if size < 0 or size > remaining:
                raise ValueError("invalid DataRow value length")
            remaining -= size
            if size <= 65_536:
                row.append(read(size).decode("utf-8"))
                continue
            unfinished = DiskBackedText()
            chunks = field_chunks(size, unfinished)
            if on_data_field is not None:
                on_data_field(column, chunks)
            for _block in chunks:
                pass
            unfinished.finish()
            row.append(unfinished)
            unfinished = None
        if remaining:
            raise ValueError("unexpected bytes after DataRow values")
        return kind, row
    except BaseException:
        if unfinished is not None:
            unfinished.close()
        for value in row:
            if isinstance(value, DiskBackedText):
                value.close()
        raise


def _pg_query_rows(
    sock: socket.socket,
    query: str,
    *,
    on_row: Callable[[list[Any]], bool | str] | None = None,
    max_data_bytes: Callable[[], int] | None = None,
    retain_rows: bool = True,
    deadline: float | None = None,
    stream_data_rows: bool = False,
    on_data_field: Callable[[int, Iterator[bytes]], None] | None = None,
    on_error: Callable[[str | None, str], None] | None = None,
) -> tuple[list[list[Any]], str | None]:
    rows: list[list[Any]] = SpoolingValues() if stream_data_rows and retain_rows else []
    error: str | None = None
    received_rows = 0

    original_timeout = sock.gettimeout() if deadline is not None else None
    _pg_send_query(sock, query)
    try:
        while True:
            if deadline is not None:
                remaining_time = deadline - time.monotonic()
                if remaining_time <= 0:
                    return rows, "time_budget"
                sock.settimeout(min(original_timeout, remaining_time) if original_timeout else remaining_time)
            message_type, payload = (
                _pg_read_discovery_message(sock, deadline=deadline, on_data_field=on_data_field)
                if stream_data_rows
                else (
                    _pg_read_message(sock, max_data_bytes=max_data_bytes())
                    if max_data_bytes is not None
                    else _pg_read_message(sock)
                )
            )
            if message_type == b"D":
                row = payload if isinstance(payload, list) else _pg_parse_data_row(payload)
                received_rows += 1
                if retain_rows:
                    rows.append(row)
                if on_row is not None:
                    disposition = on_row(row)
                    if disposition is not True:
                        return rows, disposition if isinstance(disposition, str) else "byte_budget"
                continue
            if message_type == b"E":
                sqlstate, error = _pg_parse_error(payload)
                if on_error is not None:
                    on_error(sqlstate, error)
                continue
            if message_type == b"Z":
                return rows, error
    except (OSError, ValueError) as exc:
        if str(exc) == "byte_budget":
            return rows, "byte_budget"
        if deadline is not None and isinstance(exc, TimeoutError) and time.monotonic() >= deadline:
            return rows, "time_budget"
        if not received_rows:
            raise
        detail = str(exc) or type(exc).__name__
        return rows, f"{error}; {detail}" if error else detail
    finally:
        if deadline is not None:
            sock.settimeout(original_timeout)


def _parse_bool(value: str | None) -> bool | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    if normalized in {"t", "true", "on", "1", "yes"}:
        return True
    if normalized in {"f", "false", "off", "0", "no"}:
        return False
    return None


def _pg_query_scalar_bool(sock: socket.socket, query: str) -> tuple[bool | None, str | None]:
    rows, error = _pg_query_rows(sock, query)
    if error:
        return None, error
    if not rows or not rows[0]:
        return None, "empty query result"
    if len(rows) != 1 or len(rows[0]) != 1:
        return None, "invalid boolean scalar result shape"
    value = _parse_bool(rows[0][0])
    if value is None:
        return None, f"invalid boolean value: {rows[0][0]}"
    return value, None


def _pg_query_scalar_int(sock: socket.socket, query: str) -> tuple[int | None, str | None]:
    rows, error = _pg_query_rows(sock, query)
    if error:
        return None, error
    if not rows or not rows[0]:
        return None, "empty query result"
    if len(rows) != 1 or len(rows[0]) != 1:
        return None, "invalid integer scalar result shape"
    raw = rows[0][0]
    if raw is None:
        return None, "empty integer value"
    if not isinstance(raw, str):
        return None, f"invalid integer value: {raw}"
    try:
        value = int(raw)
    except ValueError:
        return None, f"invalid integer value: {raw}"
    if value < 0:
        return None, f"invalid negative count: {raw}"
    return value, None


def _escape_scram_username(username: str) -> str:
    return username.replace("=", "=3D").replace(",", "=2C")


def _parse_scram_fields(message: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for part in message.split(","):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        fields[key] = value
    return fields


def _scram_client_first(username: str) -> tuple[_ScramState, str]:
    nonce = base64.b64encode(secrets.token_bytes(18)).decode("ascii")
    first_bare = f"n={_escape_scram_username(username)},r={nonce}"
    return _ScramState(client_first_bare=first_bare, client_nonce=nonce), f"n,,{first_bare}"


def _scram_client_final(state: _ScramState, password: str, server_first: str) -> tuple[str, str]:
    fields = _parse_scram_fields(server_first)
    nonce = fields.get("r")
    salt_b64 = fields.get("s")
    iterations_raw = fields.get("i")
    if not nonce or not salt_b64 or not iterations_raw:
        raise _PgAuditError("invalid SCRAM challenge", detected=True, auth_required=True, auth_method="scram-sha-256")
    if not nonce.startswith(state.client_nonce):
        raise _PgAuditError("SCRAM nonce mismatch", detected=True, auth_required=True, auth_method="scram-sha-256")

    try:
        iterations = int(iterations_raw)
    except ValueError as exc:
        raise _PgAuditError(
            "invalid SCRAM iterations",
            detected=True,
            auth_required=True,
            auth_method="scram-sha-256",
        ) from exc

    try:
        salt = base64.b64decode(salt_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise _PgAuditError(
            "invalid SCRAM salt",
            detected=True,
            auth_required=True,
            auth_method="scram-sha-256",
        ) from exc

    # PostgreSQL and libpq apply SASLprep (RFC 4013) before PBKDF2. In practice
    # this means NFKC normalization for the common case; fall back to raw utf-8
    # if normalization somehow fails, matching libpq's own tolerant behavior.
    try:
        prepared_password = unicodedata.normalize("NFKC", password)
    except (TypeError, ValueError):
        prepared_password = password
    salted_password = hashlib.pbkdf2_hmac(
        "sha256", prepared_password.encode("utf-8", errors="replace"), salt, iterations
    )
    client_key = hmac.new(salted_password, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()

    client_final_without_proof = f"c=biws,r={nonce}"
    auth_message = f"{state.client_first_bare},{server_first},{client_final_without_proof}"

    client_signature = hmac.new(stored_key, auth_message.encode("utf-8", errors="replace"), hashlib.sha256).digest()
    if len(client_key) != len(client_signature):
        raise _PgAuditError(
            "invalid SCRAM key/signature length",
            detected=True,
            auth_required=True,
            auth_method="scram-sha-256",
        )
    proof_bytes = bytes(left ^ client_signature[index] for index, left in enumerate(client_key))
    proof = base64.b64encode(proof_bytes).decode("ascii")

    server_key = hmac.new(salted_password, b"Server Key", hashlib.sha256).digest()
    server_signature = base64.b64encode(
        hmac.new(server_key, auth_message.encode("utf-8", errors="replace"), hashlib.sha256).digest()
    ).decode("ascii")

    final_message = f"{client_final_without_proof},p={proof}"
    return final_message, server_signature


def _scram_verify_server_final(state: _ScramState, server_final: str) -> None:
    fields = _parse_scram_fields(server_final)
    if "e" in fields:
        raise _PgAuditError(
            f"SCRAM server error: {fields['e']}",
            detected=True,
            auth_required=True,
            auth_method="scram-sha-256",
        )
    if state.expected_server_signature is None:
        raise _PgAuditError(
            "SCRAM state missing expected server signature",
            detected=True,
            auth_required=True,
            auth_method="scram-sha-256",
        )
    server_signature = fields.get("v")
    if server_signature != state.expected_server_signature:
        raise _PgAuditError(
            "SCRAM server signature mismatch",
            detected=True,
            auth_required=True,
            auth_method="scram-sha-256",
        )


def _pg_md5_password(username: str, password: str, salt: bytes) -> str:
    inner = hashlib.md5((password + username).encode("utf-8", errors="replace")).hexdigest().encode("ascii")
    outer = hashlib.md5(inner + salt).hexdigest()
    return f"md5{outer}"


def _parse_sasl_mechanisms(payload: bytes) -> list[str]:
    result: list[str] = []
    for chunk in payload.split(b"\x00"):
        if not chunk:
            continue
        result.append(chunk.decode("utf-8", errors="replace"))
    return result


def _pg_startup_and_auth(sock: socket.socket, username: str, password: str | None, database: str) -> _PgSession:
    evidence = _PgStartupEvidence(username, database)
    try:
        return _pg_startup_exchange(sock, username, password, database, evidence)
    except _PgAuditError as exc:
        evidence.enrich(exc)
        raise
    except (OSError, ConnectionError) as exc:
        if not evidence.detected:
            raise
        raise evidence.error(str(exc), error_kind="transport_error") from exc
    except ValueError as exc:
        raise evidence.error(str(exc), error_kind="protocol_error") from exc


def _pg_startup_exchange(
    sock: socket.socket, username: str, password: str | None, database: str, evidence: _PgStartupEvidence
) -> _PgSession:
    _pg_send_startup(sock, username=username, database=database)

    scram_state: _ScramState | None = None

    while True:
        message_type, payload = _pg_read_message(sock)
        evidence.observe(message_type, payload)
        if message_type == b"R":
            auth_code = int.from_bytes(payload[0:4], "big")

            if auth_code == 0:
                continue

            if auth_code == 3:
                if password is None:
                    raise evidence.error("password authentication required", error_kind="authentication_unavailable")
                _pg_send_password(sock, password)
                evidence.password_sent = True
                continue

            if auth_code == 5:
                if password is None:
                    raise evidence.error("md5 authentication required", error_kind="authentication_unavailable")
                _pg_send_password(sock, _pg_md5_password(username, password, payload[4:8]))
                evidence.password_sent = True
                continue

            if auth_code == 10:
                if password is None:
                    raise evidence.error("SCRAM authentication required", error_kind="authentication_unavailable")
                mechanisms = _parse_sasl_mechanisms(payload[4:])
                if "SCRAM-SHA-256" not in mechanisms:
                    raise evidence.error(
                        f"unsupported SASL mechanisms: {','.join(mechanisms) or '-'}",
                        error_kind="authentication_unavailable",
                    )
                scram_state, client_first = _scram_client_first(username)
                _pg_send_sasl_initial(sock, "SCRAM-SHA-256", client_first)
                continue

            if auth_code == 11:
                if scram_state is None:
                    raise evidence.error("unexpected SCRAM continue", error_kind="authentication_unavailable")
                server_first = payload[4:].decode("utf-8", errors="replace")
                final_message, expected_signature = _scram_client_final(scram_state, password or "", server_first)
                scram_state.expected_server_signature = expected_signature
                _pg_send_sasl_response(sock, final_message)
                evidence.password_sent = True
                continue

            if auth_code == 12:
                if scram_state is None:
                    raise evidence.error("unexpected SCRAM final", error_kind="authentication_unavailable")
                server_final = payload[4:].decode("utf-8", errors="replace")
                _scram_verify_server_final(scram_state, server_final)
                continue

            raise evidence.error(
                f"unsupported auth method: {auth_code}",
                error_kind="authentication_unavailable",
            )

        if message_type == b"Z":
            return evidence.session()


def _pg_server_implementation(sock: socket.socket, session: _PgSession, *, database: str) -> dict[str, Any]:
    """Refine only a confirmed identity, once per live authenticated session."""
    from .server_identity import VERSION_QUERY, parse_implementation

    if session.credential_verified is not True:
        return {}
    if session.implementation_fields is not None:
        return dict(session.implementation_fields)
    query = "SHOW VERSION" if database == "pgbouncer" else VERSION_QUERY
    try:
        rows, error = _pg_query_rows(sock, query)
    except Exception as exc:
        rows, error = [], f"{type(exc).__name__}: {exc}"
    fields: dict[str, Any] = {}
    if error:
        fields["implementation_probe_error"] = error
    else:
        implementation = parse_implementation(rows, database=database)
        if implementation is not None:
            fields["server_implementation"] = implementation
    session.implementation_fields = fields
    return dict(fields)


def _collect_postgres_privileges(
    sock: socket.socket,
    *,
    probe_readable_table_sample: bool = True,
) -> tuple[bool | None, bool | None, bool | None, int | None, str | None]:
    superuser, superuser_error = _pg_query_scalar_bool(
        sock,
        "SELECT COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), false)",
    )

    can_program, can_program_error = _pg_privesc_role_membership(sock, "pg_execute_server_program")

    readable_tables, readable_tables_error = _pg_query_scalar_int(
        sock,
        (
            "SELECT COUNT(*) "
            "FROM information_schema.tables "
            "WHERE table_schema NOT IN ('pg_catalog', 'information_schema') "
            "AND has_table_privilege(format('%I.%I', table_schema, table_name), 'SELECT')"
        ),
    )
    sample_can_read: bool | None = None
    if readable_tables is None and readable_tables_error and probe_readable_table_sample:
        sample_can_read, sample_readable_tables, sample_error = _pg_probe_readable_table_sample(sock)
        if sample_can_read is not None:
            readable_tables = sample_readable_tables
            readable_tables_error = (
                _merge_query_error(readable_tables_error, sample_error) if sample_readable_tables is None else None
            )
        elif sample_error:
            readable_tables_error = f"{readable_tables_error}; table read probe failed: {sample_error}"

    can_execute_commands = _pg_tri_or(superuser, can_program)

    can_read_tables: bool | None
    if sample_can_read is not None:
        can_read_tables = sample_can_read
    elif readable_tables is None:
        can_read_tables = None
    else:
        can_read_tables = readable_tables > 0

    errors = [
        item
        for item in (
            superuser_error,
            can_program_error,
            readable_tables_error,
        )
        if item
    ]
    query_error = "; ".join(errors) if errors else None
    return superuser, can_execute_commands, can_read_tables, readable_tables, query_error


def _pg_probe_readable_table_sample(
    sock: socket.socket,
    *,
    limit: int = 8,
) -> tuple[bool | None, int | None, str | None]:
    rows, error = _pg_query_rows(
        sock,
        (
            "SELECT table_schema, table_name "
            "FROM information_schema.tables "
            "WHERE table_schema NOT IN ('pg_catalog', 'information_schema') "
            "AND table_type IN ('BASE TABLE', 'VIEW', 'FOREIGN TABLE') "
            "ORDER BY table_schema, table_name "
            f"LIMIT {max(1, int(limit))}"
        ),
    )
    if error:
        return None, None, error

    candidates: list[tuple[str, str]] = []
    invalid_row = False
    for row in rows:
        if len(row) != 2 or any(not isinstance(value, str) or not value for value in row):
            invalid_row = True
            continue
        schema, table = row
        assert isinstance(schema, str) and isinstance(table, str)
        if (schema, table) in candidates:
            invalid_row = True
            continue
        candidates.append((schema, table))
    sample_complete = len(rows) < max(1, int(limit)) and not invalid_row
    sample_error = "invalid table catalogue sample row" if invalid_row else None
    if not candidates:
        return (False, 0, None) if sample_complete else (None, None, sample_error or "table sample incomplete")

    last_error: str | None = None
    denied_count = 0
    for schema, table in candidates:
        sql_ident = f"{_pg_quote_ident(schema)}.{_pg_quote_ident(table)}"
        _rows, probe_error = _pg_query_rows(sock, f"SELECT 1 FROM {sql_ident} LIMIT 1")
        if probe_error is None:
            exact_count = 1 if sample_complete and len(candidates) == 1 else None
            return True, exact_count, sample_error
        last_error = probe_error
        if _pg_read_probe_error_is_denied(probe_error):
            denied_count += 1
    if denied_count == len(candidates) and sample_complete:
        return False, 0, last_error
    if not sample_complete:
        last_error = _merge_query_error(sample_error or f"table sample incomplete (limit:{limit})", last_error)
    return None, None, last_error


def _pg_read_probe_error_is_denied(error: str) -> bool:
    normalized = error.lower()
    return (
        "permission denied" in normalized
        or "insufficient privilege" in normalized
        or "insufficient privileges" in normalized
        or "sqlstate 42501" in normalized
    )


def _pg_bool_text(value: bool | None) -> str:
    return "True" if value is True else "False" if value is False else "unknown"


def _pg_tri_or(*values: bool | None) -> bool | None:
    """Tri-state OR for privesc checks.

    Any True dominates. Otherwise, if any input is None (query failed / unknown)
    we return None so 'unknown superuser + role=False' does not silently become
    False and hide a real superuser from the privesc report.
    """
    if any(value is True for value in values):
        return True
    if any(value is None for value in values):
        return None
    return False


def _pg_privesc_role_membership(sock: socket.socket, role_name: str) -> tuple[bool | None, str | None]:
    return _pg_query_scalar_bool(
        sock,
        (
            "SELECT CASE "
            f"WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = {_pg_quote_literal(role_name)}) "
            f"THEN (pg_has_role(current_user, {_pg_quote_literal(role_name)}, 'USAGE') OR "
            "CASE WHEN current_setting('server_version_num')::integer >= 160000 "
            f"THEN pg_has_role(current_user, {_pg_quote_literal(role_name)}, 'SET') "
            f"ELSE pg_has_role(current_user, {_pg_quote_literal(role_name)}, 'MEMBER') END) "
            "ELSE false "
            "END"
        ),
    )


def _pg_privesc_role_flag(sock: socket.socket, role_column: str) -> tuple[bool | None, str | None]:
    if role_column not in {"rolsuper", "rolcreaterole", "rolcreatedb"}:
        return None, f"unsupported role flag: {role_column}"
    return _pg_query_scalar_bool(
        sock,
        f"SELECT COALESCE((SELECT {role_column} FROM pg_roles WHERE rolname = current_user), false)",
    )


def _pg_privesc_function_executable(sock: socket.socket, signature: str) -> tuple[bool | None, str | None]:
    return _pg_query_scalar_bool(
        sock,
        (f"SELECT COALESCE(has_function_privilege(to_regprocedure({_pg_quote_literal(signature)}), 'EXECUTE'), false)"),
    )


def _pg_privesc_check_record(
    severity: str,
    check_id: str,
    name: str,
    description: str,
    vulnerable: bool | None,
    evidence: str,
    error: str | None = None,
) -> dict[str, Any]:
    return {
        "id": check_id,
        "severity": severity,
        "name": name,
        "description": description,
        "vulnerable": vulnerable,
        "evidence": evidence,
        "error": error,
    }


def _pg_privesc_summary(checks: list[dict[str, Any]]) -> dict[str, int]:
    summary = {"critical": 0, "high": 0, "medium": 0, "unknown": 0, "total": len(checks)}
    for item in checks:
        if item.get("vulnerable") is True:
            severity = str(item.get("severity") or "").lower()
            if severity in {"critical", "high", "medium"}:
                summary[severity] += 1
        elif item.get("vulnerable") is None:
            summary["unknown"] += 1
    return summary


def _pg_collect_acl_inventory(sock: socket.socket, *, limit: int = _PG_ACL_ITEMS) -> dict[str, Any]:
    """Read effective non-table and future-object privileges without changing state."""

    queries = {
        "sequence": (
            "SELECT n.nspname || '.' || c.relname, "
            "concat_ws(',', CASE WHEN has_sequence_privilege(c.oid, 'USAGE') THEN 'USAGE' END, "
            "CASE WHEN has_sequence_privilege(c.oid, 'SELECT') THEN 'SELECT' END, "
            "CASE WHEN has_sequence_privilege(c.oid, 'UPDATE') THEN 'UPDATE' END) "
            "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE c.relkind = 'S' AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
            "AND n.nspname NOT LIKE 'pg_toast%' AND has_schema_privilege(n.oid, 'USAGE') "
            "AND (has_sequence_privilege(c.oid, 'USAGE') OR has_sequence_privilege(c.oid, 'SELECT') "
            "OR has_sequence_privilege(c.oid, 'UPDATE')) ORDER BY 1"
        ),
        "column": (
            "SELECT n.nspname || '.' || c.relname || '.' || a.attname, "
            "concat_ws(',', CASE WHEN has_column_privilege(c.oid, a.attnum, 'SELECT') "
            "AND NOT has_table_privilege(c.oid, 'SELECT') THEN 'SELECT' END, "
            "CASE WHEN has_column_privilege(c.oid, a.attnum, 'INSERT') "
            "AND NOT has_table_privilege(c.oid, 'INSERT') THEN 'INSERT' END, "
            "CASE WHEN has_column_privilege(c.oid, a.attnum, 'UPDATE') "
            "AND NOT has_table_privilege(c.oid, 'UPDATE') THEN 'UPDATE' END, "
            "CASE WHEN has_column_privilege(c.oid, a.attnum, 'REFERENCES') "
            "AND NOT has_table_privilege(c.oid, 'REFERENCES') THEN 'REFERENCES' END) "
            "FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE a.attnum > 0 AND NOT a.attisdropped AND c.relkind IN ('r','p','v','m','f') "
            "AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
            "AND n.nspname NOT LIKE 'pg_toast%' AND has_schema_privilege(n.oid, 'USAGE') "
            "AND a.attacl IS NOT NULL ORDER BY 1"
        ),
        "function": (
            "SELECT n.nspname || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')', "
            "'EXECUTE' FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') "
            "AND n.nspname NOT LIKE 'pg_toast%' AND has_schema_privilege(n.oid, 'USAGE') "
            "AND p.proacl IS NOT NULL AND has_function_privilege(p.oid, 'EXECUTE') ORDER BY 1"
        ),
        "default": (
            "SELECT owner.rolname || '/' || COALESCE(n.nspname, '*') || '/' || d.defaclobjtype::text, "
            "acl.privilege_type || ' to ' || CASE WHEN acl.grantee = 0 THEN 'PUBLIC' ELSE grantee.rolname END "
            "FROM pg_default_acl d JOIN pg_roles owner ON owner.oid = d.defaclrole "
            "LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace "
            "CROSS JOIN LATERAL aclexplode(d.defaclacl) acl "
            "LEFT JOIN pg_roles grantee ON grantee.oid = acl.grantee "
            "WHERE acl.grantee = 0 OR pg_has_role(acl.grantee, 'USAGE') ORDER BY 1, 2"
        ),
    }
    cap = max(1, min(int(limit), _PG_ACL_ITEMS))
    records: list[dict[str, str]] = []
    errors: dict[str, str] = {}
    truncated: list[str] = []
    for kind, query in queries.items():
        try:
            rows, error = _pg_query_rows(sock, f"{query} LIMIT {cap + 1}")
        except (OSError, ValueError, _PgAuditError) as exc:
            rows, error = [], str(exc)
        if error:
            errors[kind] = error
        if len(rows) > cap:
            truncated.append(kind)
        invalid = False
        for row in rows[:cap]:
            if (
                not isinstance(row, list)
                or len(row) != 2
                or not isinstance(row[0], str)
                or not row[0]
                or not isinstance(row[1], str)
            ):
                invalid = True
                continue
            if not row[1]:
                # attacl may grant another role rights that the current
                # session cannot use. Its empty concat_ws is a valid negative.
                invalid |= kind != "column"
                continue
            records.append({"object_type": kind, "object": row[0], "privileges": row[1]})
        if invalid:
            errors[kind] = (
                _merge_query_error(errors.get(kind), f"invalid {kind} ACL catalogue row") or "invalid ACL row"
            )
    return {
        "count": len(records),
        "records": records,
        "partial": bool(errors or truncated),
        "errors": errors,
        "truncated": truncated,
        "limit_per_class": cap,
    }


def _pg_collect_privesc_checks(
    sock: socket.socket, superuser: bool | None
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    checks: list[dict[str, Any]] = []

    if superuser is None:
        superuser, superuser_error = _pg_privesc_role_flag(sock, "rolsuper")
    else:
        superuser_error = None
    checks.append(
        _pg_privesc_check_record(
            "CRITICAL",
            "superuser_session",
            "Superuser session",
            "full database takeover via current superuser role",
            superuser,
            f"current_user rolsuper={_pg_bool_text(superuser)}",
            superuser_error,
        )
    )

    pg_shadow_readable, pg_shadow_error = _pg_query_scalar_bool(
        sock,
        (
            "SELECT CASE WHEN to_regclass('pg_catalog.pg_shadow') IS NULL THEN false "
            "ELSE has_table_privilege('pg_catalog.pg_shadow', 'SELECT') END"
        ),
    )
    checks.append(
        _pg_privesc_check_record(
            "CRITICAL",
            "pg_shadow_readable",
            "pg_shadow readable",
            "password hashes exposed",
            pg_shadow_readable,
            f"has SELECT on pg_catalog.pg_shadow={_pg_bool_text(pg_shadow_readable)}",
            pg_shadow_error,
        )
    )

    execute_role, execute_role_error = _pg_privesc_role_membership(sock, "pg_execute_server_program")
    copy_program = _pg_tri_or(superuser, execute_role)
    copy_error = execute_role_error if execute_role is None and superuser is not True else None
    checks.append(
        _pg_privesc_check_record(
            "CRITICAL",
            "copy_program",
            "COPY TO/FROM PROGRAM",
            "OS command execution",
            copy_program,
            f"superuser={_pg_bool_text(superuser)} pg_execute_server_program={_pg_bool_text(execute_role)}",
            copy_error,
        )
    )

    read_server_files, read_server_error = _pg_privesc_role_membership(sock, "pg_read_server_files")
    pg_read_file = _pg_tri_or(superuser, read_server_files)
    checks.append(
        _pg_privesc_check_record(
            "HIGH",
            "pg_read_file",
            "pg_read_file()",
            "arbitrary server-side file read",
            pg_read_file,
            f"superuser={_pg_bool_text(superuser)} pg_read_server_files={_pg_bool_text(read_server_files)}",
            read_server_error if read_server_files is None and superuser is not True else None,
        )
    )

    checks.append(
        _pg_privesc_check_record(
            "HIGH",
            "pg_execute_server_program_role",
            "pg_execute_server_program role",
            "OS command execution via server program role",
            execute_role,
            f"usable or assumable pg_execute_server_program role={_pg_bool_text(execute_role)}",
            execute_role_error,
        )
    )

    write_server_files, write_server_error = _pg_privesc_role_membership(sock, "pg_write_server_files")
    file_write = _pg_tri_or(superuser, write_server_files)
    checks.append(
        _pg_privesc_check_record(
            "HIGH",
            "pg_write_server_files_role",
            "pg_write_server_files role",
            "arbitrary server-side file write",
            file_write,
            f"superuser={_pg_bool_text(superuser)} pg_write_server_files={_pg_bool_text(write_server_files)}",
            write_server_error if write_server_files is None and superuser is not True else None,
        )
    )

    lo_import_exec, lo_import_error = _pg_privesc_function_executable(sock, "pg_catalog.lo_import(text)")
    lo_export_exec, lo_export_error = _pg_privesc_function_executable(sock, "pg_catalog.lo_export(oid,text)")
    lo_capable = _pg_tri_or(superuser, lo_import_exec, lo_export_exec)
    lo_errors = "; ".join(item for item in (lo_import_error, lo_export_error) if item) or None
    checks.append(
        _pg_privesc_check_record(
            "HIGH",
            "lo_import_export",
            "lo_import / lo_export",
            "large object file read/write",
            lo_capable,
            (
                f"superuser={_pg_bool_text(superuser)} lo_import_execute={_pg_bool_text(lo_import_exec)} "
                f"lo_export_execute={_pg_bool_text(lo_export_exec)}"
            ),
            lo_errors if lo_capable is None else None,
        )
    )

    createrole, createrole_error = _pg_privesc_role_flag(sock, "rolcreaterole")
    createrole_effective = _pg_tri_or(superuser, createrole)
    checks.append(
        _pg_privesc_check_record(
            "HIGH",
            "createrole",
            "CREATEROLE privilege",
            "role escalation",
            createrole_effective,
            f"superuser={_pg_bool_text(superuser)} rolcreaterole={_pg_bool_text(createrole)}",
            createrole_error if createrole is None and superuser is not True else None,
        )
    )

    createdb, createdb_error = _pg_privesc_role_flag(sock, "rolcreatedb")
    createdb_effective = _pg_tri_or(superuser, createdb)
    checks.append(
        _pg_privesc_check_record(
            "MEDIUM",
            "createdb",
            "CREATEDB privilege",
            "can create databases for staging further abuse",
            createdb_effective,
            f"superuser={_pg_bool_text(superuser)} rolcreatedb={_pg_bool_text(createdb)}",
            createdb_error if createdb is None and superuser is not True else None,
        )
    )

    security_definer_count, security_definer_error = _pg_query_scalar_int(
        sock,
        (
            "SELECT COUNT(*) FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "WHERE p.prosecdef "
            "AND has_function_privilege(p.oid, 'EXECUTE') "
            "AND n.nspname NOT IN ('pg_catalog', 'information_schema')"
        ),
    )
    security_definer_examples: list[str] = []
    if isinstance(security_definer_count, int) and security_definer_count > 0:
        rows, examples_error = _pg_query_rows(
            sock,
            (
                "SELECT n.nspname || '.' || p.proname FROM pg_proc p "
                "JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE p.prosecdef "
                "AND has_function_privilege(p.oid, 'EXECUTE') "
                "AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
                "ORDER BY 1 LIMIT 5"
            ),
        )
        if examples_error:
            security_definer_error = security_definer_error or examples_error
        else:
            security_definer_examples = [str(row[0]) for row in rows if row and row[0]]
    secdef_evidence = f"accessible SECURITY DEFINER functions={security_definer_count}"
    if security_definer_examples:
        secdef_evidence += f" examples={','.join(security_definer_examples)}"
    secdef_record = _pg_privesc_check_record(
        "MEDIUM",
        "security_definer_accessible",
        "SECURITY DEFINER functions accessible",
        "inventory for manual owner/body/search_path review; accessibility alone is not privilege escalation",
        None if security_definer_count is None else False,
        secdef_evidence,
        security_definer_error,
    )
    secdef_record.update(
        {
            "observed": None if security_definer_count is None else security_definer_count > 0,
            "assessment": "unknown"
            if security_definer_count is None
            else "review_required"
            if security_definer_count > 0
            else "not_observed",
        }
    )
    checks.append(secdef_record)

    create_db_privilege, create_db_error = _pg_query_scalar_bool(
        sock,
        "SELECT has_database_privilege(current_database(), 'CREATE')",
    )
    create_db_record = _pg_privesc_check_record(
        "MEDIUM",
        "database_create_privilege",
        "CREATE privilege on database",
        "inventory only; database CREATE does not prove unsafe extension loading or superuser execution",
        None if create_db_privilege is None else False,
        f"has CREATE on current_database()={_pg_bool_text(create_db_privilege)}",
        create_db_error,
    )
    create_db_record.update(
        {
            "observed": create_db_privilege,
            "assessment": "unknown"
            if create_db_privilege is None
            else "review_required"
            if create_db_privilege
            else "not_observed",
        }
    )
    checks.append(create_db_record)

    return checks, _pg_privesc_summary(checks)


def _pg_catalogue_names(
    rows: list[list[Any]], *, kind: str, error: str | None = None
) -> tuple[list[str] | None, str | None]:
    """Preserve completed names without certifying a damaged catalogue."""
    width = 2 if kind == "table" else 1
    names: list[str] = []
    seen: set[str] = set()
    invalid = repeated = False
    for row in rows:
        if not isinstance(row, list) or len(row) != width or any(not isinstance(v, str) or not v for v in row):
            invalid = True
            continue
        name = _pg_display_identifier_path(row) if width == 2 else row[0]
        if name in seen:
            repeated = True
            continue
        seen.add(name)
        names.append(name)
    if invalid:
        error = _merge_query_error(error, f"invalid {kind} catalogue row")
    if repeated:
        error = _merge_query_error(error, f"repeated {kind} catalogue row")
    return (names if names or error is None else None), error


def _pg_database_catalogue_fields(names: list[str] | None, error: str | None) -> dict[str, Any]:
    fields: dict[str, Any] = {"database_count": len(names) if names is not None and not error else None}
    if error:
        fields.update(
            database_catalog_error=error,
            database_count_observed=len(names) if names is not None else None,
            database_count_partial=bool(names),
        )
    return fields


def _pg_selected_database(value: str | None) -> str | None:
    # Whitespace is part of a quoted PostgreSQL identifier, not a separator.
    return value if isinstance(value, str) and value else None


def _pg_query_readable_tables(sock: socket.socket) -> tuple[list[str] | None, str | None]:
    rows, error = _pg_query_rows(
        sock,
        (
            "SELECT table_schema, table_name "
            "FROM information_schema.tables "
            "WHERE table_schema NOT IN ('pg_catalog', 'information_schema') "
            "AND has_table_privilege(format('%I.%I', table_schema, table_name), 'SELECT') "
            "ORDER BY table_schema, table_name"
        ),
    )
    return _pg_catalogue_names(rows, kind="table", error=error)


def _pg_query_databases(sock: socket.socket) -> tuple[list[str] | None, str | None]:
    rows, error = _pg_query_rows(
        sock,
        ("SELECT datname FROM pg_database WHERE datistemplate = false ORDER BY datname"),
    )
    return _pg_catalogue_names(rows, kind="database", error=error)


def _pg_query_accessible_databases(sock: socket.socket) -> tuple[list[str] | None, str | None]:
    rows, error = _pg_query_rows(
        sock,
        (
            "SELECT datname "
            "FROM pg_database "
            "WHERE datistemplate = false "
            "AND datallowconn = true "
            "AND has_database_privilege(datname, 'CONNECT') "
            "ORDER BY datname"
        ),
    )
    return _pg_catalogue_names(rows, kind="database", error=error)


def _pg_quote_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _pg_quote_ident(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _pg_split_quoted(raw: str, separator: str) -> list[str] | None:
    parts: list[str] = []
    buf: list[str] = []
    in_quote = False
    idx = 0
    while idx < len(raw):
        char = raw[idx]
        if char == '"':
            if in_quote and idx + 1 < len(raw) and raw[idx + 1] == '"':
                buf.append('""')
                idx += 2
                continue
            in_quote = not in_quote
            buf.append(char)
            idx += 1
            continue
        if char == separator and not in_quote:
            parts.append("".join(buf).strip())
            buf = []
            idx += 1
            continue
        buf.append(char)
        idx += 1
    if in_quote:
        return None
    parts.append("".join(buf).strip())
    return parts


def _pg_parse_identifier_part(raw: str) -> str | None:
    value = str(raw or "").strip()
    if not value:
        return None
    if value.startswith('"') or value.endswith('"'):
        if len(value) < 2 or not (value.startswith('"') and value.endswith('"')):
            return None
        inner = value[1:-1].replace('""', '"')
        return inner if inner else None
    return value if _PG_IDENT_RE.fullmatch(value) else None


def _pg_display_identifier_path(parts: list[str]) -> str:
    display_parts: list[str] = []
    for part in parts:
        if _PG_IDENT_RE.fullmatch(part) and part == part.lower():
            display_parts.append(part)
        else:
            display_parts.append(_pg_quote_ident(part))
    return ".".join(display_parts)


def _pg_parse_identifier_path(raw_name: str) -> list[str] | None:
    split_parts = _pg_split_quoted(raw_name, ".")
    if split_parts is None or any(not part for part in split_parts):
        return None
    parsed: list[str] = []
    for part in split_parts:
        parsed_part = _pg_parse_identifier_part(part)
        if parsed_part is None:
            return None
        parsed.append(parsed_part)
    return parsed


def _pg_split_csv_identifiers(raw_values: list[str]) -> list[str]:
    values: list[str] = []
    for raw_value in raw_values:
        split_parts = _pg_split_quoted(str(raw_value), ",")
        if split_parts is None:
            values.append(str(raw_value))
        else:
            values.extend(split_parts)
    return values


def _pg_normalize_table_name(raw_name: str) -> tuple[str | None, str | None, str | None]:
    candidate = (raw_name or "").strip()
    if not candidate:
        return None, None, "empty table name"

    parts = _pg_parse_identifier_path(candidate)
    if parts is None:
        if "." not in candidate and not (candidate.startswith('"') or candidate.endswith('"')):
            return None, None, f"unsupported table identifier: {candidate}"
        return None, None, f"invalid table format: {candidate}"
    if len(parts) not in {1, 2}:
        return None, None, f"invalid table format: {candidate}"

    display = _pg_display_identifier_path(parts)
    sql_ident = ".".join(_pg_quote_ident(part) for part in parts)
    return sql_ident, display, None


def _pg_parse_table_reference(raw_name: str) -> tuple[str | None, str | None, str | None]:
    candidate = (raw_name or "").strip()
    if not candidate:
        return None, None, "empty table name"

    parts = _pg_parse_identifier_path(candidate)
    if parts is None:
        if "." not in candidate and not (candidate.startswith('"') or candidate.endswith('"')):
            return None, None, f"unsupported table identifier: {candidate}"
        return None, None, f"invalid table format: {candidate}"
    if len(parts) not in {1, 2, 3}:
        return None, None, f"invalid table format: {candidate}"

    if len(parts) == 3:
        return parts[0], _pg_display_identifier_path(parts[1:]), None
    return None, _pg_display_identifier_path(parts), None


def _pg_group_table_targets(
    table_targets: list[str],
    selected_database: str | None,
) -> tuple[list[str], dict[str | None, list[str]], str | None]:
    grouped: dict[str | None, list[str]] = {}
    normalized_targets: list[str] = []
    seen_normalized_targets: set[str] = set()

    clean_selected_database = _pg_selected_database(selected_database)
    for raw_target in table_targets:
        database_name, local_table_name, error = _pg_parse_table_reference(raw_target)
        if error or local_table_name is None:
            return [], {}, error or f"invalid table target: {raw_target}"
        if clean_selected_database and database_name and database_name != clean_selected_database:
            return (
                [],
                {},
                f"--table database prefix '{database_name}' conflicts with --database {clean_selected_database}",
            )

        bucket_key = database_name or clean_selected_database
        bucket = grouped.setdefault(bucket_key, [])
        if local_table_name not in bucket:
            bucket.append(local_table_name)

        normalized_target = (
            f"{_pg_display_identifier_path([database_name])}.{local_table_name}" if database_name else local_table_name
        )
        if normalized_target not in seen_normalized_targets:
            seen_normalized_targets.add(normalized_target)
            normalized_targets.append(normalized_target)

    return normalized_targets, grouped, None


def _pg_normalize_column_names(raw_values: list[str]) -> tuple[list[str], str | None]:
    normalized: list[str] = []
    seen: set[str] = set()
    for part in _pg_split_csv_identifiers(raw_values):
        name = _pg_parse_identifier_part(part)
        if name is None:
            return [], f"unsupported column identifier: {str(part).strip()}"
        if name in seen:
            continue
        seen.add(name)
        normalized.append(name)
    return normalized, None


def _pg_text(value: Any) -> str:
    return str(value if value is not None else "").replace("\n", "\\n")


def _pg_os_read_record_fields(
    os_read_path: str | None,
    *,
    attempted: bool = False,
    ok: bool | None = None,
    method: str | None = None,
    output: list[str] | None = None,
    error: str | None = None,
    attempts: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "os_read_path": os_read_path,
        "os_read_attempted": bool(attempted),
        "os_read_ok": ok,
        "os_read_method": method,
        "os_read_output": output,
        "os_read_error": error,
        "os_read_methods": list(attempts or []),
    }


def _pg_try_execute_command(
    sock: socket.socket, command: str, *, max_lines: int = 100
) -> tuple[list[str] | None, str | None]:
    temp_name = f"redposture_exec_{secrets.token_hex(6)}"
    temp_ident = f'"{temp_name}"'

    _, create_error = _pg_query_rows(sock, f"CREATE TEMP TABLE {temp_ident} (line text)")
    if create_error:
        return None, create_error

    _, copy_error = _pg_query_rows(sock, f"COPY {temp_ident} FROM PROGRAM {_pg_quote_literal(command)}")
    if copy_error:
        _pg_query_rows(sock, f"DROP TABLE IF EXISTS {temp_ident}")
        return None, copy_error

    rows, select_error = _pg_query_rows(sock, f"SELECT line FROM {temp_ident} LIMIT {max(1, int(max_lines))}")
    _pg_query_rows(sock, f"DROP TABLE IF EXISTS {temp_ident}")
    if select_error:
        return None, select_error

    lines: list[str] = []
    for row in rows:
        if not row:
            continue
        lines.append(_pg_text(row[0]))
    return lines, None


def _pg_try_execute_command_bytes(
    sock: socket.socket, command: str, *, max_bytes: int = DEFAULT_CAPTURE_BYTES
) -> CommandResult:
    """Capture both streams without passing arbitrary bytes through PG text."""
    nonce = secrets.token_hex(6)
    temp_ident = f'"redposture_exec_{nonce}"'
    wrapper = build_capture_command(command, nonce, max_bytes=max_bytes)
    _, create_error = _pg_query_rows(sock, f"CREATE TEMP TABLE {temp_ident} (line text)")
    if create_error:
        return CommandResult(error=create_error)
    try:
        _, copy_error = _pg_query_rows(sock, f"COPY {temp_ident} FROM PROGRAM {_pg_quote_literal(wrapper)}")
        if copy_error:
            return CommandResult(error=copy_error, outcome_unknown=True)
        rows, select_error = _pg_query_rows(sock, f"SELECT line FROM {temp_ident}")
        if select_error:
            return CommandResult(error=select_error, outcome_unknown=True)
        try:
            return parse_capture_lines(
                [str(row[0]) for row in rows if row and row[0] is not None], nonce, max_bytes=max_bytes
            )
        except ValueError as exc:
            return CommandResult(error=str(exc), outcome_unknown=True)
    finally:
        _pg_query_rows(sock, f"DROP TABLE IF EXISTS {temp_ident}")


def _pg_execute_remote_command_bytes(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str,
    password: str | None,
    database: str,
    command: str,
    tls_config: _PgTlsConfig | None = None,
    *,
    max_bytes: int = DEFAULT_CAPTURE_BYTES,
) -> CommandResult:
    """Retry connection setup only; never replay an ambiguous OS command."""
    started = time.monotonic()
    last_error = "connection failed"
    for attempt in range(max(1, retries + 1)):
        try:
            with _pg_open_socket(host, port, timeout, tls_config=tls_config) as sock:
                _pg_startup_and_auth(sock, username=username, password=password, database=database)
                try:
                    result = _pg_try_execute_command_bytes(sock, command, max_bytes=max_bytes)
                except (OSError, ConnectionError, ValueError) as exc:
                    result = CommandResult(error=str(exc), outcome_unknown=True)
                try:
                    _pg_send_terminate(sock)
                except OSError:
                    pass
                return replace(result, duration_ms=int((time.monotonic() - started) * 1000))
        except _PgAuditError as exc:
            return CommandResult(error=str(exc), duration_ms=int((time.monotonic() - started) * 1000))
        except (OSError, ValueError, ConnectionError) as exc:
            last_error = str(exc)
            if attempt < max(1, retries + 1) - 1:
                time.sleep(_retry_delay(attempt))
    return CommandResult(error=last_error, duration_ms=int((time.monotonic() - started) * 1000))


def _pg_try_query_sql(sock: socket.socket, query: str, *, max_rows: int = 500) -> tuple[list[str] | None, str | None]:
    rows, error = _pg_query_rows(sock, query)
    if error and not rows:
        return None, error

    rendered_rows: list[str] = []
    limit = max(1, int(max_rows))
    for row in rows[:limit]:
        if not row:
            rendered_rows.append("")
            continue
        rendered_rows.append(" | ".join("NULL" if value is None else _pg_text(value) for value in row))
    if len(rows) > limit:
        rendered_rows.append(f"<truncated:{len(rows) - limit}>")
    return rendered_rows, error


def _pg_try_read_server_file(
    sock: socket.socket, file_path: str
) -> tuple[list[str] | None, str | None, str | None, list[dict[str, Any]]]:
    """Read a server-side file with pg_read_file, then a large-object fallback."""

    clean_path = str(file_path or "").strip()
    attempts: list[dict[str, Any]] = []
    if not clean_path:
        return None, "empty os-read path", None, attempts

    rows, pg_read_error = _pg_query_rows(sock, f"SELECT pg_read_file({_pg_quote_literal(clean_path)})")
    if pg_read_error:
        attempts.append({"method": "pg_read_file", "ok": False, "error": pg_read_error})
    elif rows and rows[0]:
        content = rows[0][0] or ""
        attempts.append({"method": "pg_read_file", "ok": True, "error": None})
        return content.splitlines(), None, "pg_read_file", attempts
    else:
        attempts.append({"method": "pg_read_file", "ok": False, "error": "empty pg_read_file result"})

    # A14 fix: `clean_path` is a path ON THE REMOTE SERVER — the audited PG
    # process's OS, not the client's. `os.path.dirname`/`basename` follow the
    # client's separator, so a Windows-formatted path (backslashes) audited
    # from Linux/macOS was mis-parsed → wrong pg_ls_dir target and spurious
    # "did not list" warnings. Split on both separators explicitly.
    def _remote_dirname(path: str) -> str:
        marker = max(path.rfind("/"), path.rfind("\\"))
        if marker <= 0:
            return "."
        return path[:marker]

    def _remote_basename(path: str) -> str:
        marker = max(path.rfind("/"), path.rfind("\\"))
        return path[marker + 1 :] if marker >= 0 else path

    directory = _remote_dirname(clean_path)
    basename = _remote_basename(clean_path)
    # D1 fix: previous version issued `SELECT pg_switch_wal()` before every
    # read attempt as a defensive maneuver. `pg_switch_wal` forces the current
    # WAL segment to be archived on the server — a wasteful side effect for a
    # read-only probe (and it requires superuser or `pg_write_wal` membership,
    # so it fails harmlessly on lower-privileged runs but still burns a round
    # trip). Skip it; the large-object read path below is self-contained.
    dir_rows, dir_error = _pg_query_rows(
        sock,
        f"SELECT pg_ls_dir({_pg_quote_literal(directory)}, FALSE, TRUE)",
    )
    directory_warning: str | None = None
    if dir_error:
        directory_warning = f"pg_ls_dir failed: {dir_error}"
    elif basename and all((row[0] if row else None) != basename for row in dir_rows):
        directory_warning = f"pg_ls_dir did not list {basename}"

    import_rows, import_error = _pg_query_rows(sock, f"SELECT lo_import({_pg_quote_literal(clean_path)})")
    if import_error:
        parts = [f"lo_import failed: {import_error}"]
        if directory_warning:
            parts.append(directory_warning)
        error = "; ".join(parts)
        attempts.append({"method": "lo_import", "ok": False, "error": error})
        return None, _pg_read_file_error(attempts), None, attempts

    if not import_rows or not import_rows[0] or not import_rows[0][0]:
        error = "lo_import returned empty oid"
        attempts.append({"method": "lo_import", "ok": False, "error": error})
        return None, _pg_read_file_error(attempts), None, attempts

    raw_oid = str(import_rows[0][0])
    try:
        oid = int(raw_oid)
    except ValueError:
        error = f"lo_import returned invalid oid: {raw_oid}"
        attempts.append({"method": "lo_import", "ok": False, "error": error})
        return None, _pg_read_file_error(attempts), None, attempts

    get_rows, get_error = _pg_query_rows(sock, f"SELECT encode(lo_get({oid}), 'escape')")
    unlink_error: str | None = None
    _, unlink_error = _pg_query_rows(sock, f"SELECT lo_unlink({oid})")
    if get_error:
        parts = [f"lo_get failed: {get_error}"]
        if unlink_error:
            parts.append(f"lo_unlink failed: {unlink_error}")
        attempts.append({"method": "lo_import", "ok": False, "error": "; ".join(parts), "oid": oid})
        return None, _pg_read_file_error(attempts), None, attempts
    if not get_rows or not get_rows[0]:
        attempts.append({"method": "lo_import", "ok": False, "error": "empty lo_get result", "oid": oid})
        return None, _pg_read_file_error(attempts), None, attempts

    content = get_rows[0][0] or ""
    warning_parts = [
        item
        for item in (
            directory_warning,
            f"lo_unlink failed: {unlink_error}" if unlink_error else None,
        )
        if item
    ]
    attempts.append(
        {
            "method": "lo_import",
            "ok": True,
            "error": None,
            "warning": "; ".join(warning_parts) if warning_parts else None,
            "oid": oid,
        }
    )
    return content.splitlines(), None, "lo_import", attempts


def _pg_read_file_error(attempts: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for attempt in attempts:
        if attempt.get("ok") is True:
            continue
        method = str(attempt.get("method") or "unknown")
        error = str(attempt.get("error") or "failed")
        if error.startswith(f"{method} failed:") or error.startswith(f"{method}:"):
            parts.append(error)
        else:
            parts.append(f"{method} failed: {error}")
    return "; ".join(parts) if parts else "os-read failed"


def _pg_execute_remote_command(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str,
    password: str | None,
    database: str,
    command: str,
    tls_config: _PgTlsConfig | None = None,
) -> tuple[list[str] | None, str | None]:
    attempts = max(1, retries + 1)
    last_error: str | None = None
    for attempt in range(attempts):
        sock: socket.socket | None = None
        try:
            with _pg_open_socket(host, port, timeout, tls_config=tls_config) as opened_sock:
                sock = opened_sock
                _pg_startup_and_auth(sock, username=username, password=password, database=database)
                output, exec_error = _pg_try_execute_command(sock, command, max_lines=500)
                try:
                    _pg_send_terminate(sock)
                except Exception:
                    pass
                return output, exec_error
        except _PgAuditError as exc:
            return None, str(exc)
        except (OSError, ValueError, ConnectionError) as exc:
            last_error = str(exc)
            if attempt >= attempts - 1:
                break
            time.sleep(_retry_delay(attempt))
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    return None, last_error or "connection failed"


def _pg_execute_sql_query(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str,
    password: str | None,
    database: str,
    query: str,
    tls_config: _PgTlsConfig | None = None,
) -> tuple[list[str] | None, str | None]:
    attempts = max(1, retries + 1)
    last_error: str | None = None
    for attempt in range(attempts):
        sock: socket.socket | None = None
        try:
            with _pg_open_socket(host, port, timeout, tls_config=tls_config) as opened_sock:
                sock = opened_sock
                _pg_startup_and_auth(sock, username=username, password=password, database=database)
                output, query_error = _pg_try_query_sql(sock, query, max_rows=500)
                try:
                    _pg_send_terminate(sock)
                except Exception:
                    pass
                return output, query_error
        except _PgAuditError as exc:
            return None, str(exc)
        except (OSError, ValueError, ConnectionError) as exc:
            last_error = str(exc)
            if attempt >= attempts - 1:
                break
            time.sleep(_retry_delay(attempt))
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    return None, last_error or "connection failed"


def _pg_query_table_rows(
    sock: socket.socket,
    table_name: str,
    *,
    columns: list[str] | None = None,
    max_rows: int | None = None,
    discovery_collector: DiscoveryCollector | None = None,
    database_name: str | None = None,
    retain_rows: bool = True,
) -> tuple[str, list[str] | None, str | None]:
    if discovery_collector is not None:
        discovery_collector.declare_sources(
            "database_catalog", "accessible_database_catalog", "table_catalog", "table_rows"
        )
    with (
        discovery_collector.source_attempt("postgres.table_rows", scope="complete_selected_table_row_streams")
        if discovery_collector is not None
        else nullcontext() as evidence
    ):
        before = discovery_collector.partial_events if discovery_collector is not None else 0
        result = _pg_read_table_rows(
            sock,
            table_name,
            columns=columns,
            max_rows=max_rows,
            discovery_collector=discovery_collector,
            database_name=database_name,
            retain_rows=retain_rows,
        )
        error = result[2]
        if evidence is not None:
            evidence.status = 403 if error and "permission denied" in error.lower() else None
            if error is None:
                evidence.accept()
            elif discovery_collector is not None and discovery_collector.partial_events == before:
                discovery_collector.partial(
                    "postgres/table_rows", "access_denied: " + error if evidence.status == 403 else error
                )
        return result


def _pg_read_table_rows(
    sock: socket.socket,
    table_name: str,
    *,
    columns: list[str] | None = None,
    max_rows: int | None = None,
    discovery_collector: DiscoveryCollector | None = None,
    database_name: str | None = None,
    retain_rows: bool = True,
) -> tuple[str, list[str] | None, str | None]:
    sql_ident, display_name, normalize_error = _pg_normalize_table_name(table_name)
    if normalize_error or sql_ident is None or display_name is None:
        return (table_name or "").strip() or "<invalid>", None, normalize_error or "invalid table name"

    if columns:
        select_list = ", ".join(_pg_quote_ident(column) for column in columns)
    else:
        select_list = "*"
    limit_clause = ""
    if max_rows is not None:
        limit_clause = f" LIMIT {max(1, int(max_rows))}"
    query_kwargs: dict[str, Any] = {}
    if discovery_collector is not None:
        path = f"table.{database_name or '?'}.{display_name}"
        streamed_row = False
        row_ordinal = 0

        def row_location() -> dict[str, Any]:
            return {
                "source_kind": "table_row",
                "object": display_name,
                "database": database_name or "?",
                "table": display_name,
                "row_ordinal": row_ordinal,
                "locator_kind": "read_order",
            }

        def inspect_field(column: int, chunks: Iterator[bytes]) -> None:
            nonlocal streamed_row
            if column == 0:
                streamed_row = True
                with discovery_collector.source_location(row_location()):
                    discovery_collector.scan_json_chunks(path, chunks)

        def inspect_row(row: list[str | None]) -> bool | str:
            nonlocal streamed_row, row_ordinal
            location = row_location()
            row_ordinal += 1
            if streamed_row:
                streamed_row = False
                return True if discovery_collector.allowed() else "time_budget"
            if not row:
                return True
            if isinstance(row[0], DiskBackedText):
                with discovery_collector.source_location(location):
                    if discovery_collector.scan_disk_text(path, row[0]):
                        return True
                return "time_budget" if time.monotonic() >= discovery_collector.deadline else True
            raw = _pg_text(row[0])
            try:
                value = json.loads(raw)
            except ValueError:
                value = raw
            if discovery_collector.add(path, value, location=location):
                return True
            return "time_budget" if time.monotonic() >= discovery_collector.deadline else "byte_budget"

        query_kwargs = {
            "on_row": inspect_row,
            "max_data_bytes": lambda: discovery_collector.remaining if discovery_collector.allowed() else 0,
            "retain_rows": retain_rows,
            "deadline": discovery_collector.deadline,
            "stream_data_rows": True,
            "on_data_field": inspect_field,
        }
    try:
        rows, error = _pg_query_rows(
            sock,
            f"SELECT row_to_json(t)::text FROM (SELECT {select_list} FROM {sql_ident}{limit_clause}) AS t",
            **query_kwargs,
        )
    except (OSError, ValueError) as exc:
        if discovery_collector is None:
            raise
        detail = str(exc) or type(exc).__name__
        discovery_collector.partial(f"table.{database_name or '?'}.{display_name}", detail)
        return display_name, None, detail
    if discovery_collector is not None and max_rows is not None and len(rows) >= max_rows:
        discovery_collector.partial(f"table.{database_name or '?'}.{display_name}", "row_limit_reached")
    if discovery_collector is not None and error:
        reason = "access_denied: " + error if "permission denied" in error.lower() else error
        discovery_collector.partial(f"table.{database_name or '?'}.{display_name}", reason)
    if error and not rows:
        return display_name, None, error

    values: list[Any] = SpoolingValues() if discovery_collector is not None and retain_rows else []
    for row in rows:
        if not row:
            continue
        values.append(row[0] if isinstance(row[0], DiskBackedText) else _pg_text(row[0]))
    if isinstance(values, SpoolingValues):
        values.finish()
    return display_name, values, error


def _pg_query_table_row_count(
    sock: socket.socket,
    table_name: str,
) -> tuple[str, int | None, str | None]:
    sql_ident, display_name, normalize_error = _pg_normalize_table_name(table_name)
    if normalize_error or sql_ident is None or display_name is None:
        return (table_name or "").strip() or "<invalid>", None, normalize_error or "invalid table name"

    count_value, error = _pg_query_scalar_int(sock, f"SELECT COUNT(*) FROM {sql_ident}")
    if error:
        return display_name, None, error
    return display_name, count_value, None


def _pg_query_table_columns(
    sock: socket.socket,
    table_name: str,
    *,
    only_columns: list[str] | None = None,
) -> tuple[str, list[str] | None, str | None]:
    _, display_name, normalize_error = _pg_normalize_table_name(table_name)
    if normalize_error or display_name is None:
        return (table_name or "").strip() or "<invalid>", None, normalize_error or "invalid table name"

    rows, error = _pg_query_rows(
        sock,
        (
            "SELECT a.attname "
            "FROM pg_attribute a "
            f"WHERE a.attrelid = to_regclass({_pg_quote_literal(display_name)}) "
            "AND a.attnum > 0 "
            "AND NOT a.attisdropped "
            "ORDER BY a.attnum"
        ),
    )
    columns, error = _pg_catalogue_names(rows, kind="column", error=error)
    if not columns:
        return display_name, None, error or "table not found or no visible columns"

    if only_columns:
        selected = set(only_columns)
        columns = [column for column in columns if column in selected]
        if not columns:
            return display_name, None, _merge_query_error(error, "no matching columns")

    return display_name, columns, error


_PG_CONNECTION_CATALOGUES = (
    (
        "foreign_server_options",
        "pg_foreign_server",
        "srvoptions",
        "srvname",
        "SELECT pg_catalog.row_to_json(t)::text FROM ("
        "SELECT pg_catalog.current_database() AS database, oid::text AS object_id, srvname, srvoptions "
        "FROM pg_catalog.pg_foreign_server ORDER BY oid) AS t",
    ),
    (
        "user_mapping_options",
        "pg_user_mappings",
        "umoptions",
        "srvname",
        "SELECT pg_catalog.row_to_json(t)::text FROM ("
        "SELECT pg_catalog.current_database() AS database, umid::text AS object_id, "
        "srvid::text AS server_id, srvname, umuser::text AS local_role_id, usename, umoptions "
        "FROM pg_catalog.pg_user_mappings ORDER BY umid) AS t",
    ),
    (
        "subscription_conninfo",
        "pg_subscription",
        "subconninfo",
        "subname",
        "SELECT pg_catalog.row_to_json(t)::text FROM ("
        "SELECT pg_catalog.current_database() AS database, oid::text AS object_id, subname, subconninfo "
        "FROM pg_catalog.pg_subscription WHERE subdbid = ("
        "SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database()) ORDER BY oid) AS t",
    ),
)


def _pg_discover_connection_catalogues(
    sock: socket.socket, *, database_name: str, discovery_collector: DiscoveryCollector, restricted_scope: bool = False
) -> bool:
    """Inspect only visible local catalogue values on the existing actor/socket."""
    collector = discovery_collector
    collector.declare_sources(*(kind for kind, *_rest in _PG_CONNECTION_CATALOGUES))
    args = collector.ctx.args
    if (
        restricted_scope
        or getattr(collector, "_postgres_connection_catalogues_restricted_scope", False)
        or any(getattr(args, name, None) for name in ("tables", "table", "columns", "column", "sql_cmd"))
    ):
        debug = getattr(collector.ctx, "debug_emit", None)
        if callable(debug):
            debug("postgres connection catalogue scope_not_requested: explicit table/column/SQL selection")
        return True

    def partial(source: str, reason: str) -> None:
        collector.partial(source, reason)
        debug = getattr(collector.ctx, "debug_emit", None)
        if callable(debug):
            debug(f"postgres connection catalogue source={source} database={database_name} reason={reason}")

    for kind, catalogue, field_name, name_field, query in _PG_CONNECTION_CATALOGUES:
        if not collector.allowed():
            return False
        source = "postgres." + kind
        sqlstate: str | None = None
        streamed_value: Any = None
        streamed_ready = False

        def observe_error(state: str | None, _message: str) -> None:
            nonlocal sqlstate
            sqlstate = state

        def decode(chunks: Iterator[bytes]) -> Any:
            document = DiskJSONDocument(deadline=collector.deadline)
            try:
                for chunk in chunks:
                    if not collector.charge(len(chunk)):
                        raise ValueError("byte_budget")
                    document.feed(chunk)
                return document.finish()
            finally:
                document.close()

        def inspect_field(column: int, chunks: Iterator[bytes]) -> None:
            nonlocal streamed_value, streamed_ready
            if column == 0:
                streamed_value = decode(chunks)
                streamed_ready = True

        with collector.source_attempt(source, scope="visible_selected_database_connection_catalogue_rows") as evidence:

            def inspect_row(
                row: list[Any],
                *,
                source: str = source,
                catalogue: str = catalogue,
                field_name: str = field_name,
                name_field: str = name_field,
            ) -> bool | str:
                nonlocal streamed_ready, streamed_value
                try:
                    if len(row) != 1 or row[0] is None:
                        partial(source, "invalid catalogue DataRow")
                        return True
                    if streamed_ready:
                        value = streamed_value
                    elif isinstance(row[0], DiskBackedText):
                        value = decode(part.encode("utf-8") for part in row[0].iter_text_chunks())
                    elif isinstance(row[0], str):
                        value = decode(iter((row[0].encode("utf-8"),)))
                    else:
                        partial(source, "invalid catalogue JSON field")
                        return True
                    object_id = value.get("object_id") if isinstance(value, Mapping) else None
                    if (
                        not isinstance(value, Mapping)
                        or value.get("database") != database_name
                        or not isinstance(object_id, str)
                        or re.fullmatch(r"[1-9][0-9]{0,9}", object_id) is None
                        or int(object_id) > 4294967295
                        or not isinstance(value.get(name_field), str)
                        or not value[name_field]
                        or field_name not in value
                    ):
                        partial(source, "invalid or out-of-scope catalogue identity")
                        return True
                    content = value[field_name]
                    if field_name == "umoptions" and content is None:
                        partial(source, f"object {object_id}: umoptions visibility unavailable (NULL)")
                        return True
                    valid_content = (
                        isinstance(content, (str, DiskBackedText))
                        if field_name == "subconninfo"
                        else (content is None and field_name == "srvoptions")
                        or (
                            isinstance(content, list)
                            and all(isinstance(item, (str, DiskBackedText)) for item in content)
                        )
                    )
                    if not valid_content:
                        partial(source, f"object {object_id}: invalid {field_name} shape")
                        return True
                    path = f"catalog.{database_name}.pg_catalog.{catalogue}.{object_id}"
                    if not collector.add(
                        path,
                        {field_name: content},
                        charge=False,
                        location={
                            "source_kind": "connection_catalogue",
                            "object": f"pg_catalog.{catalogue}.{object_id}",
                            "database": database_name,
                            "catalogue": f"pg_catalog.{catalogue}",
                            "object_id": object_id,
                            "locator_kind": "catalogue_oid",
                        },
                    ):
                        return "time_budget" if time.monotonic() >= collector.deadline else "byte_budget"
                    evidence.accept()
                    return True
                finally:
                    streamed_value = None
                    streamed_ready = False
                    for item in row:
                        if isinstance(item, DiskBackedText):
                            item.close()

            try:
                _, error = _pg_query_rows(
                    sock,
                    query,
                    on_row=inspect_row,
                    max_data_bytes=lambda: collector.remaining if collector.allowed() else 0,
                    retain_rows=False,
                    deadline=collector.deadline,
                    stream_data_rows=True,
                    on_data_field=inspect_field,
                    on_error=observe_error,
                )
            except (OSError, ValueError) as exc:
                partial(source, str(exc) or type(exc).__name__)
                return False  # framing/transport no longer known usable; no new RPC
            if error:
                evidence.status = 403 if sqlstate == "42501" else None
                evidence.unsupported = sqlstate in {"42P01", "42703"}
                reason = f"SQLSTATE {sqlstate}: {error}" if sqlstate else error
                partial(source, "access_denied: " + reason if evidence.status == 403 else reason)
                if sqlstate is None or sqlstate.startswith("08"):
                    return False
            else:
                evidence.accept(0)  # empty catalogue != one invented object
    return True


def _pg_discover_stored_programs(
    sock: socket.socket, *, database_name: str, discovery_collector: DiscoveryCollector
) -> None:
    from .discover_routines import discover

    discover(sock, database_name=database_name, collector=discovery_collector)


def _pg_discover_connection_catalogues_retaining_prefix(
    sock: socket.socket, *, database_name: str, discovery_collector: DiscoveryCollector, restricted_scope: bool = False
) -> None:
    """Materialize completed legacy/new rows if this added phase is cancelled."""
    collector = discovery_collector
    if getattr(collector, "_postgres_connection_catalogues_cancelled", False):
        return
    try:
        framing_healthy = _pg_discover_connection_catalogues(
            sock, database_name=database_name, discovery_collector=collector, restricted_scope=restricted_scope
        )
        collector.declare_sources("stored_program_sources")
        if framing_healthy and not restricted_scope:
            _pg_discover_stored_programs(sock, database_name=database_name, discovery_collector=collector)
    except NestedSchedulerCancelled:
        # Only this added phase is caught: startup and legacy table cancellation
        # still propagate. The caller must now stop remaining DB/action RPCs.
        cast(Any, collector)._postgres_connection_catalogues_cancelled = True
        collector.partial("postgres/connection_catalogues", "cancelled")


def _merge_query_error(current: str | None, new_error: str | None) -> str | None:
    if not new_error:
        return current
    if not current:
        return new_error
    return f"{current}; {new_error}"


def _pg_display_table_name(database_name: str | None, table_name: str) -> str:
    clean_database = _pg_selected_database(database_name)
    clean_table = str(table_name or "")
    if clean_database and clean_table:
        return f"{_pg_display_identifier_path([clean_database])}.{clean_table}"
    return clean_table or "<unknown>"


def _pg_collect_database_artifacts(
    sock: socket.socket,
    *,
    database_name: str,
    include_database_prefix: bool,
    show_tables: bool,
    show_row_counts: bool,
    show_columns: bool,
    table_targets: list[str],
    table_columns: list[str],
    dump_table_rows: bool,
    dump_row_limit: int | None,
    discovery_collector: DiscoveryCollector | None = None,
    retain_dump_rows: bool = True,
) -> tuple[list[str] | None, list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], int | None, str | None]:
    query_error: str | None = None
    raw_table_names: list[str] | None = None
    table_names: list[str] | None = None

    if show_tables or (show_row_counts and not table_targets) or (dump_table_rows and not table_targets):
        with (
            discovery_collector.source_attempt(
                "postgres.table_catalog", scope="selected_database_readable_table_catalogs"
            )
            if discovery_collector is not None
            else nullcontext() as evidence
        ):
            raw_table_names, table_error = _pg_query_readable_tables(sock)
            if evidence is not None:
                evidence.status = 403 if table_error and "permission denied" in table_error.lower() else None
                if isinstance(raw_table_names, list) and not table_error:
                    evidence.accept()
            query_error = _merge_query_error(query_error, table_error)
            if discovery_collector is not None:
                if isinstance(raw_table_names, list):
                    discovery_collector.mark_accessible_source()
                if table_error:
                    discovery_collector.partial(f"database.{database_name}", table_error)
        if show_tables and isinstance(raw_table_names, list):
            if include_database_prefix:
                table_names = [_pg_display_table_name(database_name, table_name) for table_name in raw_table_names]
            else:
                table_names = [str(table_name) for table_name in raw_table_names]

    readable_tables = len(raw_table_names) if isinstance(raw_table_names, list) and not table_error else None
    table_columns_info: list[dict[str, Any]] = []
    table_row_counts: list[dict[str, Any]] = []
    table_dumps: list[dict[str, Any]] = []
    dump_targets: list[str] = table_targets if table_targets else (raw_table_names or [])
    table_columns_map: dict[str, list[str]] = {}
    row_count_targets: list[str] = table_targets if table_targets else (raw_table_names or [])

    should_collect_table_columns = bool(table_targets) and bool(show_columns)
    if should_collect_table_columns:
        for table_name in table_targets:
            columns_table, columns_rows, columns_error = _pg_query_table_columns(
                sock,
                table_name,
                only_columns=table_columns if table_columns else None,
            )
            display_table = (
                _pg_display_table_name(database_name, str(columns_table))
                if include_database_prefix
                else str(columns_table)
            )
            table_columns_info.append(
                {
                    "database": database_name,
                    "table": display_table,
                    "columns": columns_rows,
                    "error": columns_error,
                }
            )
            if isinstance(columns_rows, list) and columns_rows:
                normalized_columns = [str(column) for column in columns_rows]
                table_columns_map[table_name] = normalized_columns
                table_columns_map[str(columns_table)] = normalized_columns

    if show_row_counts:
        for table_name in row_count_targets:
            count_table, row_count, row_count_error = _pg_query_table_row_count(sock, table_name)
            table_row_counts.append(
                {
                    "database": database_name,
                    "table": (
                        _pg_display_table_name(database_name, str(count_table))
                        if include_database_prefix
                        else str(count_table)
                    ),
                    "row_count": row_count,
                    "error": row_count_error,
                }
            )

    if dump_table_rows:
        selected_dump_columns = [str(column) for column in table_columns] if table_columns else None
        for table_name in dump_targets:
            if discovery_collector is not None and not discovery_collector.allowed():
                break
            dump_columns = selected_dump_columns
            if not dump_columns and discovery_collector is None:
                cached_columns = table_columns_map.get(table_name)
                if cached_columns:
                    dump_columns = list(cached_columns)
                else:
                    columns_table, columns_rows, columns_error = _pg_query_table_columns(sock, table_name)
                    if columns_error:
                        query_error = _merge_query_error(query_error, columns_error)
                    if isinstance(columns_rows, list) and columns_rows:
                        dump_columns = [str(column) for column in columns_rows]
                        table_columns_map[table_name] = list(dump_columns)
                        table_columns_map[str(columns_table)] = list(dump_columns)
            discovery_kwargs: dict[str, Any] = {}
            if discovery_collector is not None:
                discovery_kwargs = {
                    "discovery_collector": discovery_collector,
                    "database_name": database_name,
                    "retain_rows": retain_dump_rows,
                }
            dump_table, dump_rows, dump_error = _pg_query_table_rows(
                sock,
                table_name,
                columns=table_columns if table_columns else None,
                max_rows=dump_row_limit,
                **discovery_kwargs,
            )
            table_dumps.append(
                {
                    "database": database_name,
                    "table": (
                        _pg_display_table_name(database_name, str(dump_table))
                        if include_database_prefix
                        else str(dump_table)
                    ),
                    "columns": dump_columns,
                    "rows": dump_rows,
                    "error": dump_error,
                }
            )
            if discovery_collector is not None and dump_error in {"byte_budget", "time_budget"}:
                discovery_collector.partial("budget", dump_error)
                break

    if discovery_collector is not None and database_name != getattr(
        discovery_collector, "_postgres_deferred_connection_catalogues_database", None
    ):
        _pg_discover_connection_catalogues_retaining_prefix(
            sock,
            database_name=database_name,
            discovery_collector=discovery_collector,
            restricted_scope=bool(table_targets or table_columns),
        )
    return table_names, table_columns_info, table_row_counts, table_dumps, readable_tables, query_error


def _pg_collect_database_artifacts_remote(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str,
    password: str | None,
    database_name: str,
    *,
    include_database_prefix: bool,
    show_tables: bool,
    show_row_counts: bool,
    show_columns: bool,
    table_targets: list[str],
    table_columns: list[str],
    dump_table_rows: bool,
    dump_row_limit: int | None,
    tls_config: _PgTlsConfig | None = None,
    discovery_collector: DiscoveryCollector | None = None,
    retain_dump_rows: bool = True,
) -> tuple[list[str] | None, list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], int | None, str | None]:
    attempts = max(1, retries + 1)
    last_error: str | None = None
    for attempt in range(attempts):
        sock: socket.socket | None = None
        try:
            with _pg_open_socket(host, port, timeout, tls_config=tls_config) as opened_sock:
                sock = opened_sock
                _pg_startup_and_auth(sock, username=username, password=password, database=database_name)
                result = _pg_collect_database_artifacts(
                    sock,
                    database_name=database_name,
                    include_database_prefix=include_database_prefix,
                    show_tables=show_tables,
                    show_row_counts=show_row_counts,
                    show_columns=show_columns,
                    table_targets=table_targets,
                    table_columns=table_columns,
                    dump_table_rows=dump_table_rows,
                    dump_row_limit=dump_row_limit,
                    discovery_collector=discovery_collector,
                    retain_dump_rows=retain_dump_rows,
                )
                try:
                    _pg_send_terminate(sock)
                except Exception:
                    pass
                return result
        except _PgAuditError as exc:
            return None, [], [], [], None, str(exc)
        except (OSError, ValueError, ConnectionError) as exc:
            last_error = str(exc)
            if attempt >= attempts - 1:
                break
            time.sleep(_retry_delay(attempt))
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    return None, [], [], [], None, last_error or "connection failed"


def _audit_postgres_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str | None,
    password: str | None,
    defcreds: bool,
    database: str | None,
    show_databases: bool,
    show_tables: bool,
    show_row_counts: bool,
    show_columns: bool,
    table_targets: list[str],
    table_targets_by_database: dict[str | None, list[str]],
    table_columns: list[str],
    dump_table_rows: bool,
    dump_row_limit: int | None,
    execute_command: str | None,
    sql_command: str | None,
    os_read_path: str | None = None,
    privesc_check: bool = False,
    show_databases_limit: int | None = None,
    show_tables_limit: int | None = None,
    show_columns_limit: int | None = None,
    sslmode: str = "disable",
    ssl_ca: str | None = None,
    ssl_cert: str | None = None,
    ssl_key: str | None = None,
    ssl_server_name: str | None = None,
    discover_ctx: Any | None = None,
    discover_implicit_dump: bool = False,
    session_cache: Any = None,
) -> dict[str, Any]:
    attempts = max(1, retries + 1)
    last_error: str | None = None
    show_tables_requested = bool(show_tables)
    show_row_counts_requested = bool(show_row_counts)
    implicit_table_summary = bool(table_targets) and not show_columns and not dump_table_rows
    effective_show_tables = show_tables_requested or show_row_counts_requested
    effective_show_row_counts = show_row_counts_requested or show_tables_requested or implicit_table_summary
    tls_config = _pg_tls_config(sslmode, ssl_ca, ssl_cert, ssl_key, ssl_server_name)

    provided_credentials = (password is not None or username is not None) and not defcreds
    if provided_credentials:
        effective_username = username or "postgres"
        effective_password = password
    elif defcreds:
        effective_username = username or "postgres"
        effective_password = password if password is not None else "postgres"
    else:
        effective_username = "postgres"
        effective_password = None

    for attempt in range(attempts):
        started = time.monotonic()
        try:
            from .session import session_scope

            target_database = _pg_selected_database(database)
            startup_database = target_database or "postgres"
            with session_scope(
                host,
                port,
                timeout,
                username=effective_username,
                password=effective_password,
                database=startup_database,
                tls_config=tls_config,
                cache=session_cache,
                reuse=True,
            ) as (sock, session):
                effective_table_targets_by_database = dict(table_targets_by_database)
                if table_targets and not effective_table_targets_by_database:
                    effective_table_targets_by_database = {target_database: list(table_targets)}

                discovery_collector = (
                    DiscoveryCollector(
                        "postgres",
                        discover_ctx,
                        {
                            "status": "open_no_auth"
                            if session.auth_required is False
                            else "valid_credentials"
                            if provided_credentials
                            else "weak_default_creds",
                        },
                    )
                    if discover_ctx is not None
                    else None
                )

                superuser, can_execute_commands, can_read_tables, readable_tables, query_error = (
                    _collect_postgres_privileges(sock)
                )
                implementation_fields = (
                    _pg_server_implementation(sock, session, database=startup_database)
                    if provided_credentials or defcreds
                    else {}
                )
                if discovery_collector is not None:
                    cast(Any, discovery_collector)._postgres_connection_catalogues_restricted_scope = bool(
                        table_targets or table_columns or sql_command
                    )
                    cast(Any, discovery_collector)._postgres_deferred_connection_catalogues_database = startup_database
                    discovery_collector.declare_sources(
                        "database_catalog", "accessible_database_catalog", "table_catalog", "table_rows"
                    )
                with (
                    discovery_collector.source_attempt(
                        "postgres.database_catalog", scope="selected_identity_existing_session_catalog"
                    )
                    if discovery_collector is not None
                    else nullcontext() as evidence
                ):
                    database_names_all, databases_error = _pg_query_databases(sock)
                    if evidence is not None:
                        evidence.status = (
                            403 if databases_error and "permission denied" in databases_error.lower() else None
                        )
                        if isinstance(database_names_all, list) and not databases_error:
                            evidence.accept()
                        elif discovery_collector is not None:
                            discovery_collector.partial(
                                "postgres/database_catalog",
                                "access_denied" if evidence.status == 403 else databases_error or "catalog_unavailable",
                            )
                accessible_database_names: list[str] | None = None
                accessible_databases_error: str | None = None
                database_catalogue_fields = _pg_database_catalogue_fields(database_names_all, databases_error)
                database_names = database_names_all if show_databases and isinstance(database_names_all, list) else None
                if databases_error:
                    query_error = _merge_query_error(query_error, databases_error)

                inspect_all_databases = (
                    target_database is None and not table_targets and (effective_show_tables or dump_table_rows)
                )
                if inspect_all_databases:
                    with (
                        discovery_collector.source_attempt(
                            "postgres.accessible_database_catalog", scope="CONNECT_accessible_database_catalog"
                        )
                        if discovery_collector is not None
                        else nullcontext() as evidence
                    ):
                        accessible_database_names, accessible_databases_error = _pg_query_accessible_databases(sock)
                        query_error = _merge_query_error(query_error, accessible_databases_error)
                        if evidence is not None:
                            evidence.status = (
                                403
                                if accessible_databases_error
                                and "permission denied" in accessible_databases_error.lower()
                                else None
                            )
                            if isinstance(accessible_database_names, list) and not accessible_databases_error:
                                evidence.accept()
                            elif discovery_collector is not None:
                                discovery_collector.partial(
                                    "postgres/accessible_database_catalog",
                                    "access_denied"
                                    if evidence.status == 403
                                    else accessible_databases_error or "catalog_unavailable",
                                )
                prefixed_target_databases = [key for key in effective_table_targets_by_database if key]
                if prefixed_target_databases:
                    inspection_databases = list(prefixed_target_databases)
                    if None in effective_table_targets_by_database:
                        inspection_databases.insert(0, startup_database)
                elif (
                    inspect_all_databases and isinstance(accessible_database_names, list) and accessible_database_names
                ):
                    inspection_databases = list(accessible_database_names)
                    if startup_database not in inspection_databases:
                        inspection_databases.insert(0, startup_database)
                elif inspect_all_databases:
                    inspection_databases = [startup_database]
                    if accessible_databases_error:
                        query_error = _merge_query_error(query_error, accessible_databases_error)
                else:
                    inspection_databases = [str(target_database or startup_database)]

                deduped_inspection_databases: list[str] = []
                seen_inspection_databases: set[str] = set()
                for database_name in inspection_databases:
                    candidate = _pg_selected_database(database_name)
                    if not candidate or candidate in seen_inspection_databases:
                        continue
                    seen_inspection_databases.add(candidate)
                    deduped_inspection_databases.append(candidate)
                inspection_databases = deduped_inspection_databases or [startup_database]
                include_database_prefix = len(inspection_databases) > 1

                table_names: list[str] | None = None
                table_columns_info: list[dict[str, Any]] = []
                table_row_counts: list[dict[str, Any]] = []
                table_dumps: list[dict[str, Any]] = []
                aggregated_readable_tables = 0
                aggregated_readable_known = False
                aggregated_readable_complete = not bool(inspect_all_databases and accessible_databases_error)
                startup_readable_tables = readable_tables
                startup_can_read = can_read_tables
                aggregated_readable_positive = False
                any_table_catalogue_requested = False
                used_current_session = False

                for inspection_database in inspection_databases:
                    database_table_targets = list(effective_table_targets_by_database.get(inspection_database, []))
                    if inspection_database == startup_database:
                        for local_table_target in effective_table_targets_by_database.get(None, []):
                            if local_table_target not in database_table_targets:
                                database_table_targets.append(local_table_target)
                    table_catalogue_requested = effective_show_tables or (
                        (effective_show_row_counts or dump_table_rows) and not database_table_targets
                    )
                    any_table_catalogue_requested |= table_catalogue_requested
                    if inspection_database == startup_database and not used_current_session:
                        (
                            database_table_names,
                            database_columns_info,
                            database_table_row_counts,
                            database_table_dumps,
                            database_readable_tables,
                            database_query_error,
                        ) = _pg_collect_database_artifacts(
                            sock,
                            database_name=inspection_database,
                            include_database_prefix=include_database_prefix,
                            show_tables=effective_show_tables,
                            show_row_counts=effective_show_row_counts,
                            show_columns=show_columns,
                            table_targets=database_table_targets,
                            table_columns=table_columns,
                            dump_table_rows=dump_table_rows,
                            dump_row_limit=dump_row_limit,
                            discovery_collector=discovery_collector,
                            retain_dump_rows=not discover_implicit_dump,
                        )
                        used_current_session = True
                    else:
                        (
                            database_table_names,
                            database_columns_info,
                            database_table_row_counts,
                            database_table_dumps,
                            database_readable_tables,
                            database_query_error,
                        ) = _pg_collect_database_artifacts_remote(
                            host,
                            port,
                            timeout,
                            retries,
                            effective_username,
                            effective_password,
                            inspection_database,
                            include_database_prefix=include_database_prefix,
                            show_tables=effective_show_tables,
                            show_row_counts=effective_show_row_counts,
                            show_columns=show_columns,
                            table_targets=database_table_targets,
                            table_columns=table_columns,
                            dump_table_rows=dump_table_rows,
                            dump_row_limit=dump_row_limit,
                            tls_config=tls_config,
                            discovery_collector=discovery_collector,
                            retain_dump_rows=not discover_implicit_dump,
                        )

                    query_error = _merge_query_error(query_error, database_query_error)
                    if isinstance(database_table_names, list):
                        if table_names is None:
                            table_names = []
                        table_names.extend(database_table_names)
                    if isinstance(database_columns_info, list) and database_columns_info:
                        table_columns_info.extend(database_columns_info)
                    if isinstance(database_table_row_counts, list) and database_table_row_counts:
                        table_row_counts.extend(database_table_row_counts)
                    if isinstance(database_table_dumps, list) and database_table_dumps:
                        table_dumps.extend(database_table_dumps)
                    if table_catalogue_requested:
                        observed_count = database_readable_tables
                        if observed_count is None and inspection_database == startup_database:
                            # A failed names query does not invalidate an
                            # independently completed count for this same DB.
                            if type(startup_readable_tables) is int and startup_readable_tables >= len(
                                database_table_names or []
                            ):
                                observed_count = startup_readable_tables
                            aggregated_readable_positive |= startup_can_read is True
                        if type(observed_count) is int and observed_count >= 0:
                            aggregated_readable_tables += observed_count
                            aggregated_readable_known = True
                            aggregated_readable_positive |= observed_count > 0
                        else:
                            aggregated_readable_complete = False
                        aggregated_readable_positive |= bool(database_table_names)
                    if discovery_collector is not None:
                        if getattr(discovery_collector, "_postgres_connection_catalogues_cancelled", False):
                            break
                        if database_query_error and database_query_error not in {"byte_budget", "time_budget"}:
                            discovery_collector.partial(f"database.{inspection_database}", database_query_error)
                        if any(
                            reason in {"byte_budget", "time_budget", "discover_max_bytes", "discover_time"}
                            for reason in discovery_collector.partial_reasons
                        ):
                            break

                if any_table_catalogue_requested:
                    readable_tables = (
                        aggregated_readable_tables
                        if aggregated_readable_complete and aggregated_readable_known
                        else None
                    )
                    can_read_tables = (
                        True
                        if aggregated_readable_positive
                        else False
                        if aggregated_readable_complete and aggregated_readable_known
                        else None
                    )

                dump_targets = (
                    [str(item.get("table") or "") for item in table_dumps] if dump_table_rows else table_targets
                )

                discovery_cancelled = bool(
                    discovery_collector is not None
                    and getattr(discovery_collector, "_postgres_connection_catalogues_cancelled", False)
                )

                execute_attempted = False
                execute_ok: bool | None = None
                execute_output: list[str] | None = None
                execute_error: str | None = None
                execute_result: CommandResult | None = None
                if execute_command and not discovery_cancelled:
                    execute_attempted = True
                    try:
                        execute_result = _pg_try_execute_command_bytes(sock, execute_command)
                    except (OSError, ConnectionError, ValueError, _PgAuditError) as exc:
                        execute_result = CommandResult(error=str(exc), outcome_unknown=True)
                    execute_output = result_text_lines(execute_result)
                    execute_error = execute_result.error
                    if execute_error is None and execute_result.exit_code not in (None, 0):
                        execute_error = f"exit code {execute_result.exit_code}"
                    execute_ok = execute_result.exit_code == 0 and execute_error is None

                sql_attempted = False
                sql_ok: bool | None = None
                sql_output: list[str] | None = None
                sql_error: str | None = None
                if sql_command and not discovery_cancelled:
                    sql_attempted = True
                    sql_output, sql_error = _pg_try_query_sql(sock, sql_command, max_rows=500)
                    sql_ok = sql_error is None

                os_read_attempted = False
                os_read_ok: bool | None = None
                os_read_output: list[str] | None = None
                os_read_error: str | None = None
                os_read_method: str | None = None
                os_read_methods: list[dict[str, Any]] = []
                if os_read_path and not discovery_cancelled:
                    os_read_attempted = True
                    os_read_output, os_read_error, os_read_method, os_read_methods = _pg_try_read_server_file(
                        sock,
                        os_read_path,
                    )
                    os_read_ok = os_read_error is None

                privesc_checks: list[dict[str, Any]] = []
                privesc_summary: dict[str, int] = {}
                acl_inventory: dict[str, Any] | None = None
                if privesc_check and not discovery_cancelled:
                    privesc_checks, privesc_summary = _pg_collect_privesc_checks(sock, superuser)
                    acl_inventory = _pg_collect_acl_inventory(sock)

                if discovery_collector is not None and not discovery_cancelled:
                    # A cancelled/partial streaming query can leave this socket
                    # unsynchronised. No optional action RPC may follow it.
                    _pg_discover_connection_catalogues_retaining_prefix(
                        sock, database_name=startup_database, discovery_collector=discovery_collector
                    )
                    discovery_cancelled = bool(
                        getattr(discovery_collector, "_postgres_connection_catalogues_cancelled", False)
                    )

                # trust auth (auth_required=False) means the server never asked for a
                # password — --defcreds cannot have "worked" against it. Always report
                # open_no_auth in that case so we don't fabricate a weak-password finding.
                if session.auth_required is False:
                    status = "open_no_auth"
                elif provided_credentials:
                    status = "valid_credentials"
                elif defcreds:
                    status = "weak_default_creds"
                else:
                    status = "auth_required"

                return {
                    "timestamp": utc_now_iso(),
                    "host": host,
                    "port": port,
                    "database": target_database or startup_database,
                    "auth_database": startup_database,
                    "is_postgres": True,
                    "status": status,
                    "auth_required": session.auth_required,
                    "auth_method": session.auth_method,
                    "provided_credentials": provided_credentials,
                    "provided_username": username,
                    "provided_password": password if provided_credentials else None,
                    "defcreds_enabled": defcreds,
                    "effective_username": effective_username,
                    "show_databases": show_databases,
                    "show_databases_limit": show_databases_limit,
                    "database_names": database_names,
                    **database_catalogue_fields,
                    "show_tables": effective_show_tables,
                    "show_tables_limit": show_tables_limit,
                    "show_row_counts": show_row_counts_requested or implicit_table_summary,
                    "show_columns": show_columns,
                    "show_columns_limit": show_columns_limit,
                    "table_names": table_names,
                    "table_targets": dump_targets if dump_table_rows and not table_targets else table_targets,
                    "table_columns": table_columns,
                    "table_row_counts": table_row_counts,
                    "table_dump_enabled": dump_table_rows,
                    "dump_row_limit": dump_row_limit,
                    "table_columns_info": table_columns_info,
                    "table_dumps": table_dumps,
                    **({"content_discovery": discovery_collector.result()} if discovery_collector is not None else {}),
                    **({"cancelled": True, "partial": True} if discovery_cancelled else {}),
                    "execute_command": execute_command,
                    "execute_attempted": execute_attempted,
                    "execute_ok": execute_ok,
                    "execute_output": execute_output,
                    "execute_error": execute_error,
                    **(
                        {
                            "execute_exit_code": execute_result.exit_code,
                            "execute_truncated": execute_result.truncated,
                            "execute_outcome_unknown": execute_result.outcome_unknown,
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
                    "sql_command": sql_command,
                    "sql_attempted": sql_attempted,
                    "sql_ok": sql_ok,
                    "sql_output": sql_output,
                    "sql_error": sql_error,
                    **_pg_os_read_record_fields(
                        os_read_path,
                        attempted=os_read_attempted,
                        ok=os_read_ok,
                        method=os_read_method,
                        output=os_read_output,
                        error=os_read_error,
                        attempts=os_read_methods,
                    ),
                    "privesc_check": privesc_check,
                    "privesc_checks": privesc_checks,
                    "privesc_summary": privesc_summary,
                    "acl_inventory": acl_inventory,
                    "server_version": session.server_version,
                    **_pg_startup_record_fields(session, username=effective_username, database=startup_database),
                    **implementation_fields,
                    "credential_verification": (
                        "unverified"
                        if session.auth_required is False
                        else _pg_credential_verification(session.credential_verified)
                    ),
                    "sslmode": tls_config.sslmode,
                    "tls_used": isinstance(sock, ssl.SSLSocket),
                    "superuser": superuser,
                    "can_execute_commands": can_execute_commands,
                    "can_read_tables": can_read_tables,
                    "can_read_data": _pg_effective_read_status(can_read_tables, acl_inventory),
                    "readable_tables": readable_tables,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "error": query_error,
                }

        except _PgAuditError as exc:
            target_database = _pg_selected_database(database)
            startup_database = target_database or "postgres"
            if exc.detected and exc.auth_required is True:
                status = "auth_required"
            elif exc.detected:
                status = "unknown_auth"
            else:
                status = "fail"
            return {
                "timestamp": utc_now_iso(),
                "host": host,
                "port": port,
                "database": target_database or startup_database,
                "auth_database": startup_database,
                "is_postgres": bool(exc.detected),
                "status": status,
                "auth_required": exc.auth_required,
                **_pg_startup_record_fields(exc, username=effective_username, database=startup_database),
                "credential_verification": _pg_credential_verification(exc.credential_verified, exc.error_kind),
                "auth_method": exc.auth_method,
                "sqlstate": exc.sqlstate,
                "failure_phase": exc.failure_phase or ("startup" if exc.detected else "connect"),
                "error_kind": exc.error_kind or ("startup_rejected" if exc.detected else "connection_error"),
                "provided_credentials": provided_credentials,
                "provided_username": username,
                "provided_password": password if provided_credentials else None,
                "defcreds_enabled": defcreds,
                "effective_username": effective_username,
                "show_databases": show_databases,
                "database_names": None,
                "database_count": None,
                "show_tables": effective_show_tables,
                "show_row_counts": show_row_counts_requested or implicit_table_summary,
                "show_columns": show_columns,
                "table_names": None,
                "table_targets": table_targets,
                "table_columns": table_columns,
                "table_row_counts": [],
                "table_dump_enabled": dump_table_rows,
                "dump_row_limit": dump_row_limit,
                "table_columns_info": [],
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
                **_pg_os_read_record_fields(os_read_path),
                "privesc_check": privesc_check,
                "privesc_checks": [],
                "privesc_summary": {},
                "server_version": exc.server_version,
                "superuser": None,
                "can_execute_commands": None,
                "can_read_tables": None,
                "readable_tables": None,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "error": str(exc),
            }

        except (OSError, ValueError, ConnectionError) as exc:
            last_error = str(exc)
            if attempt >= attempts - 1:
                break
            time.sleep(_retry_delay(attempt))

    return {
        "timestamp": utc_now_iso(),
        "host": host,
        "port": port,
        "database": _pg_selected_database(database) or "postgres",
        "auth_database": _pg_selected_database(database) or "postgres",
        "is_postgres": False,
        "status": "fail",
        "auth_required": None,
        "auth_method": None,
        "provided_credentials": provided_credentials,
        "provided_username": username,
        "provided_password": password if provided_credentials else None,
        "defcreds_enabled": defcreds,
        "effective_username": effective_username,
        "show_databases": show_databases,
        "show_databases_limit": show_databases_limit,
        "database_names": None,
        "database_count": None,
        "show_tables": effective_show_tables,
        "show_tables_limit": show_tables_limit,
        "show_row_counts": show_row_counts_requested or implicit_table_summary,
        "show_columns": show_columns,
        "show_columns_limit": show_columns_limit,
        "table_names": None,
        "table_targets": table_targets,
        "table_columns": table_columns,
        "table_row_counts": [],
        "table_dump_enabled": dump_table_rows,
        "dump_row_limit": dump_row_limit,
        "table_columns_info": [],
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
        **_pg_os_read_record_fields(os_read_path),
        "privesc_check": privesc_check,
        "privesc_checks": [],
        "privesc_summary": {},
        "server_version": None,
        "superuser": None,
        "can_execute_commands": None,
        "can_read_tables": None,
        "readable_tables": None,
        "elapsed_ms": None,
        "error": last_error or "connection failed",
        "failure_phase": "connect",
        "error_kind": "transport_error",
        "password_sent": False,
        "credential_verified": None,
        "credential_verification": "error",
        "startup_username": effective_username,
        "startup_database": _pg_selected_database(database) or "postgres",
    }


def _nxc_prefix(record: dict[str, Any]) -> str:
    host = _clip(str(record.get("host") or "-"), 64)
    port = str(record.get("port") or "-")
    return f"{'POSTGRES':<8}\t{host}\t{port}\t"


def _pg_effective_read_status(can_read_tables: Any, acl_inventory: Any) -> bool | None:
    if isinstance(acl_inventory, dict) and can_read_tables is not True:
        acl_records = acl_inventory.get("records")
        if isinstance(acl_records, list) and any(
            isinstance(item, dict)
            and item.get("object_type") == "column"
            and "SELECT" in str(item.get("privileges") or "").split(",")
            for item in acl_records
        ):
            can_read_tables = True
        elif acl_inventory.get("partial"):
            can_read_tables = None
    return can_read_tables if isinstance(can_read_tables, bool) else None


def _caps_suffix(record: dict[str, Any]) -> str:
    superuser = record.get("superuser")
    can_execute_commands = record.get("can_execute_commands")
    can_read_tables = _pg_effective_read_status(record.get("can_read_tables"), record.get("acl_inventory"))
    database_count = record.get("database_count")
    database_names = record.get("database_names")

    superuser_text = "True" if superuser is True else "False" if superuser is False else "unknown"
    execute_text = "True" if can_execute_commands is True else "False" if can_execute_commands is False else "unknown"
    read_tables_text = "True" if can_read_tables is True else "False" if can_read_tables is False else "unknown"
    partial = record.get("database_count_partial") is True
    resolved_database_count = database_count if type(database_count) is int and database_count >= 0 else None
    if partial:
        resolved_database_count = record.get("database_count_observed")
    elif (
        resolved_database_count is None
        and not record.get("database_catalog_error")
        and isinstance(database_names, list)
        and all(isinstance(name, str) and name for name in database_names)
        and len(set(database_names)) == len(database_names)
    ):
        resolved_database_count = len(database_names)
    databases_text = format_count_value(resolved_database_count, state="partial" if partial else None)

    parts = [
        f"(superuser:{superuser_text})",
        f"(rce:{execute_text})",
        f"(read:{read_tables_text})",
        f"(DBs:{databases_text})",
    ]
    implementation = record.get("server_implementation")
    if isinstance(implementation, dict):
        if implementation.get("product") == "PostgreSQL" and implementation.get("scope") == "sql_backend":
            parts.append("(backend:PostgreSQL)")
        elif implementation.get("product") == "PgBouncer" and implementation.get("scope") == "proxy_console":
            parts.append("(proxy:PgBouncer)")
    return " ".join(parts)


def _format_detect_record(record: dict[str, Any], output_format: str) -> str:
    auth_required = record.get("auth_required")
    auth_required_text = "True" if auth_required is True else "False" if auth_required is False else "unknown"
    version = _pg_startup_text(str(record.get("server_version") or "").strip()) or "unknown"

    if output_format == "json":
        return json.dumps(
            {
                "timestamp": record.get("timestamp"),
                "type": "detect",
                "host": record.get("host"),
                "port": record.get("port"),
                "service": "postgres",
                "detected": bool(record.get("is_postgres")),
                "auth_required": auth_required,
                "auth_method": record.get("auth_method"),
                "version": record.get("server_version"),
                "service_identity": record.get("service_identity"),
                "protocol_evidence": record.get("protocol_evidence"),
                "startup_username": record.get("startup_username"),
                "startup_database": record.get("startup_database"),
            },
            ensure_ascii=False,
        )

    return (
        f"{_nxc_prefix(record)} [*] PostgreSQL-compatible endpoint "
        f"(auth required:{auth_required_text}) (version:{version})"
    )


def _format_tables_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if not record.get("show_tables"):
        return []

    table_names = record.get("table_names")
    if not isinstance(table_names, list):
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
                    "service": "postgres",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "database": record.get("database"),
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
    row_counts_by_table: dict[str, dict[str, Any]] = {}
    table_row_counts = record.get("table_row_counts")
    if isinstance(table_row_counts, list):
        for item in table_row_counts:
            if not isinstance(item, dict):
                continue
            table_name = str(item.get("table") or "").strip()
            if table_name and table_name not in row_counts_by_table:
                row_counts_by_table[table_name] = item
    if limit is not None and len(table_names) > len(displayed_table_names):
        lines = [f"{prefix} [*] Dump Tables (showing:{len(displayed_table_names)} of {len(table_names)})"]
    else:
        lines = [f"{prefix} [*] Dump Tables"]
    for table_name in displayed_table_names:
        rendered_name = str(table_name)
        row_item = row_counts_by_table.get(rendered_name)
        if row_item is None:
            lines.append(f"{prefix} {rendered_name}")
            continue
        row_error = row_item.get("error")
        if row_error:
            lines.append(f"{prefix} {rendered_name} <error:{_pg_text(row_error)}>")
            continue
        row_count = row_item.get("row_count")
        row_count_text = format_count_value(row_count)
        lines.append(f"{prefix} {rendered_name} (Rows:{row_count_text})")
    return lines


def _format_databases_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if not record.get("show_databases"):
        return []

    database_names = record.get("database_names")
    if not isinstance(database_names, list):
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
                    "service": "postgres",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "database": record.get("database"),
                    "database_count": (None if record.get("database_count_partial") is True else len(database_names)),
                    **(
                        {
                            "database_count_partial": True,
                            "database_count_observed": record.get("database_count_observed"),
                            "database_catalog_error": record.get("database_catalog_error"),
                        }
                        if record.get("database_count_partial") is True
                        else {}
                    ),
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
    if record.get("database_count_partial") is True:
        lines[0] += " (partial:True)"
    for database_name in displayed_database_names:
        lines.append(f"{prefix} {str(database_name)}")
    return lines


def _format_table_columns_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if not record.get("show_columns"):
        return []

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
                        "service": "postgres",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "database": item.get("database") or record.get("database"),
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
        column_error = item.get("error")
        if column_error:
            lines.append(f"{prefix} <error:{_pg_text(column_error)}>")
            continue
        columns = item.get("columns")
        if isinstance(columns, list) and columns:
            column_names = [str(column_name) for column_name in columns]
            displayed_columns = limit_sequence(column_names, limit)
            if limit is not None and len(column_names) > len(displayed_columns):
                lines[-1] = (
                    f"{prefix} [*] Table Columns {table_name} (showing:{len(displayed_columns)} of {len(column_names)})"
                )
            for column_name in displayed_columns:
                lines.append(f"{prefix} {str(column_name)}")
        else:
            lines.append(f"{prefix} <no columns>")
    return lines


def _format_table_row_count_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if not record.get("show_row_counts"):
        return []
    if output_format == "txt" and record.get("show_tables"):
        return []

    table_row_counts = record.get("table_row_counts")
    if not isinstance(table_row_counts, list) or not table_row_counts:
        return []

    if output_format == "json":
        lines: list[str] = []
        for item in table_row_counts:
            if not isinstance(item, dict):
                continue
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "table_rows",
                        "service": "postgres",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "database": item.get("database") or record.get("database"),
                        "table": str(item.get("table") or ""),
                        "row_count": item.get("row_count"),
                        "error": str(item.get("error")) if item.get("error") else None,
                    },
                    ensure_ascii=False,
                )
            )
        return lines

    prefix = _nxc_prefix(record)
    selected_table_summary = bool(record.get("table_targets")) and not record.get("show_tables")
    lines = [f"{prefix} [*] Table" if selected_table_summary else f"{prefix} [*] Table Rows"]
    for item in table_row_counts:
        if not isinstance(item, dict):
            continue
        table_name = str(item.get("table") or "").strip() or "<unknown>"
        row_error = item.get("error")
        if row_error:
            lines.append(f"{prefix} {table_name} <error:{_pg_text(row_error)}>")
            continue
        row_count = item.get("row_count")
        row_count_text = format_count_value(row_count)
        row_label = "Rows" if selected_table_summary else "rows"
        lines.append(f"{prefix} {table_name} ({row_label}:{row_count_text})")
    return lines


def _format_table_dump_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if not record.get("table_dump_enabled"):
        return []
    table_dumps = record.get("table_dumps")
    if not isinstance(table_dumps, list) or not table_dumps:
        return []
    table_columns = record.get("table_columns")
    selected_columns = (
        [str(item) for item in table_columns] if isinstance(table_columns, list) and table_columns else []
    )
    columns_label = ",".join(selected_columns)
    dump_row_limit = record.get("dump_row_limit")

    if output_format == "json":
        lines: list[str] = []
        for item in table_dumps:
            if not isinstance(item, dict):
                continue
            table_name = str(item.get("table") or "")
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "table_dump",
                        "service": "postgres",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "database": item.get("database") or record.get("database"),
                        "table": table_name,
                        "columns": [str(col) for col in item.get("columns") or selected_columns or []],
                        "row_limit": dump_row_limit,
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
        header_parts: list[str] = []
        if columns_label:
            header_parts.append(f"columns:{columns_label}")
        elif item_columns:
            header_parts.append("columns:auto")
        if isinstance(dump_row_limit, int):
            header_parts.append(f"limit:{dump_row_limit}")
        if header_parts:
            lines.append(f"{prefix} [*] Dump Table {table_name} ({' '.join(header_parts)})")
        else:
            lines.append(f"{prefix} [*] Dump Table {table_name}")
        if header_columns:
            lines.append(f"{prefix} [{', '.join(header_columns)}]")

        table_error = item.get("error")
        if table_error:
            lines.append(f"{prefix} <error:{_pg_text(table_error)}>")
            continue

        table_rows = item.get("rows")
        if isinstance(table_rows, list) and table_rows:
            for table_row in table_rows:
                lines.append(f"{prefix} {_pg_text(table_row)}")
        else:
            lines.append(f"{prefix} <no rows>")
    return lines


def _format_execute_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    execute_command = record.get("execute_command")
    if not execute_command:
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
                    "service": "postgres",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "database": record.get("database"),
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
    lines = [f"{prefix} [*] Execute Command", f"{prefix} command={_pg_text(execute_command)}"]
    if isinstance(execute_output, list) and execute_output:
        for line in execute_output:
            lines.append(f"{prefix} {_pg_text(line)}")
    elif execute_ok is True:
        lines.append(f"{prefix} <no output>")
    if execute_ok is False:
        lines.append(f"{prefix} <error:{_pg_text(execute_error or 'execute failed')}>")
    elif execute_ok is None:
        lines.append(f"{prefix} <not attempted>")
    return lines


def _format_sql_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    sql_command = record.get("sql_command")
    if not sql_command:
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
                    "service": "postgres",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "database": record.get("database"),
                    "query": str(sql_command),
                    "ok": sql_ok,
                    "output": [str(item) for item in sql_output] if isinstance(sql_output, list) else [],
                    "error": str(sql_error) if sql_error else None,
                },
                ensure_ascii=False,
            )
        ]

    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [*] SQL Query", f"{prefix} query={_pg_text(sql_command)}"]
    if sql_ok is True:
        if isinstance(sql_output, list) and sql_output:
            for line in sql_output:
                lines.append(f"{prefix} {_pg_text(line)}")
        else:
            lines.append(f"{prefix} <ok>")
    elif sql_ok is False:
        lines.append(f"{prefix} <error:{_pg_text(sql_error or 'query failed')}>")
    else:
        lines.append(f"{prefix} <not attempted>")
    return lines


def _format_os_read_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    os_read_path = record.get("os_read_path")
    if not os_read_path:
        return []

    os_read_ok = record.get("os_read_ok")
    os_read_output = record.get("os_read_output")
    os_read_error = record.get("os_read_error")
    os_read_method = record.get("os_read_method")
    os_read_methods = record.get("os_read_methods")

    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "os_read_dump",
                    "service": "postgres",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "database": record.get("database"),
                    "path": str(os_read_path),
                    "ok": os_read_ok,
                    "method": str(os_read_method) if os_read_method else None,
                    "output": [str(item) for item in os_read_output] if isinstance(os_read_output, list) else [],
                    "error": str(os_read_error) if os_read_error else None,
                    "methods": os_read_methods if isinstance(os_read_methods, list) else [],
                },
                ensure_ascii=False,
            )
        ]

    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [*] OS Read", f"{prefix} path={_pg_text(os_read_path)}"]
    if os_read_method:
        lines.append(f"{prefix} method={_pg_text(os_read_method)}")
    if os_read_ok is True:
        if isinstance(os_read_output, list) and os_read_output:
            for line in os_read_output:
                lines.append(f"{prefix} {_pg_text(line)}")
        else:
            lines.append(f"{prefix} <empty file>")
    elif os_read_ok is False:
        lines.append(f"{prefix} <error:{_pg_text(os_read_error or 'os-read failed by both methods')}>")
    else:
        lines.append(f"{prefix} <not attempted>")
    return lines


def _format_privesc_detail_records(record: dict[str, Any], output_format: str, *, debug: bool = False) -> list[str]:
    if not record.get("privesc_check"):
        return []

    checks = record.get("privesc_checks")
    if not isinstance(checks, list):
        checks = []
    summary = record.get("privesc_summary") if isinstance(record.get("privesc_summary"), dict) else {}

    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "privesc_check",
                    "service": "postgres",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "database": record.get("database"),
                    "summary": summary,
                    "checks": checks,
                    "acl_inventory": record.get("acl_inventory"),
                },
                ensure_ascii=False,
            )
        ]

    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [*] PrivEsc Check"]
    if not checks:
        lines.append(f"{prefix} <no privesc checks available>")

    finding_count = 0
    for item in checks:
        if not isinstance(item, dict):
            continue
        severity = str(item.get("severity") or "UNKNOWN").upper()
        name = _pg_text(item.get("name") or item.get("id") or "check")
        description = _pg_text(item.get("description") or "")
        title = f"{name} - {description}" if description else name
        vulnerable = item.get("vulnerable")
        if debug:
            result = "True" if vulnerable is True else "False" if vulnerable is False else "unknown"
            marker = "[!]" if vulnerable is True else "[d]"
            evidence = _pg_text(item.get("evidence") or "-")
            error = _pg_text(item.get("error") or "")
            suffix = f" error={error}" if error else ""
            lines.append(f"{prefix} {marker} {severity} - {title} result:{result} evidence={evidence}{suffix}")
            if vulnerable is True:
                finding_count += 1
            continue
        if vulnerable is True:
            finding_count += 1
            lines.append(f"{prefix} [!] {severity} - {title}")
    if finding_count == 0 and checks:
        lines.append(f"{prefix} <no privesc findings>")
    acl = record.get("acl_inventory")
    if isinstance(acl, dict):
        lines.append(f"{prefix} [*] ACL Inventory (records:{acl.get('count', 0)}) (partial:{bool(acl.get('partial'))})")
        for item in acl.get("records", []):
            if isinstance(item, dict):
                lines.append(
                    f"{prefix} [!] {_pg_text(item.get('object_type'))} "
                    f"{_pg_text(item.get('object'))} ({_pg_text(item.get('privileges'))})"
                )
        if acl.get("partial"):
            lines.append(
                f"{prefix} [*] ACL inventory incomplete (errors:{len(acl.get('errors', {}))}) "
                f"(truncated:{len(acl.get('truncated', []))})"
            )
    return lines


def _format_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        payload = dict(record)
        payload.pop("provided_password", None)
        return json.dumps(payload, ensure_ascii=False)

    status = str(record.get("status") or "fail")
    prefix = _nxc_prefix(record)
    err = _clip(_pg_startup_text(record.get("error") or "-"), 72)
    attempts = record.get("attempted_credentials")
    verification = str(record.get("credential_verification") or "")
    if record.get("credential_verified") is True and record.get("startup_complete") is False:
        if isinstance(attempts, list) and len(attempts) > 1:
            return ""
        attempt = attempts[0] if isinstance(attempts, list) and attempts else None
        if not isinstance(attempt, dict):
            attempt = {
                **record,
                "username": record.get("effective_username"),
                "password": record.get("provided_password"),
            }
        username = _pg_startup_text(attempt.get("username") or "postgres")
        password = attempt.get("password")
        password_text = (
            "<no-password>" if password is None else "<empty>" if password == "" else _pg_startup_text(password)
        )
        return f"{prefix} [+] {username}:{password_text}{_pg_failed_startup_suffix(attempt)}"
    if verification in {"unavailable", "error", "unverified"} and (
        record.get("provided_credentials") or record.get("defcreds_enabled")
    ):
        if isinstance(attempts, list) and len(attempts) > 1:
            return ""
        attempt = attempts[0] if isinstance(attempts, list) and attempts else None
        if not isinstance(attempt, dict):
            attempt = {
                **record,
                "username": record.get("effective_username"),
                "password": record.get("provided_password"),
            }
        return _pg_unverified_credential_line(record, attempt)

    if status == "open_no_auth":
        return ""

    if status == "weak_default_creds":
        attempts = record.get("attempted_credentials")
        if isinstance(attempts, list) and len(attempts) > 1:
            return ""
        username = str(record.get("effective_username") or "postgres")
        default_password = next(
            (password for user, password in _POSTGRES_DEFAULT_CREDENTIALS if user == username),
            "postgres",
        )
        suffix = f" {_caps_suffix(record)}"
        return f"{prefix} [+] {username}:{default_password}{suffix}"

    if status == "valid_credentials":
        attempts = record.get("attempted_credentials")
        if isinstance(attempts, list) and len(attempts) > 1:
            return ""
        username = str(record.get("effective_username") or "postgres")
        provided_password = record.get("provided_password")
        password_text = (
            "<empty>"
            if provided_password == ""
            else str(provided_password)
            if provided_password is not None
            else "<none>"
        )
        suffix = f" {_caps_suffix(record)}"
        return f"{prefix} [+] {username}:{password_text}{suffix}"

    if status == "auth_required":
        attempts = record.get("attempted_credentials")
        if isinstance(attempts, list) and len(attempts) > 1:
            # All tried credentials failed: defer to _format_credential_attempts_records,
            # which prints one [-] line per attempted default. Empty summary is filtered out.
            return ""
        if record.get("provided_credentials"):
            username = str(record.get("effective_username") or "postgres")
            provided_password = record.get("provided_password")
            password_text = (
                "<empty>"
                if provided_password == ""
                else str(provided_password)
                if provided_password is not None
                else "<none>"
            )
            return f"{prefix} [-] {username}:{password_text}"
        elif record.get("defcreds_enabled"):
            username = str(record.get("effective_username") or "postgres")
            default_password = next(
                (password for user, password in _POSTGRES_DEFAULT_CREDENTIALS if user == username),
                "postgres",
            )
            return f"{prefix} [-] {username}:{default_password}"
        else:
            return ""

    if status == "unknown_auth":
        label = (
            "authentication unavailable"
            if record.get("error_kind") == "auth_configuration_error"
            else "startup rejected"
        )
        line = f"{prefix} [!] {label}"
        return f"{line} err={err}" if err != "-" else line

    fail_line = (
        f"{prefix} [!] post-detection check failed"
        if record.get("detection_preserved")
        else f"{prefix} [!] connection failed"
    )
    return f"{fail_line} err={err}" if err != "-" else fail_line


def _pg_startup_text(value: Any) -> str:
    return re.sub(r"[\x00-\x1f\x7f]", lambda match: f"\\u{ord(match.group()):04x}", str(value))


def _pg_unverified_credential_line(record: dict[str, Any], attempt: dict[str, Any]) -> str:
    username = _pg_startup_text(attempt.get("username") or "postgres")
    password = attempt.get("password")
    password_text = "<no-password>" if password is None else "<empty>" if password == "" else _pg_startup_text(password)
    verification = str(attempt.get("credential_verification") or "unavailable")
    reason = {
        "unknown_user": "unknown user",
        "database_unavailable": "database unavailable",
        "auth_configuration_error": "authentication unavailable",
        "auth_policy_denied": "login restricted",
        "startup_rejected": "startup rejected",
        "transport_error": "connection error",
        "connection_error": "connection error",
    }.get(str(attempt.get("error_kind") or ""))
    if reason is None:
        reason = (
            "anonymous access"
            if attempt.get("auth_required") is False
            else "connection error"
            if verification == "error"
            else "verification unavailable"
        )
    return f"{_nxc_prefix(record)} [*] {username}:{password_text} (unverified: {reason})"


def _pg_failed_startup_suffix(attempt: dict[str, Any]) -> str:
    reason = _pg_startup_text(attempt.get("error_kind") or "startup_rejected")
    error = _pg_startup_text(attempt.get("error") or "")
    return f" (startup:failed) (reason:{reason})" + (f" err={error}" if error else "")


def _format_credential_attempts_records(record: dict[str, Any], output_format: str) -> list[str]:
    """Render every credential checked by an exhaustive runtime sweep."""
    attempts = record.get("attempted_credentials")
    if not isinstance(attempts, list) or len(attempts) < 2:
        return []
    if output_format == "json":
        return []
    prefix = _nxc_prefix(record)
    lines: list[str] = []
    selected_success_rendered = False
    for attempt in attempts:
        if not isinstance(attempt, dict):
            continue
        username = str(attempt.get("username") or "postgres")
        password = attempt.get("password")
        # A13 fix: an attempt with password=None is a bare-username probe (no
        # password sent). The old fallback substituted the literal "postgres",
        # so reports claimed `postgres:postgres` was tried when in fact nothing
        # was — corrupting reproducer evidence. Emit a marker instead.
        if password is None:
            password_text = "<no-password>"
        elif password == "":
            password_text = "<empty>"
        else:
            password_text = str(password)
        status = str(attempt.get("status") or "")
        verification = str(attempt.get("credential_verification") or "")
        ok = attempt.get("credential_verified") is True or (
            verification not in {"unavailable", "error", "unverified"}
            and status in {"valid_credentials", "weak_default_creds"}
        )
        if ok:
            selected = (
                not selected_success_rendered
                and attempt.get("startup_complete") is not False
                and (not record.get("effective_username") or username == record["effective_username"])
                and (record.get("provided_password") is None or password == record["provided_password"])
            )
            capabilities = attempt_capabilities(record, attempt, selected=selected)
            suffix = f" {_caps_suffix(capabilities)}"
            selected_success_rendered = selected_success_rendered or selected
            if attempt.get("startup_complete") is False:
                suffix += _pg_failed_startup_suffix(attempt)
            lines.append(f"{prefix} [+] {username}:{password_text}{suffix}")
        elif verification in {"unavailable", "error", "unverified"} or status in {
            "unknown_auth",
            "fail",
            "open_no_auth",
        }:
            lines.append(_pg_unverified_credential_line(record, attempt))
        else:
            lines.append(f"{prefix} [-] {username}:{password_text}")
    return lines


def _postgres_extra_color_spans(_marker: str, payload: str) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    if (
        _marker == "[+]"
        and any(char.isspace() for char in payload.partition(":")[0])
        and not payload.startswith("anonymous access (")
    ):
        # SQL role names may contain whitespace. The common pair matcher
        # deliberately avoids whitespace-containing inventory labels.
        suffix = re.search(
            r" \(superuser:(?:True|False|unknown)\) \(rce:(?:True|False|unknown)\) "
            r"\(read:(?:True|False|unknown)\) \(DBs:(?:\d+\+?|unknown(?: partial)?)\)",
            payload,
        )
        if suffix is not None and ":" in payload[: suffix.start()]:
            spans.append((0, suffix.start(), "true_red"))
    unverified = payload.find(" (unverified:")
    if _marker in {"[*]", "[!]"} and unverified >= 0:
        return [*spans, (unverified, len(payload), "orange")]
    if _marker in {"[*]", "[!]"} and payload.startswith(
        ("unverified ", "credential error ", "startup rejected", "authentication unavailable")
    ):
        return [*spans, (0, len(payload), "orange")]
    if _marker == "[!]" and payload.startswith(("CRITICAL - ", "HIGH - ", "MEDIUM - ")):
        return [*spans, (0, len(payload), "orange")]
    failed_startup = payload.find(" (startup:failed)")
    if failed_startup >= 0:
        return [*spans, (failed_startup, len(payload), "orange")]
    return spans


def _render_colored_postgres_line(console: Console, line: str) -> bool:
    if render_colored_marker_line(
        console,
        line,
        tag="POSTGRES",
        regexes=((r"\((?:version|backend|proxy):[^)]+\)", "orange"),),
        booleans=(
            BooleanColorRule("superuser", unknown_color="orange"),
            BooleanColorRule("rce", unknown_color="orange"),
            BooleanColorRule("read", unknown_color="orange"),
            BooleanColorRule("partial", true_color="orange", false_color="bright_green"),
        ),
        counts=(
            CountColorRule("DBs", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("records", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("errors", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("truncated", "true_red", unknown_color="orange", zero_color="bright_green"),
        ),
        extra_spans=_postgres_extra_color_spans,
    ):
        return True
    if line.startswith("POSTGRES") and "\t" in line:
        return render_tagged_detail_line(
            console, line, tag="POSTGRES", default_color="orange", resource_counts=("Rows", "rows")
        )
    return False


def _call_audit_postgres_host_with_stage_debug(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str | None,
    password: str | None,
    defcreds: bool,
    database: str | None,
    show_databases: bool,
    show_tables: bool,
    show_row_counts: bool,
    show_columns: bool,
    table_targets: list[str],
    table_targets_by_database: dict[str | None, list[str]],
    table_columns: list[str],
    dump_table_rows: bool,
    dump_row_limit: int | None,
    execute_command: str | None,
    sql_command: str | None,
    os_read_path: str | None = None,
    privesc_check: bool = False,
    show_databases_limit: int | None = None,
    show_tables_limit: int | None = None,
    show_columns_limit: int | None = None,
    sslmode: str = "disable",
    ssl_ca: str | None = None,
    ssl_cert: str | None = None,
    ssl_key: str | None = None,
    ssl_server_name: str | None = None,
    *,
    run_deep_checks: bool,
    debug: bool,
    debug_emit: Callable[[str], None] | None,
    discover_ctx: Any | None = None,
    discover_implicit_dump: bool = False,
    session_cache: Any = None,
) -> dict[str, Any]:
    started = time.monotonic()
    record = _audit_postgres_host(
        host,
        port,
        timeout,
        retries,
        username,
        password,
        defcreds,
        database,
        show_databases if run_deep_checks else False,
        show_tables if run_deep_checks else False,
        show_row_counts if run_deep_checks else False,
        show_columns if run_deep_checks else False,
        table_targets if run_deep_checks else [],
        table_targets_by_database if run_deep_checks else {},
        table_columns if run_deep_checks else [],
        dump_table_rows if run_deep_checks else False,
        dump_row_limit if run_deep_checks else None,
        execute_command if run_deep_checks else None,
        sql_command if run_deep_checks else None,
        os_read_path if run_deep_checks else None,
        privesc_check if run_deep_checks else False,
        show_databases_limit=show_databases_limit if run_deep_checks else None,
        show_tables_limit=show_tables_limit if run_deep_checks else None,
        show_columns_limit=show_columns_limit if run_deep_checks else None,
        sslmode=sslmode,
        ssl_ca=ssl_ca,
        ssl_cert=ssl_cert,
        ssl_key=ssl_key,
        ssl_server_name=ssl_server_name,
        discover_ctx=discover_ctx if run_deep_checks else None,
        discover_implicit_dump=discover_implicit_dump,
        **({"session_cache": session_cache} if session_cache is not None else {}),
    )

    result: dict[str, Any] = dict(record)
    status = str(result.get("status") or "fail")
    is_postgres = bool(result.get("is_postgres"))
    attempts = max(1, retries + 1)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    telemetry = StageTelemetryBuilder(host=host, port=port, attempts=attempts, debug=debug, debug_emit=debug_emit)

    if attempts > 1 and status == "fail":
        telemetry.retry(_STAGE_DETECT_PROTOCOL, 1, _retry_delay(0), "error")

    detect_result = "ok" if is_postgres else ("error" if status == "fail" else "skip")
    detect_error = str(result.get("error") or "") if detect_result == "error" else None
    telemetry.stage(_STAGE_DETECT_PROTOCOL, detect_result, detect_error, 0)

    auth_error: str | None
    if is_postgres and status == "unknown_auth":
        auth_result = "partial"
        auth_error = str(result.get("error") or "startup rejected")
    else:
        auth_result = (
            "ok" if is_postgres and status in _POSTGRES_DEEP_STATUSES.union({"auth_required"}) else detect_result
        )
        auth_error = detect_error if auth_result == "error" else None
    telemetry.stage(_STAGE_AUTH_INFERENCE, auth_result, auth_error, 0)

    if run_deep_checks and status in _POSTGRES_DEEP_STATUSES:
        telemetry.stage(_STAGE_ACCESS_CAPABILITIES, "ok", None, 0)
        data_result = "error" if status == "fail" and result.get("error") else "ok"
        telemetry.stage(
            _STAGE_DATA,
            data_result,
            str(result.get("error") or "") if data_result == "error" else None,
            elapsed_ms,
        )
    else:
        skip_reason = "startup rejected" if status == "unknown_auth" else "deep checks disabled"
        telemetry.stage(_STAGE_ACCESS_CAPABILITIES, "skip", skip_reason, 0)
        telemetry.stage(_STAGE_DATA, "skip", skip_reason, 0)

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

    return telemetry.attach(result, status=status, total_ms=elapsed_ms)


def _merge_stage2_record(detect_record: dict[str, Any], deep_record: dict[str, Any]) -> dict[str, Any]:
    return merge_stage_records(detect_record, deep_record)


def _postgres_credential_runs(
    username: str | None,
    password: str | None,
    *,
    defcreds: bool,
) -> list[tuple[str | None, str | None, bool]]:
    runs: list[tuple[str | None, str | None, bool]] = []
    seen: set[tuple[str | None, str | None]] = set()

    def add(run_username: str | None, run_password: str | None, is_default: bool) -> None:
        pair = (run_username, run_password)
        if pair in seen:
            return
        seen.add(pair)
        item = (run_username, run_password, is_default)
        runs.append(item)

    if username is not None or password is not None:
        add(username, password, False)
    if defcreds:
        for default_username, default_password in _POSTGRES_DEFAULT_CREDENTIALS:
            add(default_username, default_password, True)
    if not runs:
        add(username, password, False)
    return runs


# Typed runner boundary -----------------------------------------------------
host_stage = _call_audit_postgres_host_with_stage_debug
