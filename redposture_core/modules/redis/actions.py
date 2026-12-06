"""redis audit actions and compatibility helpers."""

from __future__ import annotations

import base64
import json
import socket
import ssl as ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from ...audit_config import AuditConfig
from ...audit_models import AuditRecord
from ...clients import transport
from ...clients.tls_cache import shared_client_ssl_context
from ...console import Console
from ...detection_io import DetectCall as _DetectCall
from ...detection_io import run_sync as _run_detect_sync
from ...rendering import (
    CountColorRule,
    RegexColorRule,
    format_count_value,
    render_colored_marker_line,
    render_tagged_detail_line,
    sanitize_report_payload,
)
from ...show_limits import (
    dump_flag_enabled,
    dump_flag_limit,
    limit_metadata,
    limit_sequence,
    show_flag_enabled,
    show_flag_limit,
)
from ...stage_runtime import (
    StageTelemetryBuilder,
    merge_stage_records,
)
from ...utils import (
    utc_now_iso,
)

# Connection-error classification + framed reads are shared via the transport
# layer; bound here so module-qualified references (and the stage facade) keep working.
_is_connection_refused_error = transport.is_connection_refused
_is_timeout_error = transport.is_connection_timeout
_is_connection_refused_fail_record = transport.is_connection_refused_fail_record
_is_connection_timeout_fail_record = transport.is_connection_timeout_fail_record
_recv_exact = transport.recv_exact


_REDIS_DEFAULT_CREDENTIALS: tuple[tuple[str, str], ...] = (
    ("admin", "admin"),
    ("admin", "changeme"),
    ("admin", "password"),
    ("default", "changeme"),
    ("default", "default"),
    ("default", "password"),
    ("default", "redis"),
    ("default", "12345678"),
    ("dev", "dev"),
    ("redis", "changeme"),
    ("redis", "password"),
    ("redis", "redis"),
    ("root", "password"),
    ("root", "root"),
    ("service", "service"),
    ("test", "test"),
    ("user", "password"),
    ("user", "user"),
)


def _clip(text: str, width: int = 64) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _retry_delay(attempt_index: int) -> float:
    return min(1.50, 0.20 * (2**attempt_index))


def _encode_resp_array(parts: list[str | bytes]) -> bytes:
    payload = [f"*{len(parts)}\r\n".encode("ascii")]
    for item in parts:
        raw = item if isinstance(item, bytes) else item.encode("utf-8")
        payload.append(f"${len(raw)}\r\n".encode("ascii"))
        payload.append(raw + b"\r\n")
    return b"".join(payload)


class _RespSocket(Protocol):
    def recv(self, count: int, /) -> bytes: ...

    def sendall(self, data: bytes, /) -> None: ...


def _recv_line(sock: _RespSocket, max_len: int = 65536) -> bytes:
    return _run_detect_sync(_recv_line_detect_steps(sock, max_len))


def _recv_line_detect_steps(sock: _RespSocket, max_len: int = 65536):
    data = bytearray()
    while len(data) < max_len:
        ch = yield _DetectCall(sock.recv, (1,), {})
        if not ch:
            raise ConnectionError("unexpected EOF")
        data += ch
        if len(data) >= 2 and data[-2:] == b"\r\n":
            return bytes(data[:-2])
    raise ValueError("RESP line too long")


def _read_resp(sock: _RespSocket) -> tuple[str, Any]:
    return _run_detect_sync(_read_resp_detect_steps(sock))


def _read_resp_detect_steps(sock: _RespSocket):
    prefix = yield _DetectCall(_recv_exact, (sock, 1), {})
    if prefix == b"+":
        return ("simple", (yield _DetectCall(_recv_line, (sock,), {})).decode("utf-8", errors="replace"))
    if prefix == b"-":
        return ("error", (yield _DetectCall(_recv_line, (sock,), {})).decode("utf-8", errors="replace"))
    if prefix == b":":
        raw = (yield _DetectCall(_recv_line, (sock,), {})).decode("ascii", errors="replace")
        return ("integer", int(raw))
    if prefix == b"$":
        raw_len = (yield _DetectCall(_recv_line, (sock,), {})).decode("ascii", errors="replace")
        size = int(raw_len)
        if size < 0:
            return ("null", None)
        body = yield _DetectCall(_recv_exact, (sock, size + 2), {})
        if not body.endswith(b"\r\n"):
            raise ValueError("invalid RESP bulk")
        return ("bulk", body[:-2])
    if prefix == b"*":
        raw_len = (yield _DetectCall(_recv_line, (sock,), {})).decode("ascii", errors="replace")
        count = int(raw_len)
        if count < 0:
            return ("null", None)
        items: list[Any] = []
        for _ in range(count):
            _, item_value = yield _DetectCall(_read_resp, (sock,), {})
            items.append(item_value)
        return ("array", items)
    raise ValueError(f"unsupported RESP prefix: {prefix!r}")


def _send_cmd(sock: _RespSocket, *parts: str | bytes) -> tuple[str, Any]:
    return _run_detect_sync(_send_cmd_detect_steps(sock, *parts))


def _send_cmd_detect_steps(sock: _RespSocket, *parts: str | bytes):
    try:
        yield _DetectCall(sock.sendall, (_encode_resp_array(list(parts)),), {})
    except (BrokenPipeError, ConnectionResetError) as send_error:
        # Protected mode sends an unsolicited DENIED frame and closes. The
        # initial write can fail while that complete frame is still readable.
        if len(parts) != 1 or parts[0] not in {"PING", b"PING"}:
            raise
        try:
            response_type, response_value = yield _DetectCall(_read_resp, (sock,), {})
        except (OSError, ValueError, ConnectionError) as read_error:
            raise send_error from read_error
        if response_type == "error" and _is_protected_mode_error(str(response_value)):
            return response_type, response_value
        raise send_error
    return (yield _DetectCall(_read_resp, (sock,), {}))


def _is_protected_mode_error(message: str) -> bool:
    prefix = "DENIED Redis is running in protected mode"
    return message == prefix or message.startswith(prefix + " ") or message.startswith(prefix + ".")


def _protected_mode_metadata() -> dict[str, Any]:
    return {
        "protected_mode": True,
        "access_denied": True,
        "credential_verification_status": "unavailable",
        "credential_verification_reason": "Redis protected mode rejects non-loopback access",
    }


def _is_noauth_error(message: str) -> bool:
    upper = message.upper()
    return "NOAUTH" in upper or "AUTHENTICATION REQUIRED" in upper


def _is_noperm_error(message: str) -> bool:
    # NOPERM means the current (possibly passwordless default) user is
    # authenticated but this command is denied. It is not password evidence.
    upper = message.upper()
    return upper == "NOPERM" or upper.startswith("NOPERM ")


def _redis_info_fingerprint(response_type: str, response_value: Any) -> bool:
    if response_type != "bulk":
        return False
    if isinstance(response_value, bytes):
        text = response_value.decode("utf-8", errors="replace")
    else:
        text = str(response_value or "")
    fields = {line.partition(":")[0].strip().lower() for line in text.splitlines() if ":" in line}
    return "redis_version" in fields or "valkey_version" in fields


def _redis_server_identity(response_type: str, response_value: Any) -> tuple[str | None, str | None]:
    if response_type != "bulk":
        return None, None
    text = (
        response_value.decode("utf-8", errors="replace")
        if isinstance(response_value, bytes)
        else str(response_value or "")
    )
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, separator, value = line.partition(":")
        if separator:
            fields[key.strip().lower()] = value.strip()
    if fields.get("valkey_version"):
        return "valkey", fields["valkey_version"]
    if fields.get("redis_version"):
        return "redis", fields["redis_version"]
    return None, None


def _redis_info_arch_bits(response_value: Any) -> int | None:
    if not isinstance(response_value, (str, bytes)):
        return None
    text = response_value.decode("utf-8", errors="replace") if isinstance(response_value, bytes) else response_value
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition(":")
        if not separator or key in fields:
            return None
        fields[key] = value.strip()
    raw = fields.get("arch_bits")
    return int(raw) if raw in {"32", "64"} else None


def _capture_redis_cve_build_observation(state: RedisAuditLifecycleState, response_value: Any) -> None:
    implementation, version = _redis_server_identity("bulk", response_value)
    if not state.enum_cve or implementation != "redis" or not version:
        return
    arch_bits = _redis_info_arch_bits(response_value)
    if arch_bits not in {32, 64}:
        return
    state.cve_condition_observations["redis.32_bit_build"] = {
        "value": arch_bits == 32,
        "source": "INFO SERVER arch_bits",
        "module": "redis",
        "host": state.host,
        "port": state.port,
        "scope": "server_build",
    }


def _capture_redis_server_identity(state: RedisAuditLifecycleState) -> None:
    return _run_detect_sync(_capture_redis_server_identity_detect_steps(state))


class _IdentityProbeSocket:
    """Bound just this optional INFO probe, not discovery source contents."""

    def __init__(self, sock: Any, timeout: float) -> None:
        self.sock = sock
        self.deadline = time.monotonic() + max(0.001, timeout)
        self.remaining = 65536 + 128

    def _timeout(self) -> None:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("INFO SERVER identity probe timed out")
        self.sock.settimeout(remaining)

    def recv(self, count: int) -> bytes:
        self._timeout()
        if self.remaining <= 0:
            raise ValueError("INFO SERVER identity response exceeds 64 KiB")
        data = self.sock.recv(min(count, self.remaining))
        self.remaining -= len(data)
        return data

    def sendall(self, data: bytes) -> None:
        self._timeout()
        self.sock.sendall(data)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.sock, name)


def _capture_authenticated_redis_identity(state: RedisAuditLifecycleState, args: Any) -> None:
    from ...server_implementation import redis_implementation

    sock = state.sock
    original_timeout = state.timeout
    try:
        original_timeout = getattr(sock, "gettimeout", lambda: state.timeout)()
        kind, value = _send_cmd(_IdentityProbeSocket(sock, state.timeout), "INFO", "SERVER")
        if kind == "bulk":
            state.server_implementation = redis_implementation(value)
            if bool(getattr(args, "enum_cve", False)) or bool(getattr(args, "_spray_capabilities", False)):
                implementation, version = _redis_server_identity(kind, value)
                if implementation and version:
                    state.implementation, state.server_version = implementation, version
            _capture_redis_cve_build_observation(state, value)
        elif kind == "error":
            state.implementation_probe_error = str(value)
    except Exception as exc:
        # AUTH was already verified. Optional metadata failure must not reject
        # that credential or hand a partial RESP frame to the next command.
        state.implementation_probe_error = str(exc)
        _close_redis_lifecycle_socket(state)
    finally:
        try:
            sock.settimeout(original_timeout)
        except (AttributeError, OSError):
            pass
    if state.implementation_probe_error and state.debug_emit is not None:
        state.debug_emit(f"Redis implementation verification unavailable: {state.implementation_probe_error}")


def _capture_redis_server_identity_detect_steps(state: RedisAuditLifecycleState):
    if state.sock is None:
        return
    try:
        response_type, response_value = yield _DetectCall(_send_cmd, (state.sock, "INFO", "SERVER"), {})
    except (OSError, ValueError, ConnectionError):
        return
    implementation, version = _redis_server_identity(response_type, response_value)
    if implementation and version:
        state.implementation = implementation
        state.server_version = version
        _capture_redis_cve_build_observation(state, response_value)


def _capture_anonymous_redis_keys(state: RedisAuditLifecycleState) -> None:
    return _run_detect_sync(_capture_anonymous_redis_keys_detect_steps(state))


def _capture_anonymous_redis_keys_detect_steps(state: RedisAuditLifecycleState):
    if state.sock is None or state.auth_required is not False:
        return
    try:
        kind, value = yield _DetectCall(_send_cmd, (state.sock, "DBSIZE"), {})
        if kind == "integer" and int(value) >= 0:
            state.key_count, state.key_count_error = int(value), None
        else:
            state.key_count_error = str(value) if kind == "error" else f"unexpected DBSIZE response: {kind} {value}"
    except (OSError, ValueError, ConnectionError) as exc:
        # A confirmed PONG/INFO remains evidence even when optional counting
        # fails. Never hand a partial response to the following AUTH/data step.
        state.key_count_error = str(exc)
        _close_redis_lifecycle_socket(state)


def _confirm_redis_error_response(sock: socket.socket, message: str) -> tuple[bool, bool | None]:
    return _run_detect_sync(_confirm_redis_error_response_detect_steps(sock, message))


def _confirm_redis_error_response_detect_steps(sock: socket.socket, message: str):
    if _is_protected_mode_error(message):
        return (True, None)
    if _is_noauth_error(message):
        return (True, True)
    if _is_noperm_error(message):
        return (True, False)
    upper = message.upper()
    if "REDIS" in upper and any(marker in upper for marker in ("LOADING", "MISCONF", "BUSY")):
        return (True, None)
    info_type, info_value = yield _DetectCall(_send_cmd, (sock, "INFO", "SERVER"), {})
    if _redis_info_fingerprint(info_type, info_value):
        return (True, False)
    if info_type == "error" and _is_noauth_error(str(info_value)):
        return (True, True)
    if info_type == "error" and _is_noperm_error(str(info_value)):
        return (True, False)
    return (False, None)


def _open_redis_socket(
    host: str,
    port: int,
    timeout: float,
    *,
    use_tls: bool,
    insecure: bool = False,
    ca_file: str | None = None,
    cert_file: str | None = None,
    key_file: str | None = None,
) -> socket.socket:
    return _run_detect_sync(
        _open_redis_socket_detect_steps(
            host,
            port,
            timeout,
            use_tls=use_tls,
            insecure=insecure,
            ca_file=ca_file,
            cert_file=cert_file,
            key_file=key_file,
        )
    )


def _open_redis_socket_detect_steps(
    host: str,
    port: int,
    timeout: float,
    *,
    use_tls: bool,
    insecure: bool = False,
    ca_file: str | None = None,
    cert_file: str | None = None,
    key_file: str | None = None,
):
    sock = yield _DetectCall(socket.create_connection, ((host, port),), {"timeout": timeout})
    yield _DetectCall(sock.settimeout, (timeout,), {})
    if not use_tls:
        return sock
    try:
        context = shared_client_ssl_context(insecure=insecure, ca_file=ca_file, cert_file=cert_file, key_file=key_file)
    except ValueError:
        sock.close()
        raise
    try:
        wrapped = yield _DetectCall(context.wrap_socket, (sock,), {"server_hostname": host})
        yield _DetectCall(wrapped.settimeout, (timeout,), {})
        return wrapped
    except BaseException:
        sock.close()
        raise


def _redis_auth_verdict(auth_type: str, auth_value: Any) -> tuple[bool | None, str | None]:
    """An AUTH command failure need not reject the supplied secret."""
    if auth_type == "simple" and str(auth_value).upper() == "OK":
        return True, None
    if auth_type == "error":
        error = str(auth_value)
        if error == "WRONGPASS" or error.startswith("WRONGPASS ") or error == "ERR invalid password":
            return False, error
        return None, error
    return None, f"unexpected AUTH response: {auth_type} {auth_value}"


def _auth_with_password(sock: socket.socket, password: str) -> tuple[bool | None, str | None]:
    return _redis_auth_verdict(*_send_cmd(sock, "AUTH", password))


def _auth_with_password_once(
    sock: socket.socket,
    password: str,
    legacy_passwords_attempted: set[str] | None,
) -> tuple[bool | None, str | None]:
    if legacy_passwords_attempted is not None and password in legacy_passwords_attempted:
        return None, "legacy AUTH already attempted for this password"
    result = _auth_with_password(sock, password)
    if legacy_passwords_attempted is not None:
        legacy_passwords_attempted.add(password)
    return result


def _auth_with_user_password(sock: socket.socket, username: str, password: str) -> tuple[bool | None, str | None]:
    return _redis_auth_verdict(*_send_cmd(sock, "AUTH", username, password))


def _check_default_credentials(
    sock: socket.socket,
    username: str = "redis",
    password: str = "redis",
    *,
    legacy_passwords_attempted: set[str] | None = None,
) -> tuple[bool | None, str | None]:
    ok, err = _auth_with_user_password(sock, username, password)
    if ok:
        return True, None

    error = (err or "").lower()
    if "wrong number of arguments" in error or "syntax" in error:
        return _auth_with_password_once(sock, password, legacy_passwords_attempted)
    return ok, err


def _check_provided_credentials(
    sock: socket.socket,
    username: str | None,
    password: str | None,
    *,
    legacy_passwords_attempted: set[str] | None = None,
) -> tuple[bool | None, str | None]:
    if password is None:
        return None, None
    if username:
        ok, err = _auth_with_user_password(sock, username, password)
        if ok:
            return True, None
        error_text = str(err or "").lower()
        if "wrong number of arguments" in error_text or "syntax" in error_text:
            return _auth_with_password_once(sock, password, legacy_passwords_attempted)
        return ok, err
    return _auth_with_password_once(sock, password, legacy_passwords_attempted)


def _count_redis_keys(sock: socket.socket) -> tuple[int | None, str | None]:
    db_type, db_value = _send_cmd(sock, "DBSIZE")
    if db_type == "integer" and type(db_value) is int and db_value >= 0:
        return db_value, None
    if db_type == "error":
        return None, str(db_value)
    return None, f"unexpected DBSIZE response: {db_type} {db_value}"


class _RedisScanInterrupted(ConnectionError):
    """Transport failure with keys from completed SCAN pages only."""

    def __init__(self, keys: list[str] | None, cause: Exception) -> None:
        super().__init__(str(cause) or type(cause).__name__)
        self.keys = keys


def _scan_redis_keys(
    sock: socket.socket,
    *,
    count: int = 500,
    limit: int | None = None,
    max_rounds: int = 10000,
) -> tuple[list[str] | None, str | None]:
    cursor = "0"
    rounds = 0
    keys: list[str] = []
    seen: set[str] = set()

    while True:
        rounds += 1
        if rounds > max_rounds:
            return keys, "SCAN aborted: too many iterations"

        try:
            resp_type, resp_value = _send_cmd(sock, "SCAN", cursor, "COUNT", str(count))
        except (OSError, ValueError) as exc:
            # Keep the existing retry path, but let callers retain complete pages.
            raise _RedisScanInterrupted(keys if rounds > 1 else None, exc) from exc
        if resp_type != "array" or not isinstance(resp_value, list) or len(resp_value) != 2:
            return keys if keys else None, f"unexpected SCAN response: {resp_type} {resp_value}"

        next_cursor = _format_redis_text(resp_value[0] if resp_value[0] is not None else "0")
        batch = resp_value[1]
        if not isinstance(batch, list):
            return keys if keys else None, f"unexpected SCAN keys payload: {type(batch).__name__}"

        for item in batch:
            key = _format_redis_text(item)
            if key in seen:
                continue
            seen.add(key)
            keys.append(key)
            if limit is not None and len(keys) >= limit:
                return keys, None

        cursor = next_cursor
        if cursor == "0":
            break

    return keys, None


# Upper bound on SCAN iterations for a streaming dump. Termination is normally the
# cursor returning to "0"; this is only a guard against a server that never converges
# (1M rounds * COUNT 500 ~= 500M keys, far above any realistic keyspace).
_DUMP_MAX_SCAN_ROUNDS = 1_000_000


def _stream_dump_redis_keys(
    sock: socket.socket,
    *,
    batch: int,
    delay_ms: int,
    limit: int | None = None,
    count: int = 500,
) -> tuple[list[dict[str, str | None]], str | None]:
    """Dump key values gradually, one SCAN page at a time.

    Instead of scanning the whole keyspace, sorting it, then dumping every value in one
    burst, this interleaves enumeration and value reads: SCAN until ``batch`` keys are
    buffered, dump that page, pause ``delay_ms`` milliseconds, then continue from the same
    cursor. This paces the load on the server (so large keyspaces are less likely to knock
    it over) and buffers value reads one page at a time. A raw-key set deduplicates SCAN
    repeats across pages. Sorting is
    therefore per page rather than global. ``limit`` caps the total number of dumped
    entries; ``None`` dumps everything.
    """
    page_size = max(1, batch)
    delay_seconds = max(0, delay_ms) / 1000.0
    entries: list[dict[str, str | None]] = []
    pending: list[str | bytes] = []
    seen: set[bytes] = set()
    cursor = "0"
    rounds = 0
    stream_error: str | None = None

    def _flush_page(keys_page: list[str | bytes]) -> bool:  # returns True when the total cap is reached
        nonlocal stream_error
        for key_name in sorted(keys_page, key=_format_redis_text):
            value_text: str | None = None
            value_error = stream_error
            if value_error is None:
                try:
                    value_text, value_error = _dump_redis_key_value(sock, key_name)
                except (OSError, ValueError) as exc:
                    stream_error = value_error = str(exc) or type(exc).__name__
            display_name = _format_redis_text(key_name)
            if value_error:
                entries.append(_redis_kv_entry(display_name, error=_format_redis_text(value_error)))
            else:
                entries.append(_redis_kv_entry(display_name, value_text))
            if stream_error:
                return True
            if limit is not None and len(entries) >= limit:
                return True
        return False

    def _scan_failed(error: str) -> tuple[list[dict[str, str | None]], str]:
        # A failed enumeration does not invalidate keys already discovered.
        if pending:
            _flush_page(pending)
        return entries, error

    while True:
        rounds += 1
        if rounds > _DUMP_MAX_SCAN_ROUNDS:
            return _scan_failed("SCAN aborted: too many iterations")

        try:
            resp_type, resp_value = _send_cmd(sock, "SCAN", cursor, "COUNT", str(count))
        except (OSError, ValueError) as exc:
            stream_error = str(exc) or type(exc).__name__
            return _scan_failed(stream_error)
        if resp_type != "array" or not isinstance(resp_value, list) or len(resp_value) != 2:
            return _scan_failed(f"unexpected SCAN response: {resp_type} {resp_value}")

        next_cursor = _format_redis_text(resp_value[0] if resp_value[0] is not None else "0")
        scan_batch = resp_value[1]
        if not isinstance(scan_batch, list):
            return _scan_failed(f"unexpected SCAN keys payload: {type(scan_batch).__name__}")

        for item in scan_batch:
            key = item if isinstance(item, bytes) else str(item)
            identity = key if isinstance(key, bytes) else key.encode("utf-8")
            if identity not in seen:
                seen.add(identity)
                pending.append(key)
        cursor = next_cursor

        while len(pending) >= page_size:
            page = pending[:page_size]
            del pending[:page_size]
            if _flush_page(page):
                return entries, stream_error
            if stream_error:
                return _scan_failed(stream_error)
            if delay_seconds > 0:
                time.sleep(delay_seconds)

        if cursor == "0":
            break

    if pending:
        _flush_page(pending)
    return entries, stream_error


def _format_redis_text(value: Any) -> str:
    if isinstance(value, bytes):
        try:
            text = value.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            text = "base64:" + base64.b64encode(value).decode("ascii")
    else:
        text = str(value if value is not None else "")
    return text.replace("\n", "\\n")


def _redis_kv_entry(key: str, value: str | None = None, *, error: str | None = None) -> dict[str, str | None]:
    return {"key": str(key), "value": value, "error": error}


def _redis_kv_entry_text(entry: Any) -> str:
    if isinstance(entry, dict):
        key = str(entry.get("key") or "")
        error = entry.get("error")
        if error:
            return f"{key}:<error:{_format_redis_text(error)}>"
        return f"{key}:{_format_redis_text(entry.get('value'))}"
    return str(entry)


def _pairwise(items: list[Any]) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    idx = 0
    while idx + 1 < len(items):
        pairs.append((_format_redis_text(items[idx]), _format_redis_text(items[idx + 1])))
        idx += 2
    return pairs


def _dump_redis_key_value(sock: socket.socket, key: str | bytes) -> tuple[str, str | None]:
    def value_command(*parts: str | bytes) -> tuple[str, Any]:
        return _send_cmd(sock, *parts)

    key_type_type, key_type_value = _send_cmd(sock, "TYPE", key)
    if key_type_type == "error":
        return "<error>", str(key_type_value)
    key_type = _format_redis_text(key_type_value).strip().lower()
    if not key_type:
        return "<unknown>", None
    if key_type == "none":
        return "<not found>", None

    if key_type == "string":
        value_type, value = value_command("GET", key)
        if value_type == "error":
            return "<error>", str(value)
        if value_type == "null":
            return "<nil>", None
        return _format_redis_text(value), None

    if key_type == "hash":
        value_type, value = value_command("HGETALL", key)
        if value_type == "error":
            return "<error>", str(value)
        if value_type == "array" and isinstance(value, list):
            pairs = _pairwise(value)
            if not pairs:
                return "<empty-hash>", None
            return ",".join(f"{field}={field_value}" for field, field_value in pairs), None
        return f"<{key_type}>", None

    if key_type == "list":
        value_type, value = value_command("LRANGE", key, "0", "-1")
        if value_type == "error":
            return "<error>", str(value)
        if value_type == "array" and isinstance(value, list):
            return ",".join(_format_redis_text(item) for item in value), None
        return f"<{key_type}>", None

    if key_type == "set":
        value_type, value = value_command("SMEMBERS", key)
        if value_type == "error":
            return "<error>", str(value)
        if value_type == "array" and isinstance(value, list):
            members = sorted(_format_redis_text(item) for item in value)
            return ",".join(members), None
        return f"<{key_type}>", None

    if key_type == "zset":
        value_type, value = value_command("ZRANGE", key, "0", "-1", "WITHSCORES")
        if value_type == "error":
            return "<error>", str(value)
        if value_type == "array" and isinstance(value, list):
            pairs = _pairwise(value)
            if not pairs:
                return "<empty-zset>", None
            return ",".join(f"{member}={score}" for member, score in pairs), None
        return f"<{key_type}>", None

    if key_type == "stream":
        value_type, value = _send_cmd(sock, "XLEN", key)
        if value_type == "error":
            return "<error>", str(value)
        if value_type == "integer":
            return f"stream_len={value}", None
        return "<stream>", None

    return f"<type:{key_type}>", None


@dataclass
class RedisAuditLifecycleState:
    host: str
    port: int
    timeout: float
    retries: int
    debug: bool
    debug_emit: Callable[[str], None] | None
    started: float
    sock: Any = None
    selected_sock: Any = None
    is_redis: bool = False
    protected_mode: bool = False
    auth_required: bool | None = None
    status: str = "fail"
    error: str | None = None
    default_credentials: bool | None = False
    default_credentials_attempted: bool = False
    defcreds_enabled: bool = False
    provided_credentials: bool = False
    provided_username: str | None = None
    provided_password: str | None = None
    provided_credentials_ok: bool | None = None
    credential_verification_status: str | None = None
    credential_verification_reason: str | None = None
    show_keys: bool = False
    show_keys_limit: int | None = None
    dump_keys: bool = False
    dump_keys_limit: int | None = None
    query_key: str | None = None
    key_count: int | None = None
    key_count_error: str | None = None
    keys: list[str] | None = None
    keys_error: str | None = None
    key_values: list[str] | None = None
    key_value_entries: list[dict[str, str | None]] | None = None
    dump_error: str | None = None
    query_key_value: str | None = None
    query_key_entry: dict[str, str | None] | None = None
    discovery_data: dict[str, Any] | None = None
    active_username: str | None = None
    active_password: str | None = None
    active_source: str = "anonymous"
    auth_attempts_used: int = 0
    data_attempts_used: int = 0
    legacy_auth_passwords_attempted: set[str] = field(default_factory=set)
    use_tls: bool = False
    insecure: bool = False
    tls_ca: str | None = None
    tls_cert: str | None = None
    tls_key: str | None = None
    transport_mode: str = "plaintext"
    implementation: str | None = None
    server_version: str | None = None
    server_implementation: dict[str, str] | None = None
    implementation_probe_error: str | None = None
    enum_cve: bool = False
    cve_condition_observations: dict[str, dict[str, Any]] = field(default_factory=dict)


class _RedisAuthenticationRejected(Exception):
    pass


def _close_redis_lifecycle_socket(state: RedisAuditLifecycleState) -> None:
    sock = state.sock
    state.sock = None
    close = getattr(sock, "close", None)
    if callable(close):
        try:
            close()
        except OSError:
            pass


def _open_redis_lifecycle_socket(state: RedisAuditLifecycleState) -> None:
    return _run_detect_sync(_open_redis_lifecycle_socket_detect_steps(state))


def _open_redis_lifecycle_socket_detect_steps(state: RedisAuditLifecycleState):
    state.sock = yield _DetectCall(
        _open_redis_socket,
        (state.host, state.port, state.timeout),
        {
            "use_tls": state.use_tls,
            "insecure": state.insecure,
            "ca_file": state.tls_ca,
            "cert_file": state.tls_cert,
            "key_file": state.tls_key,
        },
    )
    state.transport_mode = "tls" if state.use_tls else "plaintext"


def redis_lifecycle_state_factory(ctx: Any) -> RedisAuditLifecycleState:
    cfg = AuditConfig.from_namespace(ctx.args)
    target_scheme = str(getattr(getattr(ctx, "target", None), "scheme", "") or "").lower()
    use_tls = bool(
        getattr(ctx.args, "tls", False)
        or getattr(ctx.args, "tls_ca", None)
        or getattr(ctx.args, "tls_cert", None)
        or getattr(ctx.args, "tls_key", None)
        or target_scheme in {"rediss", "tls"}
    )
    return RedisAuditLifecycleState(
        host=str(ctx.host),
        port=int(ctx.port),
        timeout=float(cfg.timeout),
        retries=int(cfg.retries),
        debug=bool(cfg.debug),
        debug_emit=ctx.debug_emit,
        started=time.monotonic(),
        defcreds_enabled=bool(getattr(ctx.args, "defcreds", False)),
        use_tls=use_tls,
        insecure=not bool(getattr(ctx.args, "tls_ca", None)),
        tls_ca=str(getattr(ctx.args, "tls_ca", "") or "").strip() or None,
        tls_cert=str(getattr(ctx.args, "tls_cert", "") or "").strip() or None,
        tls_key=str(getattr(ctx.args, "tls_key", "") or "").strip() or None,
        transport_mode="tls" if use_tls else "plaintext",
        enum_cve=bool(getattr(ctx.args, "enum_cve", False)),
    )


def close_redis_lifecycle_state(state: Any) -> None:
    if isinstance(state, RedisAuditLifecycleState):
        _close_redis_lifecycle_socket(state)
        selected_sock = state.selected_sock
        state.selected_sock = None
        close = getattr(selected_sock, "close", None)
        if callable(close):
            try:
                close()
            except OSError:
                pass


def _redis_lifecycle_record(state: RedisAuditLifecycleState, *, include_data: bool) -> AuditRecord:
    elapsed_ms = int((time.monotonic() - state.started) * 1000)
    payload: dict[str, Any] = {
        "timestamp": utc_now_iso(),
        "host": state.host,
        "port": state.port,
        "module": "redis",
        "service": "redis",
        "is_redis": state.is_redis,
        "status": state.status,
        "auth_required": state.auth_required,
        "default_credentials": state.default_credentials,
        "provided_credentials": state.provided_credentials,
        "provided_username": state.provided_username,
        "provided_password": state.provided_password if state.provided_credentials else None,
        "provided_credentials_ok": state.provided_credentials_ok,
        "effective_username": state.active_username,
        "effective_password": state.active_password,
        "defcreds_enabled": state.defcreds_enabled,
        "default_credentials_attempted": state.default_credentials_attempted,
        "show_keys": state.show_keys if include_data else False,
        "show_keys_limit": state.show_keys_limit if include_data else None,
        "dump_keys": state.dump_keys if include_data else False,
        "query_key": state.query_key if include_data else None,
        "key_count": state.key_count
        if include_data or state.auth_required is False or state.status in {"valid_credentials", "weak_default_creds"}
        else None,
        "key_count_error": state.key_count_error
        if include_data or state.auth_required is False or state.status in {"valid_credentials", "weak_default_creds"}
        else None,
        "keys": state.keys if include_data else None,
        **({"keys_error": state.keys_error} if include_data and state.keys_error is not None else {}),
        "key_values": state.key_values if include_data else None,
        "key_value_entries": state.key_value_entries if include_data else None,
        "dump_error": state.dump_error if include_data else None,
        "query_key_value": state.query_key_value if include_data else None,
        "query_key_entry": state.query_key_entry if include_data else None,
        "elapsed_ms": elapsed_ms,
        "error": state.error,
        "transport_mode": state.transport_mode,
        "implementation": state.implementation,
        "server_version": state.server_version,
        "redis_version": state.server_version if state.implementation == "redis" else None,
        "valkey_version": state.server_version if state.implementation == "valkey" else None,
        "tls_client_cert_used": bool(state.use_tls and state.tls_cert and state.tls_key),
    }
    if state.enum_cve and state.cve_condition_observations:
        payload["cve_condition_observations"] = dict(state.cve_condition_observations)
    if state.protected_mode:
        payload.update(_protected_mode_metadata())
    if state.credential_verification_status is not None:
        payload["credential_verification_status"] = state.credential_verification_status
        payload["credential_verification_reason"] = state.credential_verification_reason
        if state.debug and state.debug_emit is not None:
            state.debug_emit(f"Redis authentication unverified: {state.credential_verification_reason}")
    if state.server_implementation is not None:
        payload["server_implementation"] = dict(state.server_implementation)
    if state.implementation_probe_error is not None:
        payload["implementation_probe_error"] = state.implementation_probe_error
    attempts = max(1, state.retries + 1)
    telemetry = StageTelemetryBuilder(
        host=state.host,
        port=state.port,
        attempts=attempts,
        debug=state.debug,
        debug_emit=state.debug_emit,
    )
    detect_result = "ok" if state.is_redis else "error"
    telemetry.stage("detect_protocol", detect_result, state.error if detect_result == "error" else None, 0)
    auth_result = (
        "ok"
        if state.status in _REDIS_DEEP_STATUSES.union({"auth_required"})
        else ("error" if state.status == "fail" else "skip")
    )
    telemetry.stage(
        "auth_inference_credentials",
        auth_result,
        state.error if auth_result == "error" else None,
        0,
    )
    if include_data and state.status in _REDIS_DEEP_STATUSES:
        telemetry.stage("access_capabilities", "ok", None, 0)
        telemetry.stage("data", "error" if state.error else "ok", state.error, elapsed_ms)
    else:
        telemetry.stage("access_capabilities", "skip", "deep checks disabled", 0)
        telemetry.stage("data", "skip", "deep checks disabled", 0)
    if include_data and state.discovery_data is not None:
        payload.update(state.discovery_data)
    payload = telemetry.attach(payload, status=state.status, total_ms=elapsed_ms)
    payload["attempts"] = 1
    payload["max_attempts"] = attempts
    return AuditRecord.from_mapping(payload, module="redis", service="redis")


def redis_detect_hook(ctx: Any) -> AuditRecord:
    return _run_detect_sync(_redis_detect_hook_detect_steps(ctx))


def _redis_detect_hook_detect_steps(ctx: Any):
    state = ctx.lifecycle_state
    if not isinstance(state, RedisAuditLifecycleState):
        raise TypeError("redis lifecycle state is missing")
    attempts = max(1, state.retries + 1)
    last_error: str | None = None
    for attempt in range(attempts):
        try:
            yield _DetectCall(_open_redis_lifecycle_socket, (state,), {})
            ping_type, ping_value = yield _DetectCall(_send_cmd, (state.sock, "PING"), {})
            if ping_type == "simple" and str(ping_value).upper() == "PONG":
                state.is_redis = True
                state.auth_required = False
                state.status = "open_no_auth"
                state.error = None
                yield _DetectCall(_capture_redis_server_identity, (state,), {})
                yield _DetectCall(_capture_anonymous_redis_keys, (state,), {})
                return _redis_lifecycle_record(state, include_data=False)
            if ping_type == "error":
                confirmed, auth_required = yield _DetectCall(
                    _confirm_redis_error_response, (state.sock, str(ping_value)), {}
                )
                if confirmed:
                    state.is_redis = True
                    state.protected_mode = _is_protected_mode_error(str(ping_value))
                    state.auth_required = auth_required
                    state.status = (
                        "auth_required"
                        if auth_required is True
                        else "open_no_auth"
                        if auth_required is False
                        else "unknown_auth"
                    )
                    state.error = None
                    if state.protected_mode:
                        _close_redis_lifecycle_socket(state)
                    elif state.auth_required is False:
                        yield _DetectCall(_capture_anonymous_redis_keys, (state,), {})
                    return _redis_lifecycle_record(state, include_data=False)
            state.is_redis = False
            state.auth_required = None
            state.status = "fail"
            state.error = f"unexpected PING response: {ping_type} {ping_value}"
            if not state.is_redis:
                _close_redis_lifecycle_socket(state)
            return _redis_lifecycle_record(state, include_data=False)
        except (OSError, ValueError, ConnectionError) as exc:
            last_error = str(exc)
            _close_redis_lifecycle_socket(state)
            if attempt < attempts - 1:
                yield _DetectCall(time.sleep, (_retry_delay(attempt),), {})
    state.is_redis = False
    state.auth_required = None
    state.status = "fail"
    state.error = last_error or "connection failed"
    return _redis_lifecycle_record(state, include_data=False)


def redis_auth_hook(ctx: Any, _detect_record: AuditRecord) -> AuditRecord:
    state = ctx.lifecycle_state
    if not isinstance(state, RedisAuditLifecycleState):
        raise TypeError("redis lifecycle state is missing")
    if not state.is_redis:
        return _redis_lifecycle_record(state, include_data=False)
    if state.protected_mode:
        return _redis_lifecycle_record(state, include_data=False)
    credential = ctx.credential
    exhaustive_credentials = bool(getattr(ctx.args, "defcreds", False))
    state.server_implementation = None
    state.implementation_probe_error = None
    state.cve_condition_observations = {}
    state.credential_verification_status = None
    state.credential_verification_reason = None
    if credential.username is None and credential.password is None:
        state.status = "open_no_auth" if state.auth_required is False else "auth_required"
        return _redis_lifecycle_record(state, include_data=False)

    state.key_count = None
    state.key_count_error = None
    state.default_credentials = False
    state.provided_credentials_ok = None
    state.provided_credentials = credential.source != "default"
    state.provided_username = credential.username
    state.provided_password = credential.password

    attempts = max(1, state.retries + 1)
    last_error: str | None = None
    for attempt in range(attempts):
        state.auth_attempts_used = attempt + 1
        try:
            if state.sock is None:
                _open_redis_lifecycle_socket(state)
            if credential.source == "default":
                state.default_credentials_attempted = True
                if credential.username == "redis" and credential.password == "redis":
                    default_ok, default_error = _check_default_credentials(
                        state.sock,
                        legacy_passwords_attempted=state.legacy_auth_passwords_attempted,
                    )
                else:
                    default_ok, default_error = _check_default_credentials(
                        state.sock,
                        credential.username or "",
                        credential.password or "",
                        legacy_passwords_attempted=state.legacy_auth_passwords_attempted,
                    )
                state.default_credentials = default_ok
                if default_ok is None:
                    state.status = "verification_unavailable"
                    state.error = default_error or "AUTH verifier unavailable"
                    state.credential_verification_status = "unverified"
                    state.credential_verification_reason = state.error
                    _close_redis_lifecycle_socket(state)
                    return _redis_lifecycle_record(state, include_data=False)
                if default_ok:
                    state.status = "weak_default_creds"
                    state.error = None
                    if exhaustive_credentials:
                        try:
                            state.key_count, state.key_count_error = _count_redis_keys(state.sock)
                        except (OSError, ValueError, ConnectionError) as exc:
                            state.key_count_error = str(exc)
                    _capture_authenticated_redis_identity(state, ctx.args)
                    if not exhaustive_credentials:
                        state.active_username = credential.username
                        state.active_password = credential.password
                        state.active_source = "default"
                    elif state.active_source == "anonymous":
                        state.selected_sock = state.sock
                        state.sock = None
                        state.active_username = credential.username
                        state.active_password = credential.password
                        state.active_source = "default"
                    else:
                        _close_redis_lifecycle_socket(state)
                else:
                    state.status = "invalid_credentials_anonymous" if state.auth_required is False else "auth_required"
                    state.error = default_error
                    if state.selected_sock is not None:
                        _close_redis_lifecycle_socket(state)
                return _redis_lifecycle_record(state, include_data=False)

            state.provided_credentials = True
            state.provided_username = credential.username
            state.provided_password = credential.password
            provided_ok, provided_error = _check_provided_credentials(
                state.sock,
                credential.username,
                credential.password,
                legacy_passwords_attempted=state.legacy_auth_passwords_attempted,
            )
            state.provided_credentials_ok = provided_ok
            if provided_ok is None:
                state.status = "verification_unavailable"
                state.error = provided_error or "AUTH verifier unavailable"
                state.credential_verification_status = "unverified"
                state.credential_verification_reason = state.error
                _close_redis_lifecycle_socket(state)
                return _redis_lifecycle_record(state, include_data=False)
            if provided_ok:
                state.status = "valid_credentials"
                state.error = None
                if exhaustive_credentials:
                    try:
                        state.key_count, state.key_count_error = _count_redis_keys(state.sock)
                    except (OSError, ValueError, ConnectionError) as exc:
                        state.key_count_error = str(exc)
                _capture_authenticated_redis_identity(state, ctx.args)
                if not exhaustive_credentials:
                    state.active_username = credential.username
                    state.active_password = credential.password
                    state.active_source = credential.source
                elif state.active_source == "anonymous":
                    state.selected_sock = state.sock
                    state.sock = None
                    state.active_username = credential.username
                    state.active_password = credential.password
                    state.active_source = credential.source
                else:
                    _close_redis_lifecycle_socket(state)
            else:
                state.status = "invalid_credentials_anonymous" if state.auth_required is False else "auth_required"
                state.error = provided_error
                if state.selected_sock is not None:
                    _close_redis_lifecycle_socket(state)
            return _redis_lifecycle_record(state, include_data=False)
        except (OSError, ValueError, ConnectionError) as exc:
            last_error = str(exc)
            _close_redis_lifecycle_socket(state)
            if attempt < attempts - 1:
                time.sleep(_retry_delay(attempt))
    state.status = "fail"
    state.error = last_error or "authentication request failed"
    state.credential_verification_status = "unverified"
    state.credential_verification_reason = state.error
    if credential.source == "default":
        state.default_credentials = None
    return _redis_lifecycle_record(state, include_data=False)


def _redis_reset_lifecycle_data(state: RedisAuditLifecycleState, args: Any) -> tuple[int, int]:
    state.show_keys = show_flag_enabled(getattr(args, "show_keys", False))
    state.show_keys_limit = show_flag_limit(getattr(args, "show_keys", False))
    state.dump_keys = dump_flag_enabled(getattr(args, "dump", False))
    state.dump_keys_limit = dump_flag_limit(getattr(args, "dump", False))
    state.query_key = str(getattr(args, "key", None) or getattr(args, "query_key", None) or "").strip() or None
    dump_batch = int(getattr(args, "dump_batch", 10000) or 10000)
    dump_delay = int(getattr(args, "dump_delay", 20) or 0)
    state.key_count = None
    state.key_count_error = None
    state.keys = None
    state.keys_error = None
    state.key_values = None
    state.key_value_entries = None
    state.dump_error = None
    state.query_key_value = None
    state.query_key_entry = None
    state.discovery_data = None
    return dump_batch, dump_delay


def _redis_reauthenticate_lifecycle_state(state: RedisAuditLifecycleState) -> None:
    if state.active_source == "anonymous":
        return
    ok: bool | None
    error: str | None
    if state.active_source == "default":
        if (state.active_username, state.active_password) in {(None, None), ("redis", "redis")}:
            ok, error = _check_default_credentials(state.sock)
        else:
            ok, error = _check_default_credentials(
                state.sock,
                state.active_username or "",
                state.active_password or "",
            )
    else:
        ok, error = _check_provided_credentials(
            state.sock,
            state.active_username,
            state.active_password,
        )
    if ok is None:
        raise ConnectionError(error or "AUTH verification unavailable during data retry")
    if ok is False:
        raise _RedisAuthenticationRejected(error or "authentication rejected during data retry")


def _redis_collect_lifecycle_data_once(
    state: RedisAuditLifecycleState,
    *,
    dump_batch: int,
    dump_delay: int,
) -> None:
    state.key_count, count_error = _count_redis_keys(state.sock)
    state.key_count_error = count_error
    if count_error:
        state.error = count_error
    if state.dump_keys:
        dump_kwargs: dict[str, Any] = {
            "batch": dump_batch,
            "delay_ms": dump_delay,
            "limit": state.dump_keys_limit,
        }
        dumped_entries, dump_error = _stream_dump_redis_keys(state.sock, **dump_kwargs)
        if dump_error:
            state.error = dump_error if state.error is None else f"{state.error}; {dump_error}"
            state.dump_error = dump_error
        state.key_value_entries = dumped_entries
        state.key_values = [_redis_kv_entry_text(item) for item in dumped_entries]
        state.keys = [str(entry.get("key") or "") for entry in dumped_entries]
        if dump_error in {"byte_budget", "time_budget"}:
            return
    elif state.show_keys:
        state.keys, keys_error = _scan_redis_keys(state.sock, limit=state.show_keys_limit)
        if keys_error:
            state.error = keys_error if state.error is None else f"{state.error}; {keys_error}"

    if state.query_key:
        value_text, value_error = _dump_redis_key_value(state.sock, state.query_key)
        if value_error:
            state.error = value_error if state.error is None else f"{state.error}; {value_error}"
        else:
            state.query_key_entry = _redis_kv_entry(state.query_key, value_text)
            state.query_key_value = _redis_kv_entry_text(state.query_key_entry)


_REDIS_READ_EVIDENCE_FIELDS = (
    "key_count",
    "key_count_error",
    "keys",
    "keys_error",
    "key_values",
    "key_value_entries",
    "dump_error",
    "query_key_entry",
    "query_key_value",
)


def _merge_redis_completed_reads(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Merge failed attempts for one actor; successful retries never use this."""
    evidence = {name: previous[name] for name in _REDIS_READ_EVIDENCE_FIELDS if previous.get(name) is not None}
    evidence.update({name: current[name] for name in _REDIS_READ_EVIDENCE_FIELDS if current.get(name) is not None})
    if current.get("key_count") is None and previous.get("key_count") is not None:
        evidence["key_count_error"] = previous.get("key_count_error")
    old_entries, new_entries = previous.get("key_value_entries"), current.get("key_value_entries")
    if isinstance(old_entries, list) and isinstance(new_entries, list):
        entries = {str(item.get("key") or ""): item for item in old_entries}
        for item in new_entries:
            key = str(item.get("key") or "")
            # A failed reread does not turn an earlier complete value into null.
            if key not in entries or not item.get("error") or entries[key].get("error"):
                entries[key] = item
        evidence["key_value_entries"] = list(entries.values())
        evidence["key_values"] = [_redis_kv_entry_text(item) for item in entries.values()]
    if isinstance(previous.get("keys"), list) and isinstance(current.get("keys"), list):
        evidence["keys"] = list(dict.fromkeys([*previous["keys"], *current["keys"]]))
    for name in ("dump_error", "keys_error"):
        reasons = dict.fromkeys(str(row[name]) for row in (previous, current) if row.get(name))
        if reasons:
            evidence[name] = "; ".join(reasons)
    return evidence


def redis_data_hook(ctx: Any, _auth_record: AuditRecord) -> AuditRecord:
    state = ctx.lifecycle_state
    if not isinstance(state, RedisAuditLifecycleState):
        raise TypeError("redis lifecycle state is missing")
    if state.protected_mode:
        return _redis_lifecycle_record(state, include_data=False)
    args = ctx.args
    # The shared state may currently reflect a later credential from an
    # exhaustive sweep. Deep actions deliberately use the first confirmed
    # identity, so reconnect and restore that selected credential first.
    if bool(getattr(args, "defcreds", False)):
        state.server_implementation = _auth_record.extra.get("server_implementation")
        state.implementation_probe_error = _auth_record.extra.get("implementation_probe_error")
        state.credential_verification_status = _auth_record.extra.get("credential_verification_status")
        state.credential_verification_reason = _auth_record.extra.get("credential_verification_reason")
        state.status = str(_auth_record.status)
        state.error = _auth_record.extra.get("error")
        state.active_username = ctx.credential.username
        state.active_password = ctx.credential.password
        state.active_source = str(ctx.credential.source or "provided")
        state.default_credentials = state.status == "weak_default_creds"
        state.provided_credentials = ctx.credential.source != "default"
        state.provided_username = ctx.credential.username
        state.provided_password = ctx.credential.password
        state.provided_credentials_ok = (
            state.status in {"valid_credentials", "weak_default_creds"} if ctx.credential.source != "default" else None
        )
        _close_redis_lifecycle_socket(state)
        if state.selected_sock is not None:
            state.sock = state.selected_sock
            state.selected_sock = None
    dump_batch, dump_delay = _redis_reset_lifecycle_data(state, args)
    if state.status not in _REDIS_DEEP_STATUSES:
        return _redis_lifecycle_record(state, include_data=False)

    attempts = max(1, state.retries + 1)
    last_error: str | None = None
    completed_scan_keys: dict[str, None] = {}
    completed_scan_count: int | None = None
    scan_page_completed = False
    scan_interrupted = False
    completed_reads: dict[str, Any] = {}
    read_errors: dict[str, None] = {}
    for attempt in range(attempts):
        state.data_attempts_used = attempt + 1
        try:
            if state.sock is None:
                _open_redis_lifecycle_socket(state)
                _redis_reauthenticate_lifecycle_state(state)
            state.error = None
            if bool(getattr(args, "discover", False)):
                from .discovery import discover_redis

                state.key_count, state.error = _count_redis_keys(state.sock)
                state.key_count_error = state.error
                state.discovery_data = discover_redis(ctx, _auth_record.to_dict(), state.sock)
                state.dump_error = state.discovery_data.get("dump_error")
                state.error = state.dump_error or state.error
                return _redis_lifecycle_record(state, include_data=True)
            _redis_collect_lifecycle_data_once(
                state,
                dump_batch=dump_batch,
                dump_delay=dump_delay,
            )
            return _redis_lifecycle_record(state, include_data=True)
        except _RedisAuthenticationRejected as exc:
            state.error = str(exc)
            _close_redis_lifecycle_socket(state)
            break
        except (OSError, ValueError, ConnectionError) as exc:
            if isinstance(exc, _RedisScanInterrupted):
                scan_interrupted = True
                if exc.keys is not None:
                    completed_scan_keys.update(dict.fromkeys(exc.keys))
                    scan_page_completed = True
                if state.key_count is not None:
                    completed_scan_count = state.key_count
            last_error = str(exc)
            state.error = (
                f"{state.error}; {last_error}"
                if state.error and last_error not in state.error
                else state.error or last_error
            )
            completed_reads = _merge_redis_completed_reads(
                completed_reads, {name: getattr(state, name) for name in _REDIS_READ_EVIDENCE_FIELDS}
            )
            read_errors[state.error] = None
            _close_redis_lifecycle_socket(state)
            if attempt < attempts - 1:
                time.sleep(_retry_delay(attempt))
                _redis_reset_lifecycle_data(state, args)
    # Retries stay target/actor-local. A completed retry returns above and replaces
    # partial pages; only a failed run falls back to its completed observations.
    if scan_page_completed:
        state.keys = list(completed_scan_keys)
    if state.key_count is None and completed_scan_count is not None:
        state.key_count = completed_scan_count
    for name, value in _merge_redis_completed_reads(
        completed_reads, {name: getattr(state, name) for name in _REDIS_READ_EVIDENCE_FIELDS}
    ).items():
        setattr(state, name, value)
    if scan_interrupted:
        state.keys_error = last_error or "SCAN request failed"
    state.error = state.error or last_error or "data request failed"
    read_errors[state.error] = None
    state.error = "; ".join(read_errors)
    return _redis_lifecycle_record(state, include_data=True)


def _audit_redis_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str | None,
    password: str | None,
    defcreds: bool,
    show_keys: bool,
    dump_keys: bool,
    query_key: str | None,
    show_keys_limit: int | None = None,
    dump_keys_limit: int | None = None,
    dump_batch: int = 10000,
    dump_delay: int = 20,
    credential_candidates: list[dict[str, Any]] | None = None,
    *,
    use_tls: bool = False,
    insecure: bool = False,
    tls_ca: str | None = None,
    tls_cert: str | None = None,
    tls_key: str | None = None,
) -> dict[str, Any]:
    attempts = max(1, retries + 1)
    last_error: str | None = None
    interrupted_read_record: dict[str, Any] | None = None
    observed_redis = False
    observed_auth_required: bool | None = None
    auth_attempted = False
    normalized_candidates: list[tuple[str | None, str | None, bool]] = []
    seen_candidates: set[tuple[str | None, str | None]] = set()

    def add_candidate(
        candidate_username: str | None,
        candidate_password: str | None,
        *,
        default: bool,
    ) -> None:
        pair = (candidate_username, candidate_password)
        if pair in seen_candidates:
            return
        seen_candidates.add(pair)
        normalized_candidates.append((candidate_username, candidate_password, default))

    for candidate in credential_candidates or []:
        if not isinstance(candidate, dict):
            continue
        candidate_username = candidate.get("username")
        candidate_password = candidate.get("password")
        if candidate_username is None and candidate_password is None:
            continue
        add_candidate(
            str(candidate_username) if candidate_username is not None else None,
            str(candidate_password) if candidate_password is not None else None,
            default=bool(candidate.get("default")) or str(candidate.get("source") or "") == "default",
        )
    if not normalized_candidates and (username is not None or password is not None):
        add_candidate(username, password, default=False)
    if defcreds and not any(candidate[2] for candidate in normalized_candidates):
        for default_username, default_password in _REDIS_DEFAULT_CREDENTIALS:
            add_candidate(default_username, default_password, default=True)

    provided_candidates = [candidate for candidate in normalized_candidates if not candidate[2]]
    provided_credentials = bool(provided_candidates)
    provided_username = provided_candidates[0][0] if provided_candidates else username
    provided_password = provided_candidates[0][1] if provided_candidates else password
    defaults_enabled = any(candidate[2] for candidate in normalized_candidates)

    for attempt in range(attempts):
        started = time.monotonic()
        try:
            with _open_redis_socket(
                host,
                port,
                timeout,
                use_tls=use_tls,
                insecure=insecure,
                ca_file=tls_ca,
                cert_file=tls_cert,
                key_file=tls_key,
            ) as sock:
                ping_type, ping_value = _send_cmd(sock, "PING")
                auth_required = False
                if ping_type == "simple" and str(ping_value).upper() == "PONG":
                    auth_required = False
                elif ping_type == "error":
                    is_redis_response, inferred_auth = _confirm_redis_error_response(sock, str(ping_value))
                    if is_redis_response:
                        auth_required = inferred_auth is True
                        if inferred_auth is None:
                            return {
                                **(_protected_mode_metadata() if _is_protected_mode_error(str(ping_value)) else {}),
                                "timestamp": utc_now_iso(),
                                "host": host,
                                "port": port,
                                "is_redis": True,
                                "status": "unknown_auth",
                                "auth_required": None,
                                "default_credentials": None,
                                "provided_credentials": provided_credentials,
                                "provided_username": provided_username,
                                "provided_password": provided_password if provided_credentials else None,
                                "provided_credentials_ok": None,
                                "defcreds_enabled": defaults_enabled,
                                "show_keys": show_keys,
                                "show_keys_limit": show_keys_limit,
                                "dump_keys": dump_keys,
                                "query_key": query_key,
                                "key_count": None,
                                "keys": None,
                                "key_values": None,
                                "key_value_entries": None,
                                "query_key_value": None,
                                "query_key_entry": None,
                                "elapsed_ms": int((time.monotonic() - started) * 1000),
                                "error": None,
                            }
                    else:
                        return {
                            "timestamp": utc_now_iso(),
                            "host": host,
                            "port": port,
                            "is_redis": False,
                            "status": "fail",
                            "auth_required": None,
                            "default_credentials": None,
                            "provided_credentials": provided_credentials,
                            "provided_username": provided_username,
                            "provided_password": provided_password if provided_credentials else None,
                            "provided_credentials_ok": None,
                            "defcreds_enabled": defaults_enabled,
                            "show_keys": show_keys,
                            "show_keys_limit": show_keys_limit,
                            "dump_keys": dump_keys,
                            "query_key": query_key,
                            "key_count": None,
                            "keys": None,
                            "key_values": None,
                            "key_value_entries": None,
                            "query_key_value": None,
                            "query_key_entry": None,
                            "elapsed_ms": int((time.monotonic() - started) * 1000),
                            "error": f"unexpected PING response: {ping_type} {ping_value}",
                        }
                else:
                    # RESP-shaped `-` errors (LOADING/BUSY/MISCONF/READONLY) still identify a
                    # Redis-compatible server; anything else (bulk/integer/array/null/simple
                    # non-PONG) is not Redis — a proxy or gRPC service that happened to accept
                    # bytes must not be labelled as Redis in the report.
                    is_redis_response = False
                    return {
                        "timestamp": utc_now_iso(),
                        "host": host,
                        "port": port,
                        "is_redis": is_redis_response,
                        "status": "fail",
                        "auth_required": None,
                        "default_credentials": None,
                        "provided_credentials": provided_credentials,
                        "provided_username": provided_username,
                        "provided_password": provided_password if provided_credentials else None,
                        "provided_credentials_ok": None,
                        "defcreds_enabled": defaults_enabled,
                        "show_keys": show_keys,
                        "show_keys_limit": show_keys_limit,
                        "dump_keys": dump_keys,
                        "query_key": query_key,
                        "key_count": None,
                        "keys": None,
                        "key_values": None,
                        "key_value_entries": None,
                        "query_key_value": None,
                        "query_key_entry": None,
                        "elapsed_ms": int((time.monotonic() - started) * 1000),
                        "error": f"unexpected PING response: {ping_type} {ping_value}",
                    }

                observed_redis = True
                observed_auth_required = auth_required
                default_credentials: bool | None = False
                default_credentials_attempted = False
                provided_credentials_ok: bool | None = None
                effective_username: str | None = None
                effective_password: str | None = None
                auth_error: str | None = None
                legacy_passwords_attempted: set[str] = set()
                candidate_ok: bool | None = None

                if auth_required or normalized_candidates:
                    for candidate_username, candidate_password, candidate_is_default in normalized_candidates:
                        auth_attempted = True
                        if candidate_is_default:
                            default_credentials_attempted = True
                            if candidate_username == "redis" and candidate_password == "redis":
                                candidate_ok, candidate_error = _check_default_credentials(
                                    sock,
                                    legacy_passwords_attempted=legacy_passwords_attempted,
                                )
                            else:
                                candidate_ok, candidate_error = _check_default_credentials(
                                    sock,
                                    candidate_username or "",
                                    candidate_password or "",
                                    legacy_passwords_attempted=legacy_passwords_attempted,
                                )
                            default_credentials = candidate_ok
                            if candidate_ok:
                                default_credentials = True
                                effective_username = candidate_username
                                effective_password = candidate_password
                                auth_error = None
                                break
                            if candidate_error:
                                auth_error = candidate_error
                        else:
                            candidate_ok, provided_error = _check_provided_credentials(
                                sock,
                                candidate_username,
                                candidate_password,
                                legacy_passwords_attempted=legacy_passwords_attempted,
                            )
                            provided_credentials_ok = candidate_ok
                            provided_username = candidate_username
                            provided_password = candidate_password
                            if candidate_ok:
                                effective_username = candidate_username
                                effective_password = candidate_password
                                auth_error = None
                                break
                            if provided_error:
                                auth_error = provided_error or auth_error

                scan_interruption: _RedisScanInterrupted | None = None
                query_interruption: Exception | None = None
                key_count: int | None = None
                count_error: str | None = None
                keys: list[str] | None = None
                key_values: list[str] | None = None
                key_value_entries: list[dict[str, str | None]] | None = None
                query_key_value: str | None = None
                query_key_entry: dict[str, str | None] | None = None
                dump_error: str | None = None
                # An ambiguous AUTH may have changed this connection's actor.
                # Earlier anonymous PING does not authorize data on that socket.
                can_read_keys = ((not auth_required) or default_credentials or bool(provided_credentials_ok)) and not (
                    auth_attempted and candidate_ok is None
                )
                if can_read_keys:
                    key_count, count_error = _count_redis_keys(sock)
                    if count_error:
                        auth_error = count_error if auth_error is None else f"{auth_error}; {count_error}"

                if dump_keys and can_read_keys:
                    dumped_entries, dump_error = _stream_dump_redis_keys(
                        sock,
                        batch=dump_batch,
                        delay_ms=dump_delay,
                        limit=dump_keys_limit,
                    )
                    if dump_error:
                        auth_error = dump_error if auth_error is None else f"{auth_error}; {dump_error}"
                    key_value_entries = dumped_entries
                    key_values = [_redis_kv_entry_text(item) for item in dumped_entries]
                    keys = [str(entry.get("key") or "") for entry in dumped_entries]
                elif show_keys and can_read_keys:
                    try:
                        keys, key_error = _scan_redis_keys(sock, limit=show_keys_limit)
                    except _RedisScanInterrupted as exc:
                        scan_interruption = exc
                        keys, key_error = exc.keys, str(exc)
                    if key_error:
                        auth_error = key_error if auth_error is None else f"{auth_error}; {key_error}"

                if query_key and can_read_keys and scan_interruption is None:
                    key_name = query_key.strip()
                    if key_name:
                        try:
                            value_text, value_error = _dump_redis_key_value(sock, key_name)
                        except (OSError, ValueError) as exc:
                            query_interruption = exc
                            value_text, value_error = "", str(exc) or type(exc).__name__
                        if value_error:
                            auth_error = value_error if auth_error is None else f"{auth_error}; {value_error}"
                        else:
                            query_key_entry = _redis_kv_entry(key_name, value_text)
                            query_key_value = _redis_kv_entry_text(query_key_entry)

                unverified_auth = auth_attempted and candidate_ok is None
                if unverified_auth:
                    status = "verification_unavailable"
                elif not auth_required:
                    status = "open_no_auth"
                elif default_credentials:
                    status = "weak_default_creds"
                elif provided_credentials_ok:
                    status = "valid_credentials"
                else:
                    status = "auth_required"

                record: dict[str, Any] = {
                    "timestamp": utc_now_iso(),
                    "host": host,
                    "port": port,
                    "is_redis": True,
                    "status": status,
                    "auth_required": auth_required,
                    "default_credentials": default_credentials,
                    "provided_credentials": provided_credentials,
                    "provided_username": provided_username,
                    "provided_password": provided_password if provided_credentials else None,
                    "provided_credentials_ok": provided_credentials_ok,
                    "effective_username": effective_username,
                    "effective_password": effective_password,
                    "defcreds_enabled": defaults_enabled,
                    "default_credentials_attempted": default_credentials_attempted,
                    "show_keys": show_keys,
                    "show_keys_limit": show_keys_limit,
                    "dump_keys": dump_keys,
                    "query_key": query_key,
                    "key_count": key_count,
                    "key_count_error": count_error,
                    "keys": keys,
                    "key_values": key_values,
                    "key_value_entries": key_value_entries,
                    **({"dump_error": dump_error} if dump_error else {}),
                    "query_key_value": query_key_value,
                    "query_key_entry": query_key_entry,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "error": auth_error,
                    **(
                        {
                            "credential_verification_status": "unverified",
                            "credential_verification_reason": auth_error or "AUTH verifier unavailable",
                        }
                        if unverified_auth
                        else {}
                    ),
                    "transport_mode": "tls" if use_tls else "plaintext",
                    "tls_client_cert_used": bool(use_tls and tls_cert and tls_key),
                }
                if scan_interruption is not None or query_interruption is not None:
                    if interrupted_read_record is not None and all(
                        interrupted_read_record.get(field) == record.get(field)
                        for field in (
                            "effective_username",
                            "effective_password",
                            "provided_credentials",
                            "default_credentials",
                        )
                    ):
                        record.update(_merge_redis_completed_reads(interrupted_read_record, record))
                        record["error"] = "; ".join(
                            dict.fromkeys(
                                str(row["error"]) for row in (interrupted_read_record, record) if row.get("error")
                            )
                        )
                    if scan_interruption is not None:
                        record["keys_error"] = str(scan_interruption)
                    interrupted_read_record = record
                    if scan_interruption is not None:
                        raise scan_interruption
                    assert query_interruption is not None
                    raise query_interruption
                if (
                    interrupted_read_record is not None
                    and not can_read_keys
                    and len(normalized_candidates) == 1
                    and (
                        interrupted_read_record.get("effective_username"),
                        interrupted_read_record.get("effective_password"),
                    )
                    == normalized_candidates[0][:2]
                    and bool(interrupted_read_record.get("default_credentials")) == normalized_candidates[0][2]
                ):
                    # Reauthentication failed after completed reads on this same
                    # actor. Preserve that history; no data was run after AUTH.
                    return {
                        **interrupted_read_record,
                        "error": "; ".join(
                            dict.fromkeys(
                                str(row["error"]) for row in (interrupted_read_record, record) if row.get("error")
                            )
                        ),
                    }
                return record
        except (OSError, ValueError, ConnectionError) as exc:
            last_error = str(exc)
            if attempt >= attempts - 1:
                break
            time.sleep(_retry_delay(attempt))

    if interrupted_read_record is not None:
        read_error = str(interrupted_read_record.get("error") or last_error or "data request failed")
        if last_error and last_error not in read_error:
            read_error = f"{read_error}; {last_error}"
        return {
            **interrupted_read_record,
            **({"keys_error": read_error} if interrupted_read_record.get("keys_error") else {}),
            "error": read_error,
        }
    return {
        "timestamp": utc_now_iso(),
        "host": host,
        "port": port,
        "is_redis": observed_redis,
        "status": "fail",
        "auth_required": observed_auth_required,
        "default_credentials": None,
        "provided_credentials": provided_credentials,
        "provided_username": provided_username,
        "provided_password": provided_password if provided_credentials else None,
        "provided_credentials_ok": None,
        "defcreds_enabled": defaults_enabled,
        "default_credentials_attempted": False,
        "show_keys": show_keys,
        "show_keys_limit": show_keys_limit,
        "dump_keys": dump_keys,
        "query_key": query_key,
        "key_count": None,
        "keys": None,
        "key_values": None,
        "key_value_entries": None,
        "query_key_value": None,
        "query_key_entry": None,
        "elapsed_ms": None,
        "error": last_error or "connection failed",
        **(
            {
                "credential_verification_status": "unverified",
                "credential_verification_reason": last_error or "AUTH verifier unavailable",
            }
            if auth_attempted
            else {}
        ),
    }


def _nxc_prefix(record: dict[str, Any]) -> str:
    host = _clip(str(record.get("host") or "-"), 64)
    port = str(record.get("port") or "-")
    return f"{'REDIS':<8}\t{host}\t{port}\t"


def _with_optional_keys(record: dict[str, Any], message: str) -> str:
    return f"{message} (keys:{format_count_value(record.get('key_count'))})"


def _format_keys_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if record.get("_redis_streamed_details"):
        return []
    show_keys = bool(record.get("show_keys"))
    dump_keys = bool(record.get("dump_keys"))
    query_key = str(record.get("query_key") or "").strip()
    query_key_value = record.get("query_key_value")
    query_key_entry = record.get("query_key_entry")
    if not show_keys and not dump_keys and not query_key:
        return []

    keys = record.get("keys")
    key_names: list[str] = []
    if isinstance(keys, list):
        key_names = sorted(str(item) for item in keys)
    show_keys_limit = record.get("show_keys_limit")
    key_limit = show_keys_limit if isinstance(show_keys_limit, int) and not isinstance(show_keys_limit, bool) else None
    key_meta = limit_metadata(key_names, key_limit)
    displayed_key_names = limit_sequence(key_names, key_limit)

    keys_error = record.get("keys_error")
    key_entries = record.get("key_value_entries")
    key_values = record.get("key_values")
    dumped_key_values: list[str] = []
    dumped_key_entries: list[dict[str, str | None]] = []
    if isinstance(key_entries, list):
        for item in key_entries:
            if isinstance(item, dict):
                entry = _redis_kv_entry(str(item.get("key") or ""), item.get("value"), error=item.get("error"))
                dumped_key_entries.append(entry)
        dumped_key_values = [_redis_kv_entry_text(item) for item in dumped_key_entries]
    elif isinstance(key_values, list):
        dumped_key_values = [str(item) for item in key_values]

    if output_format == "json":
        lines: list[str] = []
        if show_keys and (key_names or keys_error):
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "keys_list",
                        "service": "redis",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "key_count": record.get("key_count"),
                        "keys": displayed_key_names if isinstance(keys, list) else None,
                        **({"keys_error": keys_error, "status": "partial"} if keys_error else {}),
                        "keys_shown": key_meta["shown"],
                        "keys_limit": key_meta["limit"],
                        "keys_truncated": key_meta["truncated"],
                    },
                    ensure_ascii=False,
                )
            )
        if query_key and isinstance(query_key_value, str):
            query_entry = query_key_entry if isinstance(query_key_entry, dict) else None
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "key_dump",
                        "service": "redis",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "query_key": query_key,
                        "key_value": query_key_value,
                        "key_entry": query_entry,
                    },
                    ensure_ascii=False,
                )
            )
        if dump_keys and dumped_key_values:
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "keys_dump",
                        "service": "redis",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "key_count": record.get("key_count"),
                        "key_values": dumped_key_values,
                        "key_value_entries": dumped_key_entries,
                    },
                    ensure_ascii=False,
                )
            )
        return lines

    prefix = _nxc_prefix(record)
    lines = []
    dumped_by_key: dict[str, list[tuple[int, str]]] = {}
    for index, entry in enumerate(dumped_key_entries):
        if entry.get("key") is not None:
            dumped_by_key.setdefault(str(entry["key"]), []).append((index, _redis_kv_entry_text(entry)))
    emitted_entries: set[int] = set()
    if show_keys and (key_names or keys_error):
        total = record.get("key_count")
        if key_limit is not None and isinstance(total, int) and total > len(displayed_key_names):
            lines.append(f"{prefix} [*] Keys Enumeration (showing:{len(displayed_key_names)} of {total})")
        else:
            suffix = " (status:partial)" if keys_error else ""
            lines.append(f"{prefix} [*] Keys Enumeration{suffix}")
        if keys_error and "status:partial" not in lines[-1]:
            lines[-1] += " (status:partial)"
        for item in displayed_key_names:
            lines.append(f"{prefix} {_format_redis_text(item)}")
            if dump_keys:
                for index, value in dumped_by_key.get(item, []):
                    lines.append(f"{prefix} {_format_redis_text(value)}")
                    emitted_entries.add(index)
    if query_key and isinstance(query_key_value, str):
        lines.append(f"{prefix} [*] Dump Key {query_key}")
        lines.append(f"{prefix} {_format_redis_text(query_key_value)}")
    if dump_keys and dumped_key_values and (not show_keys or len(emitted_entries) < len(dumped_key_values)):
        lines.append(f"{prefix} [*] Dump Keys")
        remaining = (
            [
                _redis_kv_entry_text(entry)
                for index, entry in enumerate(dumped_key_entries)
                if index not in emitted_entries
            ]
            if dumped_key_entries
            else dumped_key_values
        )
        for item in remaining:
            lines.append(f"{prefix} {_format_redis_text(item)}")
    return lines


def _format_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(record, ensure_ascii=False)

    status = str(record.get("status") or "fail")
    prefix = _nxc_prefix(record)
    err = _clip(str(record.get("error") or "-"), 64)
    attempted_credentials = record.get("attempted_credentials")
    has_attempt_details = isinstance(attempted_credentials, list) and len(attempted_credentials) > 1

    if record.get("protected_mode") is True:
        return f"{prefix} [*] Protected Mode (access:denied)"
    if record.get("credential_verification_status") == "unverified":
        if has_attempt_details:
            return ""
        username = str(record.get("provided_username") or "default")
        password = record.get("provided_password")
        password_text = "<empty>" if password == "" else str(password or "<no-password>")
        return f"{prefix} [*] {username}:{password_text} (unverified: auth unavailable)"
    if status == "open_no_auth":
        return ""

    if status == "weak_default_creds":
        if has_attempt_details:
            return ""
        username = str(record.get("effective_username") or "redis").strip() or "redis"
        effective_password = record.get("effective_password")
        password_text = (
            "<empty>"
            if effective_password == ""
            else str(effective_password)
            if effective_password is not None
            else "redis"
        )
        return _with_optional_keys(record, f"{prefix} [+] {username}:{password_text}")

    if status == "valid_credentials":
        if has_attempt_details:
            return ""
        username = str(record.get("provided_username") or "default").strip() or "default"
        provided_password = record.get("provided_password")
        password_text = "<empty>" if provided_password == "" else str(provided_password or "")
        return _with_optional_keys(record, f"{prefix} [+] {username}:{password_text}")

    if status in {"auth_required", "invalid_credentials_anonymous"}:
        if has_attempt_details:
            return ""
        if record.get("provided_credentials"):
            username = str(record.get("provided_username") or "default").strip() or "default"
            provided_password = record.get("provided_password")
            password_text = "<empty>" if provided_password == "" else str(provided_password or "")
            base = f"{prefix} [-] {username}:{password_text}"
        elif record.get("default_credentials_attempted"):
            base = f"{prefix} [-] redis:redis"
        else:
            return ""
        return base

    fail_line = f"{prefix} [!] connection failed"
    if err != "-":
        return f"{fail_line} err={err}"
    return fail_line


def _format_credential_attempts_records(record: dict[str, Any], output_format: str) -> list[str]:
    attempts = record.get("attempted_credentials")
    if output_format == "json" or not isinstance(attempts, list) or len(attempts) < 2:
        return []

    prefix = _nxc_prefix(record)
    lines: list[str] = []
    for attempt in attempts:
        if not isinstance(attempt, dict):
            continue
        username = str(attempt.get("username") or "default")
        password = attempt.get("password")
        if password is None:
            password_text = "<no-password>"
        elif password == "":
            password_text = "<empty>"
        else:
            password_text = str(password)
        status = str(attempt.get("status") or "")
        if attempt.get("credential_verification_status") == "unverified" or status in {
            "fail",
            "verification_unavailable",
            "skipped",
            "cancelled",
            "unknown_auth",
        }:
            lines.append(f"{prefix} [*] {username}:{password_text} (unverified: auth unavailable)")
            continue
        if status not in {"valid_credentials", "weak_default_creds"}:
            lines.append(f"{prefix} [-] {username}:{password_text}")
            continue
        count = attempt.get("key_count")
        suffix = f" (keys:{format_count_value(count)})"
        if count is None and attempt.get("key_count_error"):
            reason = sanitize_report_payload(str(attempt["key_count_error"]))
            suffix += f" (DBSIZE:{reason[:120]})"
        lines.append(f"{prefix} [+] {username}:{password_text}{suffix}")
    return lines


def _format_detect_record(record: dict[str, Any], output_format: str) -> str:
    auth_required_value = record.get("auth_required")
    auth_required_text = (
        "True" if auth_required_value is True else "False" if auth_required_value is False else "unknown"
    )
    version = record.get("server_version") or record.get("redis_version") or record.get("valkey_version")

    if output_format == "json":
        return json.dumps(
            {
                "timestamp": record.get("timestamp"),
                "type": "detect",
                "host": record.get("host"),
                "port": record.get("port"),
                "service": "redis",
                "detected": bool(record.get("is_redis")),
                "auth_required": auth_required_value,
                **({"key_count": record.get("key_count")} if auth_required_value is False else {}),
                "version": version,
            },
            ensure_ascii=False,
        )

    prefix = _nxc_prefix(record)
    line = f"{prefix} [*] Redis Database (auth required:{auth_required_text})"
    if auth_required_value is False:
        line += f" (keys:{format_count_value(record.get('key_count'))})"
    if version:
        line += f" (version:{version})"
    return line


def _render_colored_redis_line(console: Console, line: str) -> bool:
    if render_colored_marker_line(
        console,
        line,
        tag="REDIS",
        regexes=(
            RegexColorRule(r"\(version:[^)]+\)", "orange"),
            RegexColorRule(r"\(access:denied\)", "bright_green"),
            RegexColorRule(r"(?<=\()status:partial(?=\))", "orange"),
            RegexColorRule(r"(?<=\()unverified:[^)]+", "orange"),
            RegexColorRule(r"(?<=\()DBSIZE:[^)]+", "orange"),
        ),
        counts=(CountColorRule("keys", "true_red", unknown_color="orange", zero_color="bright_green"),),
    ):
        return True
    if line.startswith("REDIS") and "\t" in line:
        return render_tagged_detail_line(console, line, tag="REDIS", default_color="orange")
    return False


_REDIS_DEEP_STATUSES = {"open_no_auth", "weak_default_creds", "valid_credentials", "invalid_credentials_anonymous"}


def _call_audit_redis_host_with_stage_debug(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str | None,
    password: str | None,
    defcreds: bool,
    show_keys: bool,
    dump_keys: bool,
    query_key: str | None,
    show_keys_limit: int | None = None,
    dump_keys_limit: int | None = None,
    dump_batch: int = 10000,
    dump_delay: int = 20,
    credential_candidates: list[dict[str, Any]] | None = None,
    *,
    tls: bool = False,
    insecure: bool = False,
    tls_ca: str | None = None,
    tls_cert: str | None = None,
    tls_key: str | None = None,
    run_deep_checks: bool,
    debug: bool,
    debug_emit: Callable[[str], None] | None,
) -> dict[str, Any]:
    started = time.monotonic()
    record = _audit_redis_host(
        host,
        port,
        timeout,
        retries,
        username,
        password,
        defcreds,
        show_keys if run_deep_checks else False,
        dump_keys if run_deep_checks else False,
        query_key if run_deep_checks else None,
        show_keys_limit=show_keys_limit if run_deep_checks else None,
        dump_keys_limit=dump_keys_limit if run_deep_checks else None,
        dump_batch=dump_batch,
        dump_delay=dump_delay,
        credential_candidates=credential_candidates,
        use_tls=bool(tls or insecure or tls_ca or tls_cert or tls_key),
        insecure=insecure,
        tls_ca=tls_ca,
        tls_cert=tls_cert,
        tls_key=tls_key,
    )

    result: dict[str, Any] = dict(record)
    if debug and debug_emit is not None and result.get("credential_verification_status") == "unverified":
        debug_emit(f"Redis authentication unverified: {result.get('credential_verification_reason')}")
    status = str(result.get("status") or "fail")
    is_redis = bool(result.get("is_redis"))
    attempts = max(1, retries + 1)
    elapsed_ms = int((time.monotonic() - started) * 1000)
    telemetry = StageTelemetryBuilder(host=host, port=port, attempts=attempts, debug=debug, debug_emit=debug_emit)
    # Preserve any debug events the underlying audit had already recorded before reaching
    # this wrapper. Without this, telemetry would start empty and lose pre-existing events.
    existing_debug = result.get("debug_events")
    if isinstance(existing_debug, list):
        for item in existing_debug:
            if isinstance(item, str) and item.strip():
                telemetry.events.append(item)

    detect_result = "ok" if is_redis else ("error" if status == "fail" else "skip")
    telemetry.stage(
        "detect_protocol", detect_result, str(result.get("error") or "") if detect_result == "error" else None, 0
    )
    telemetry.stage(
        "auth_inference_credentials",
        "ok" if status in _REDIS_DEEP_STATUSES.union({"auth_required"}) else ("error" if status == "fail" else "skip"),
        None,
        0,
    )

    if run_deep_checks and status in _REDIS_DEEP_STATUSES:
        telemetry.stage("access_capabilities", "ok", None, 0)
        data_result = "error" if result.get("error") else "ok"
        telemetry.stage(
            "data", data_result, str(result.get("error") or "") if data_result == "error" else None, elapsed_ms
        )
    else:
        telemetry.stage("access_capabilities", "skip", "deep checks disabled", 0)
        telemetry.stage("data", "skip", "deep checks disabled", 0)

    stage_durations_ms = {
        str(item.get("stage_name") or ""): int(item.get("duration_ms") or 0) for item in telemetry.stages
    }
    telemetry.debug(
        f"stage_timing_summary status={status} attempts=1/{attempts} "
        f"detect_ms={stage_durations_ms.get('detect_protocol', 0)} "
        f"auth_ms={stage_durations_ms.get('auth_inference_credentials', 0)} "
        f"capabilities_ms={stage_durations_ms.get('access_capabilities', 0)} "
        f"data_ms={stage_durations_ms.get('data', 0)} "
        f"total_ms={elapsed_ms}"
    )
    result = telemetry.attach(result, status=status, total_ms=elapsed_ms)
    result["attempts"] = 1
    result["max_attempts"] = attempts
    return result


def _merge_stage2_record(detect_record: dict[str, Any], deep_record: dict[str, Any]) -> dict[str, Any]:
    return merge_stage_records(detect_record, deep_record)


# Typed runner boundary -----------------------------------------------------
host_stage = _call_audit_redis_host_with_stage_debug


# Exact synchronous wrappers are the compatibility/override identities.
_ASYNC_RETAINED_STEPS = {
    _recv_line: _recv_line_detect_steps,
    _read_resp: _read_resp_detect_steps,
    _send_cmd: _send_cmd_detect_steps,
    _capture_redis_server_identity: _capture_redis_server_identity_detect_steps,
    _capture_anonymous_redis_keys: _capture_anonymous_redis_keys_detect_steps,
    _confirm_redis_error_response: _confirm_redis_error_response_detect_steps,
    _open_redis_socket: _open_redis_socket_detect_steps,
    _open_redis_lifecycle_socket: _open_redis_lifecycle_socket_detect_steps,
    redis_detect_hook: _redis_detect_hook_detect_steps,
}
