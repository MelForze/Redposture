"""Kubernetes API audit stage."""

from __future__ import annotations

import base64
import hashlib
import itertools
import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
from collections.abc import Callable, Iterator
from contextlib import nullcontext
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

from ...clients.http_api import (
    HttpApiClient,
    HttpClientConfig,
    build_http_target_url,
    format_http_authority,
    http_response_origin,
    http_response_requires_https,
    join_http_target_path,
)
from ...clients.http_session import HttpSessionPool
from ...console import Console
from ...detection_io import DetectCall, DetectDelay, Steps, run_sync
from ...discovery_frontier import DiscoveryFrontier
from ...discovery_options import DEFAULT_DISCOVER_TIME, UNLIMITED_DISCOVER_BYTES
from ...discovery_sources import SourceManifest
from ...discovery_spool import SpoolingRecords
from ...http_headers import http_auth_header_context
from ...rendering import (
    BooleanColorRule,
    CountColorRule,
    format_count_value,
    render_colored_marker_line,
    render_tagged_detail_line,
)
from ...shell_capture import DEFAULT_CAPTURE_BYTES, hex_preview, is_binary
from ...storage_discovery import DiscoveryCollector
from ...utils import (
    is_signature_compat_typeerror,
    utc_now_iso,
)
from .detection import http_response_steps as _native_kube_http_response_steps
from .http_session import KubeApiHttpSession, shared_ssl_context

_KUBE_TAG = "KUBEAPI"
_KUBE_LIST_PAGE_LIMIT = 500
_KUBE_MAX_LIST_PAGES = 40
_KUBE_DETECT_RESPONSE_CAP = 256 * 1024
_KUBE_AUTH_RESPONSE_CAP = 256 * 1024
_KUBE_DATA_RESPONSE_CAP = 10 * 1024 * 1024
_KUBE_WS_READ_TIMEOUT = 3.0
_KUBE_WS_HANDSHAKE_TIMEOUT = 5.0
_KUBE_EFFECTIVE_URL_HEADER = "__redposture_effective_url__"
_KUBE_BODY_BYTES_HEADER = "__redposture_body_bytes__"
_KUBE_HTTPS_REQUIRED_ERROR = "server requires HTTPS"
_CONNECTION_TIMEOUT_PREFIX = "connection timeout"
_CONNECTION_REFUSED_PREFIX = "connection refused"

_STAGE_DETECT_PROTOCOL = "detect_protocol"
_STAGE_AUTH_INFERENCE = "auth_inference_credentials"
_STAGE_ACCESS_CAPABILITIES = "access_capabilities"
_STAGE_DATA = "data"


@dataclass
class KubeApiLifecycleState:
    use_https: bool = True
    insecure: bool = False
    tls_auto_insecure: bool = False
    ca_file: str | None = None
    anonymous_namespaces: list[str] | None = None
    anonymous_namespaces_error: str | None = None
    access_namespaces: list[str] | None = None
    access_namespaces_error: str | None = None
    token: str | None = None
    username: str | None = None
    password: str | None = None
    deep_record: dict[str, Any] | None = None
    anonymous_access: str = "unknown"
    anonymous_namespace_status: int = 0
    access_namespace_status: int = 0
    started_at: float = 0.0
    proxy: Any = None
    host: str | None = None
    port: int | None = None
    timeout: float = 5.0
    http_session: KubeApiHttpSession | None = None
    http_pool: HttpSessionPool | None = None
    origin_resolved: bool = False
    anonymous_self_review: tuple[bool | None, str | None, str | None] | None = None
    anonymous_pod_probe: tuple[bool | None, int, str | None] | None = None
    access_pod_probe: tuple[bool | None, int, str | None] | None = None

    def configure_transport(self, host: str, port: int, timeout: float) -> None:
        self.host = str(host)
        self.port = int(port)
        self.timeout = float(timeout)
        if self.started_at <= 0:
            self.started_at = time.monotonic()

    def http_client(self, *, response_size_cap: int) -> Any:
        if self.proxy is not None:
            if self.http_pool is None:
                self.http_pool = HttpSessionPool(
                    timeout=self.timeout,
                    insecure=bool(self.use_https and self.insecure),
                    ca_file=self.ca_file if self.use_https else None,
                    proxy=self.proxy,
                )
            return self.http_pool
        if self.host is None or self.port is None:
            raise RuntimeError("kubeapi transport is not configured")
        if self.http_session is None:
            self.http_session = KubeApiHttpSession(
                self.host,
                self.port,
                use_https=self.use_https,
                timeout=self.timeout,
                insecure=bool(self.use_https and self.insecure),
                ca_file=self.ca_file if self.use_https else None,
            )
        return self.http_session

    def switch_to_insecure(self) -> None:
        if self.insecure:
            return
        self.insecure = True
        self.tls_auto_insecure = True
        if self.http_session is not None:
            self.http_session.close()
            self.http_session = None
        if self.http_pool is not None:
            self.http_pool.close()
            self.http_pool = None

    def switch_scheme(self) -> None:
        self.use_https = not self.use_https
        if self.http_session is not None:
            self.http_session.close()
            self.http_session = None
        if self.http_pool is not None:
            self.http_pool.close()
            self.http_pool = None

    def close(self) -> None:
        if self.http_session is not None:
            self.http_session.close()
            self.http_session = None
        if self.http_pool is not None:
            self.http_pool.close()
            self.http_pool = None


@dataclass(frozen=True)
class KubeListResult:
    items: list[Any] | None
    status: int
    error: str | None
    access_confirmed: bool = False
    complete: bool = False

    @property
    def access_evidence(self) -> bool | None:
        return True if self.access_confirmed else False if self.status in {401, 403} else None

    def __iter__(self) -> Iterator[Any]:
        yield self.items
        yield self.status
        yield self.error


@dataclass(frozen=True)
class KubeResourceResult:
    items: list[Any] | None
    error: str | None
    access_confirmed: bool = False
    complete: bool = False
    access_denied: bool = False

    @property
    def access_evidence(self) -> bool | None:
        return True if self.access_confirmed else False if self.access_denied else None

    def __iter__(self) -> Iterator[Any]:
        yield self.items
        yield self.error


@dataclass
class KubeDiscoveryReadBudget:
    """Per-response byte limit and target-wide wall-time budget for lists."""

    remaining: int
    deadline: float
    bytes_read: int = 0

    def reason(self) -> str | None:
        if time.monotonic() >= self.deadline:
            return "time_budget"
        return None


def _coerce_list_result(value: Any) -> KubeListResult:
    if isinstance(value, KubeListResult):
        return value
    items, status, error = value
    confirmed = items is not None and int(status) == 200
    return KubeListResult(items, int(status), error, confirmed, confirmed and not error)


def _coerce_resource_result(value: Any) -> KubeResourceResult:
    if isinstance(value, KubeResourceResult):
        return value
    items, error = value
    confirmed = items is not None
    return KubeResourceResult(items, error, confirmed, confirmed and not error)


_THREAD_LOCAL_DEBUG_EMIT = threading.local()


def _clip(text: str, width: int = 72) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _format_resource_error(error: str, *, debug: bool, width: int, anonymous: bool) -> str:
    if not debug:
        normalized = error.casefold()
        if "forbidden" in normalized or "access denied" in normalized or "permission denied" in normalized:
            return "anonymous access denied" if anonymous else "access denied"
    return _clip(error, width)


def _retry_delay(attempt_index: int) -> float:
    return min(1.50, 0.20 * (2**attempt_index))


def _get_thread_debug_emitter() -> Callable[[str], None] | None:
    callback = getattr(_THREAD_LOCAL_DEBUG_EMIT, "callback", None)
    if callable(callback):
        return callback
    return None


def _friendly_error_text(value: str) -> str:
    from ...utils import friendly_error_text

    return friendly_error_text(value, tls_hint="check --ca-file")


def _friendly_error_from_exception(exc: BaseException) -> str:
    from ...utils import friendly_error_from_exception

    return friendly_error_from_exception(exc, tls_hint="check --ca-file")


def _is_connection_timeout_fail_record(record: dict[str, Any]) -> bool:
    if str(record.get("status") or "") != "fail":
        return False
    error_text = str(record.get("error") or "").strip().lower()
    return bool(error_text) and (
        error_text.startswith(_CONNECTION_TIMEOUT_PREFIX) or error_text.startswith(_CONNECTION_REFUSED_PREFIX)
    )


def _is_tls_verify_error(value: str | None) -> bool:
    text = str(value or "").strip().lower()
    return "tls verification failed" in text or "self signed certificate" in text or "certificate verify failed" in text


def _ssl_context(*, use_https: bool, insecure: bool, ca_file: str | None) -> ssl.SSLContext | None:
    if not use_https:
        return None
    return shared_ssl_context(insecure=insecure, ca_file=(ca_file or "").strip() or None)


def _basic_auth_value(username: str, password: str) -> str:
    raw = f"{username}:{password}".encode()
    return "Basic " + base64.b64encode(raw).decode("ascii")


def _kube_api_headers(token: str | None, username: str | None, password: str | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
        return headers
    if username is not None or password is not None:
        headers["Authorization"] = _basic_auth_value(username or "", password or "")
    return headers


def _kube_custom_auth_context(
    token: str | None = None, username: str | None = None, password: str | None = None
) -> dict[str, Any] | None:
    context = http_auth_header_context(_kube_api_headers(token, username, password))
    if not context.custom_header_names:
        return None
    names = ", ".join(context.custom_header_names)
    return {
        "source": "custom_headers",
        "header_names": list(context.custom_header_names),
        "replaced_header_names": list(context.replaced_header_names),
        "reason": f"custom HTTP authentication headers ({names}); no independent anonymous credential control",
    }


def _kube_http_response(client: Any, method: str, url: str, **options: Any) -> Any:
    return client.request(method, url, **options)


def _http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    client: HttpApiClient | None = None,
    response_size_cap: int = _KUBE_DATA_RESPONSE_CAP,
) -> tuple[int, bytes, dict[str, str], str | None]:
    return run_sync(
        _http_request_steps(
            host,
            port,
            method,
            path,
            timeout,
            use_https=use_https,
            insecure=insecure,
            ca_file=ca_file,
            headers=headers,
            body=body,
            client=client,
            response_size_cap=response_size_cap,
        )
    )


def _http_request_steps(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    client: HttpApiClient | None = None,
    response_size_cap: int = _KUBE_DATA_RESPONSE_CAP,
) -> Steps[tuple[int, bytes, dict[str, str], str | None]]:
    scheme = "https" if use_https else "http"
    url = build_http_target_url(host, port, path, default_scheme=scheme, override_bound_scheme=True)
    request_headers = {
        "User-Agent": "RedPosture/1.0",
        "Accept": "application/json",
    }
    if headers:
        request_headers.update(headers)
    request_client = client or HttpApiClient(
        HttpClientConfig(
            timeout=timeout,
            insecure=bool(use_https and insecure),
            ca_file=ca_file if use_https and ca_file else None,
            response_size_cap=int(response_size_cap),
        )
    )
    request_kwargs: dict[str, Any] = {
        "headers": request_headers,
        "body": body,
        "timeout": timeout,
    }
    if isinstance(request_client, (KubeApiHttpSession, HttpSessionPool)):
        request_kwargs["response_size_cap"] = int(response_size_cap)
    response = yield DetectCall(_kube_http_response, (request_client, method, url), {**request_kwargs})
    response_headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
    response_headers[_KUBE_BODY_BYTES_HEADER] = str(len(response.body))
    if client is not None and response.final_url and bool(getattr(response, "redirected", False)):
        response_headers[_KUBE_EFFECTIVE_URL_HEADER] = response.final_url
    if response.error:
        return 0, b"", {}, _friendly_error_text(response.error)
    if response.truncated:
        return (
            int(response.status),
            b"",
            response_headers,
            f"response exceeds {int(response_size_cap)} byte limit",
        )
    return int(response.status), response.body, response_headers, None


def _json_loads_bytes(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8", errors="replace"))


def _api_get_json(
    host: str,
    port: int,
    path: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    client: HttpApiClient | None = None,
    response_size_cap: int = _KUBE_DATA_RESPONSE_CAP,
) -> tuple[int, Any, dict[str, str], str | None]:
    return run_sync(
        _api_get_json_steps(
            host,
            port,
            path,
            timeout,
            use_https=use_https,
            insecure=insecure,
            ca_file=ca_file,
            token=token,
            username=username,
            password=password,
            client=client,
            response_size_cap=response_size_cap,
        )
    )


def _api_get_json_steps(
    host: str,
    port: int,
    path: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    client: HttpApiClient | None = None,
    response_size_cap: int = _KUBE_DATA_RESPONSE_CAP,
) -> Steps[tuple[int, Any, dict[str, str], str | None]]:
    return (
        yield DetectCall(
            _api_request_json,
            (host, port, "GET", path, timeout),
            {
                "use_https": use_https,
                "insecure": insecure,
                "ca_file": ca_file,
                "token": token,
                "username": username,
                "password": password,
                "client": client,
                "response_size_cap": response_size_cap,
            },
        )
    )


def _api_request_json(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    client: Any = None,
    response_size_cap: int = _KUBE_DATA_RESPONSE_CAP,
    json_body: Any = None,
) -> tuple[int, Any, dict[str, str], str | None]:
    return run_sync(
        _api_request_json_steps(
            host,
            port,
            method,
            path,
            timeout,
            use_https=use_https,
            insecure=insecure,
            ca_file=ca_file,
            token=token,
            username=username,
            password=password,
            client=client,
            response_size_cap=response_size_cap,
            json_body=json_body,
        )
    )


def _api_request_json_steps(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    client: Any = None,
    response_size_cap: int = _KUBE_DATA_RESPONSE_CAP,
    json_body: Any = None,
) -> Steps[tuple[int, Any, dict[str, str], str | None]]:
    headers = _kube_api_headers(token, username, password)
    body = None
    if json_body is not None:
        body = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    status, payload, headers, error = yield DetectCall(
        _http_request,
        (host, port, method, path, timeout),
        {
            "use_https": use_https,
            "insecure": insecure,
            "ca_file": ca_file,
            "headers": headers,
            "body": body,
            "client": client,
            "response_size_cap": response_size_cap,
        },
    )
    if error:
        return status, None, headers, error
    if not use_https and method.upper() in {"GET", "HEAD"} and http_response_requires_https(status, payload):
        return status, None, headers, _KUBE_HTTPS_REQUIRED_ERROR
    if not payload:
        return status, None, headers, None
    try:
        return status, _json_loads_bytes(payload), headers, None
    except json.JSONDecodeError:
        return status, None, headers, None


_PRODUCTION_API_GET_JSON = _api_get_json


def _is_retryable_request_error(error: str | None) -> bool:
    """Return whether a request failed before receiving a deterministic result."""

    text = str(error or "").strip().lower()
    if not text:
        return False
    deterministic = (
        "response exceeds ",
        "cross-origin redirect blocked",
        "too many redirects",
        "invalid kubernetes",
        _KUBE_HTTPS_REQUIRED_ERROR.casefold(),
    )
    return not text.startswith(deterministic)


def _api_request_json_with_retries(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    retries: int,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    client: Any = None,
    response_size_cap: int = _KUBE_DATA_RESPONSE_CAP,
    json_body: Any = None,
    discovery_budget: KubeDiscoveryReadBudget | None = None,
) -> tuple[int, Any, dict[str, str], str | None]:
    return run_sync(
        _api_request_json_with_retries_steps(
            host,
            port,
            method,
            path,
            timeout,
            retries=retries,
            use_https=use_https,
            insecure=insecure,
            ca_file=ca_file,
            token=token,
            username=username,
            password=password,
            client=client,
            response_size_cap=response_size_cap,
            json_body=json_body,
            discovery_budget=discovery_budget,
        )
    )


def _api_request_json_with_retries_steps(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    retries: int,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    client: Any = None,
    response_size_cap: int = _KUBE_DATA_RESPONSE_CAP,
    json_body: Any = None,
    discovery_budget: KubeDiscoveryReadBudget | None = None,
) -> Steps[tuple[int, Any, dict[str, str], str | None]]:
    result: tuple[int, Any, dict[str, str], str | None] = (0, None, {}, "request failed")
    attempts = max(1, int(retries) + 1)
    for attempt in range(attempts):
        if discovery_budget is not None:
            reason = discovery_budget.reason()
            if reason is not None:
                return 0, None, {}, reason
            remaining_before = discovery_budget.remaining
            current_cap = min(response_size_cap, remaining_before)
            budget_limited = current_cap == remaining_before
            current_timeout = min(timeout, max(0.001, discovery_budget.deadline - time.monotonic()))
        else:
            current_cap = response_size_cap
            current_timeout = timeout
        kwargs: dict[str, Any] = {
            "use_https": use_https,
            "insecure": insecure,
            "ca_file": ca_file,
            "token": token,
            "username": username,
            "password": password,
        }
        if current_cap != _KUBE_DATA_RESPONSE_CAP:
            kwargs["response_size_cap"] = current_cap
        if client is not None:
            kwargs["client"] = client
        try:
            if method.upper() == "GET" and json_body is None:
                result = yield DetectCall(_api_get_json, (host, port, path, current_timeout), {**kwargs})
            else:
                result = yield DetectCall(
                    _api_request_json, (host, port, method, path, current_timeout), {"json_body": json_body, **kwargs}
                )
        except (OSError, ssl.SSLError, TimeoutError, ConnectionError, ValueError) as exc:
            result = (0, None, {}, _friendly_error_from_exception(exc))
        if discovery_budget is not None:
            raw_bytes = result[2].get(_KUBE_BODY_BYTES_HEADER)
            if raw_bytes is not None:
                try:
                    size = max(0, int(raw_bytes))
                except (TypeError, ValueError):
                    size = 0
                discovery_budget.bytes_read += size
                if size > current_cap and budget_limited:
                    return result[0], None, result[2], "byte_budget"
            if result[3] and "exceeds" in result[3] and "limit" in result[3] and budget_limited:
                return result[0], None, result[2], "byte_budget"
            if discovery_budget.reason() == "time_budget" and result[3]:
                return result[0], None, result[2], "time_budget"
        if not _is_retryable_request_error(result[3]):
            return result
        if attempt + 1 < attempts:
            (yield DetectDelay(_retry_delay(attempt)))
    return result


def _state_http_client_or_none(
    state: KubeApiLifecycleState,
    *,
    response_size_cap: int,
) -> HttpApiClient | None:
    # Unit adapters and compatibility integrations may replace the transport
    # hook entirely. Avoid constructing an unused SSL context in that case.
    if _api_get_json is not _PRODUCTION_API_GET_JSON or state.host is None or state.port is None:
        return None
    return state.http_client(response_size_cap=response_size_cap)


def _recv_exact(sock: socket.socket, size: int, buffer: bytearray | None = None) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    if buffer:
        take = min(remaining, len(buffer))
        chunks.append(bytes(buffer[:take]))
        del buffer[:take]
        remaining -= take
    while remaining > 0:
        part = sock.recv(remaining)
        if not part:
            raise ConnectionError("unexpected EOF")
        chunks.append(part)
        remaining -= len(part)
    return b"".join(chunks)


def _ws_recv_frame_details(sock: socket.socket, buffer: bytearray | None = None) -> tuple[bool, int, bytes]:
    header = _recv_exact(sock, 2, buffer)
    b0 = header[0]
    b1 = header[1]
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    if length == 126:
        length = int.from_bytes(_recv_exact(sock, 2, buffer), "big")
    elif length == 127:
        length = int.from_bytes(_recv_exact(sock, 8, buffer), "big")
    mask_key = _recv_exact(sock, 4, buffer) if masked else b""
    payload = _recv_exact(sock, length, buffer) if length else b""
    if masked and payload:
        payload = bytes(byte ^ mask_key[idx % 4] for idx, byte in enumerate(payload))
    return fin, opcode, payload


def _ws_recv_frame(sock: socket.socket) -> tuple[int, bytes]:
    _fin, opcode, payload = _ws_recv_frame_details(sock)
    return opcode, payload


def _ws_send_control(sock: socket.socket, opcode: int, payload: bytes = b"") -> None:
    if len(payload) > 125:
        raise ValueError("websocket control payload is too large")
    mask_key = os.urandom(4)
    masked_payload = bytes(byte ^ mask_key[idx % 4] for idx, byte in enumerate(payload))
    frame = bytearray((0x80 | (opcode & 0x0F), 0x80 | len(payload)))
    frame.extend(mask_key)
    frame.extend(masked_payload)
    sock.sendall(bytes(frame))


def _ws_send_close(sock: socket.socket) -> None:
    try:
        _ws_send_control(sock, 0x8)
    except OSError:
        return


def _kube_exec_status_from_error_channel(raw: str) -> tuple[int | None, str | None, bool | None]:
    text = (raw or "").strip()
    if not text:
        return None, None, None
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None, text, None
    if not isinstance(payload, dict):
        return None, text, None
    status_value = str(payload.get("status") or "").strip()
    if status_value.lower() == "success":
        return 0, None, True
    message = str(payload.get("message") or "").strip() or None
    details = payload.get("details")
    if isinstance(details, dict):
        causes = details.get("causes")
        if isinstance(causes, list):
            for item in causes:
                if not isinstance(item, dict):
                    continue
                if str(item.get("reason") or "").lower() != "exitcode":
                    continue
                value = str(item.get("message") or "").strip()
                if value.isdigit() or (value.startswith("-") and value[1:].isdigit()):
                    return int(value), message, False
    return None, message, False


def _kube_exec_ws(
    host: str,
    port: int,
    namespace: str,
    pod: str,
    command: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    retries: int = 0,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "namespace": namespace,
        "pod": pod,
        "command": command,
        "ok": False,
        "stdout": "",
        "stderr": "",
        "error": None,
        "exit_code": None,
    }

    query: list[tuple[str, str]] = [
        ("command", "/bin/sh"),
        ("command", "-c"),
        ("command", command),
        ("stdin", "0"),
        ("stdout", "1"),
        ("stderr", "1"),
        ("tty", "0"),
    ]
    exec_path = (
        f"/api/v1/namespaces/{urllib.parse.quote(namespace, safe='')}/pods/{urllib.parse.quote(pod, safe='')}/exec"
        f"?{urllib.parse.urlencode(query, doseq=True)}"
    )
    headers = _kube_api_headers(token, username, password)
    sec_key = base64.b64encode(os.urandom(16)).decode("ascii")
    request_headers = {
        "Host": format_http_authority(host, port),
        "Connection": "Upgrade",
        "Upgrade": "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": sec_key,
        "Sec-WebSocket-Protocol": "v4.channel.k8s.io",
        "User-Agent": "RedPosture/1.0",
    }
    request_headers.update(headers)
    from ...http_headers import merge_custom_http_headers

    request_headers = merge_custom_http_headers(request_headers)

    sock: socket.socket | None = None
    request_send_started = False
    try:
        setup_error: BaseException | None = None
        for attempt in range(max(1, int(retries) + 1)):
            raw_sock: socket.socket | None = None
            try:
                raw_sock = socket.create_connection(
                    (host, port),
                    timeout=min(max(timeout, 0.1), _KUBE_WS_HANDSHAKE_TIMEOUT),
                )
                raw_sock.settimeout(min(max(timeout, 0.1), _KUBE_WS_HANDSHAKE_TIMEOUT))
                sock = raw_sock
                if use_https:
                    context = shared_ssl_context(insecure=insecure, ca_file=ca_file)
                    sock = context.wrap_socket(raw_sock, server_hostname=host)
                setup_error = None
                break
            except (OSError, ssl.SSLError, ValueError) as exc:
                setup_error = exc
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                elif raw_sock is not None:
                    try:
                        raw_sock.close()
                    except OSError:
                        pass
                sock = None
                if attempt + 1 < max(1, int(retries) + 1):
                    time.sleep(_retry_delay(attempt))
        if setup_error is not None or sock is None:
            raise setup_error or ConnectionError("websocket connection setup failed")

        request_exec_path = join_http_target_path(exec_path)
        req_lines = [f"GET {request_exec_path} HTTP/1.1"] + [f"{k}: {v}" for k, v in request_headers.items()] + ["", ""]
        request_send_started = True
        sock.sendall("\r\n".join(req_lines).encode("utf-8"))

        response_buf = bytearray()
        while b"\r\n\r\n" not in response_buf:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("websocket handshake failed: unexpected EOF")
            response_buf.extend(chunk)
            if len(response_buf) > 65536:
                raise ConnectionError("websocket handshake failed: headers too large")
        header_bytes, remaining = bytes(response_buf).split(b"\r\n\r\n", 1)
        header_lines = header_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
        if not header_lines:
            raise ConnectionError("websocket handshake failed: empty response")
        status_line = header_lines[0]
        try:
            status_code = int(status_line.split()[1])
        except Exception as exc:  # pragma: no cover - malformed response defensive path
            raise ConnectionError(f"websocket handshake failed: {status_line}") from exc
        header_map: dict[str, str] = {}
        for line in header_lines[1:]:
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            header_map[key.strip().lower()] = value.strip()
        if status_code != 101:
            body_text = remaining.decode("utf-8", errors="replace").strip()
            if not body_text:
                body_text = f"status={status_code}"
            result["error"] = f"exec websocket handshake failed: {body_text}"
            return result
        expected_accept = base64.b64encode(
            hashlib.sha1((sec_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        if header_map.get("sec-websocket-accept") != expected_accept:
            result["error"] = "exec websocket handshake failed: invalid server accept"
            return result
        if (
            "upgrade" not in header_map.get("connection", "").lower()
            or header_map.get("upgrade", "").lower() != "websocket"
        ):
            result["error"] = "exec websocket handshake failed: invalid upgrade headers"
            return result

        stdout_bytes = bytearray()
        stderr_bytes = bytearray()
        stdout_total = 0
        stderr_total = 0
        error_parts: list[str] = []
        exit_code: int | None = None
        terminal_status_seen = False
        timed_out = False
        frame_buffer = bytearray(remaining)
        fragmented_opcode: int | None = None
        fragmented_payload = bytearray()

        def _consume_message(payload: bytes) -> None:
            nonlocal exit_code, terminal_status_seen, stdout_total, stderr_total
            if not payload:
                return
            channel = payload[0]
            data_bytes = payload[1:]
            if channel == 1:
                stdout_total += len(data_bytes)
                stdout_bytes.extend(data_bytes[: max(0, DEFAULT_CAPTURE_BYTES - len(stdout_bytes))])
            elif channel == 2:
                stderr_total += len(data_bytes)
                stderr_bytes.extend(data_bytes[: max(0, DEFAULT_CAPTURE_BYTES - len(stderr_bytes))])
            elif channel == 3:
                text = data_bytes.decode("utf-8", errors="replace")
                parsed_exit, parsed_msg, parsed_success = _kube_exec_status_from_error_channel(text)
                if parsed_success is not None:
                    terminal_status_seen = True
                if parsed_exit is not None:
                    exit_code = parsed_exit
                elif parsed_success is True:
                    exit_code = 0
                if parsed_success is True:
                    return
                if parsed_msg:
                    error_parts.append(parsed_msg)
                elif text.strip():
                    error_parts.append(text)

        # Consume websocket stream until close or timeout.
        sock.settimeout(max(timeout, _KUBE_WS_READ_TIMEOUT))
        while True:
            try:
                fin, opcode, payload = _ws_recv_frame_details(sock, frame_buffer)
            except TimeoutError:
                timed_out = True
                break
            if opcode == 0x8:  # close
                break
            if opcode == 0x9:  # ping
                _ws_send_control(sock, 0xA, payload)
                continue
            if opcode == 0xA:  # pong
                continue
            if opcode == 0x0:
                if fragmented_opcode is None:
                    error_parts.append("unexpected websocket continuation frame")
                    break
                fragmented_payload.extend(payload)
                if fin:
                    _consume_message(bytes(fragmented_payload))
                    fragmented_opcode = None
                    fragmented_payload.clear()
                continue
            if opcode not in {0x1, 0x2}:
                continue
            if fragmented_opcode is not None:
                error_parts.append("interleaved websocket fragmented messages")
                break
            if fin:
                _consume_message(payload)
            else:
                fragmented_opcode = opcode
                fragmented_payload.extend(payload)

        for name, data, total in (
            ("stdout", bytes(stdout_bytes), stdout_total),
            ("stderr", bytes(stderr_bytes), stderr_total),
        ):
            if is_binary(data):
                result[name] = f"[binary {total} B]"
                result[f"{name}_base64"] = base64.b64encode(data).decode("ascii")
            else:
                result[name] = data.decode("utf-8", errors="replace")
            if total > len(data):
                result[f"{name}_truncated"] = True
                result[f"{name}_total"] = total
                result[f"{name}_base64"] = base64.b64encode(data).decode("ascii")
        if exit_code is not None:
            result["exit_code"] = exit_code
        error_text = " ".join(part.strip() for part in error_parts if part.strip()).strip()
        if fragmented_opcode is not None and not error_text:
            error_text = "exec websocket closed with an incomplete fragmented message"
        if not terminal_status_seen and not error_text:
            error_text = (
                "exec websocket timed out before terminal status"
                if timed_out
                else "exec websocket closed before terminal status"
            )
        if error_text:
            result["error"] = _clip(error_text, 200)
        result["ok"] = terminal_status_seen and exit_code == 0 and not bool(result["error"])
        return result
    except (OSError, ssl.SSLError, ValueError, ConnectionError) as exc:
        result["error"] = _friendly_error_from_exception(exc)
        if request_send_started:
            result["error"] += "; retry suppressed after exec upgrade request send began"
        return result
    finally:
        if sock is not None:
            try:
                _ws_send_close(sock)
            except Exception:
                pass
            try:
                sock.close()
            except OSError:
                pass


def _kube_status_message(status: int, payload: Any) -> str | None:
    if isinstance(payload, dict):
        raw = payload.get("message")
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
        reason = payload.get("reason")
        if isinstance(reason, str) and reason.strip():
            return reason.strip()
        kind = payload.get("kind")
        if isinstance(kind, str) and kind == "Status":
            code = payload.get("code")
            if isinstance(code, int):
                return f"kubernetes status code={code}"
    if status == 401:
        return "authentication required"
    if status == 403:
        return "request forbidden"
    if status == 404:
        return "endpoint not found"
    return None


_KUBE_GIT_VERSION_RE = re.compile(r"^v(?P<major>\d+)\.(?P<minor>\d+)\.\d+(?:[-+][0-9A-Za-z.-]+)?$")


def _looks_like_kube_version_info(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    git_version = payload.get("gitVersion")
    major = payload.get("major")
    minor = payload.get("minor")
    if not isinstance(git_version, str) or not isinstance(major, (str, int)) or not isinstance(minor, (str, int)):
        return False
    match = _KUBE_GIT_VERSION_RE.fullmatch(git_version.strip())
    if match is None:
        return False
    major_text = str(major).strip()
    minor_text = str(minor).strip().removesuffix("+")
    return major_text == match.group("major") and minor_text == match.group("minor")


def _looks_like_kube_api_versions(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    if payload.get("kind") != "APIVersions" or payload.get("apiVersion") != "v1":
        return False
    versions = payload.get("versions")
    return isinstance(versions, list) and "v1" in versions


def _looks_like_kube_discovery_groups(payload: Any) -> bool:
    if not isinstance(payload, dict) or payload.get("kind") != "APIGroupList" or payload.get("apiVersion") != "v1":
        return False
    groups = payload.get("groups")
    if not isinstance(groups, list):
        return False
    confirmed = set()
    for group in groups:
        if (
            not isinstance(group, dict)
            or not isinstance(group.get("name"), str)
            or group["name"] not in {"apps", "authentication.k8s.io"}
        ):
            continue
        name, versions = group["name"], group.get("versions")
        if not isinstance(versions, list) or not versions:
            return False
        for version in versions:
            if (
                not isinstance(version, dict)
                or not isinstance(version.get("version"), str)
                or re.fullmatch(r"v[0-9]+(?:(?:alpha|beta)[0-9]+)?", version["version"]) is None
                or version.get("groupVersion") != name + "/" + version["version"]
            ):
                return False
        if group.get("preferredVersion") not in versions:
            return False
        confirmed.add(name)
    return confirmed == {"apps", "authentication.k8s.io"}


def _looks_like_kube_core_resources(payload: Any) -> bool:
    if (
        not isinstance(payload, dict)
        or payload.get("kind") != "APIResourceList"
        or payload.get("apiVersion") != "v1"
        or payload.get("groupVersion") != "v1"
        or not isinstance(payload.get("resources"), list)
    ):
        return False
    expected = {"namespaces": ("Namespace", False), "pods": ("Pod", True)}
    confirmed = set()
    for resource in payload["resources"]:
        if (
            not isinstance(resource, dict)
            or not isinstance(resource.get("name"), str)
            or resource["name"] not in expected
        ):
            continue
        name = resource["name"]
        kind, namespaced = expected[name]
        verbs = resource.get("verbs")
        if (
            resource.get("kind") != kind
            or resource.get("namespaced") is not namespaced
            or not isinstance(verbs, list)
            or not all(isinstance(verb, str) for verb in verbs)
            or not {"get", "list"}.issubset(verbs)
        ):
            return False
        confirmed.add(name)
    return confirmed == set(expected)


def _looks_like_kube_auth_status(status: int, payload: Any) -> bool:
    if status not in {401, 403} or not isinstance(payload, dict):
        return False
    expected_reason = "Unauthorized" if status == 401 else "Forbidden"
    return (
        payload.get("kind") == "Status"
        and payload.get("apiVersion") == "v1"
        and payload.get("status") == "Failure"
        and payload.get("reason") == expected_reason
        and payload.get("code") == status
    )


def _looks_like_kube_api_payload(payload: Any) -> bool:
    """Return only strong, endpoint-independent Kubernetes payload shapes."""

    return _looks_like_kube_version_info(payload) or _looks_like_kube_api_versions(payload)


def _kube_version_text(version_payload: Any) -> str | None:
    if not isinstance(version_payload, dict):
        return None
    for key in ("gitVersion", "git_version"):
        raw = version_payload.get(key)
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    major = version_payload.get("major")
    minor = version_payload.get("minor")
    if isinstance(major, str) and isinstance(minor, str) and major.strip() and minor.strip():
        return f"v{major.strip()}.{minor.strip()}"
    return None


def _normalize_namespace_filters(values: list[str] | None) -> list[str]:
    if not values:
        return []
    items: list[str] = []
    seen: set[str] = set()
    for raw in values:
        for part in str(raw).split(","):
            token = part.strip()
            if not token:
                continue
            key = token.lower()
            if key in seen:
                continue
            seen.add(key)
            items.append(token)
    return items


def _parse_pod_selector(value: str | None) -> tuple[str | None, str | None]:
    raw = str(value or "").strip()
    if not raw:
        return None, None
    if "/" in raw:
        left, right = raw.split("/", 1)
        namespace = left.strip() or None
        pod = right.strip() or None
        return namespace, pod
    return None, raw


def _resolve_exec_pod_target(
    pod_selector: str | None,
    namespace_filters: list[str],
    enumerated_pods: list[dict[str, Any]] | None,
) -> tuple[str | None, str | None, str | None]:
    namespace_hint, pod_name = _parse_pod_selector(pod_selector)
    if not pod_name:
        return None, None, "missing --pod"
    if namespace_hint:
        return namespace_hint, pod_name, None
    if len(namespace_filters) == 1:
        return namespace_filters[0], pod_name, None
    if not isinstance(enumerated_pods, list):
        return None, None, "pod namespace is ambiguous; use --namespace or --pod <namespace/pod>"
    matches = []
    for item in enumerated_pods:
        if not isinstance(item, dict):
            continue
        if str(item.get("name") or "").strip() != pod_name:
            continue
        ns = str(item.get("namespace") or "").strip()
        if ns:
            matches.append(ns)
    unique_matches = sorted(set(matches))
    if len(unique_matches) == 1:
        return unique_matches[0], pod_name, None
    if len(unique_matches) > 1:
        return None, None, f"multiple pods named '{pod_name}' found in namespaces: {','.join(unique_matches)}"
    return None, None, f"pod '{pod_name}' not found"


def _kube_list_path(base_path: str, *, limit: int, continue_token: str | None) -> str:
    params = {"limit": str(limit)}
    if continue_token:
        params["continue"] = continue_token
    return f"{base_path}?{urllib.parse.urlencode(params)}"


def _invoke_kube_list_items(
    host: str,
    port: int,
    base_path: str,
    timeout: float,
    *,
    retries: int,
    **kwargs: Any,
) -> Any:
    return run_sync(_invoke_kube_list_items_steps(host, port, base_path, timeout, retries=retries, **kwargs))


def _invoke_kube_list_items_steps(
    host: str,
    port: int,
    base_path: str,
    timeout: float,
    *,
    retries: int,
    **kwargs: Any,
) -> Steps[Any]:
    if retries:
        kwargs["retries"] = retries
    return (yield DetectCall(_kube_list_items, (host, port, base_path, timeout), {**kwargs}))


def _kube_list_items(
    host: str,
    port: int,
    base_path: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    limit: int = _KUBE_LIST_PAGE_LIMIT,
    max_pages: int | None = None,
    client: HttpApiClient | None = None,
    response_size_cap: int = _KUBE_DATA_RESPONSE_CAP,
    retries: int = 0,
    discovery_budget: KubeDiscoveryReadBudget | None = None,
    item_sink: Callable[[dict[str, Any]], None] | None = None,
) -> KubeListResult:
    return run_sync(
        _kube_list_items_steps(
            host,
            port,
            base_path,
            timeout,
            use_https=use_https,
            insecure=insecure,
            ca_file=ca_file,
            token=token,
            username=username,
            password=password,
            limit=limit,
            max_pages=max_pages,
            client=client,
            response_size_cap=response_size_cap,
            retries=retries,
            discovery_budget=discovery_budget,
            item_sink=item_sink,
        )
    )


def _kube_list_items_steps(
    host: str,
    port: int,
    base_path: str,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    limit: int = _KUBE_LIST_PAGE_LIMIT,
    max_pages: int | None = None,
    client: HttpApiClient | None = None,
    response_size_cap: int = _KUBE_DATA_RESPONSE_CAP,
    retries: int = 0,
    discovery_budget: KubeDiscoveryReadBudget | None = None,
    item_sink: Callable[[dict[str, Any]], None] | None = None,
) -> Steps[KubeListResult]:
    items: list[dict[str, Any]] = []
    continue_token: str | None = None
    seen_continue_tokens: set[str] = set()
    last_status = 0
    access_confirmed = False
    page_limit = max(1, int(limit))
    effective_max_pages = _KUBE_MAX_LIST_PAGES if max_pages is None else max_pages
    pages = (
        itertools.count()
        if discovery_budget is not None and max_pages is None
        else range(max(1, int(effective_max_pages)))
    )
    with DiscoveryFrontier() if discovery_budget is not None else nullcontext(None) as token_history:
        for _page in pages:
            if discovery_budget is not None:
                reason = discovery_budget.reason()
                if reason is not None:
                    return KubeListResult(
                        items if access_confirmed else None,
                        last_status,
                        f"partial: {reason}" if access_confirmed else reason,
                        access_confirmed,
                        False,
                    )
            request_kwargs: dict[str, Any] = {
                "use_https": use_https,
                "insecure": insecure,
                "ca_file": ca_file,
                "token": token,
                "username": username,
                "password": password,
            }
            if client is not None:
                request_kwargs["client"] = client
            if response_size_cap != _KUBE_DATA_RESPONSE_CAP:
                request_kwargs["response_size_cap"] = response_size_cap
            if discovery_budget is not None:
                request_kwargs["discovery_budget"] = discovery_budget
            while True:
                path = _kube_list_path(base_path, limit=page_limit, continue_token=continue_token)
                status, payload, _headers, error = yield DetectCall(
                    _api_request_json_with_retries,
                    (host, port, "GET", path, timeout),
                    {"retries": retries, **request_kwargs},
                )
                oversized = error is not None and (error == "byte_budget" or ("exceeds" in error and "limit" in error))
                if (
                    discovery_budget is None
                    or not oversized
                    or page_limit <= 1
                    or discovery_budget.reason() is not None
                ):
                    break
                page_limit = max(1, page_limit // 2)
            last_status = status
            if error:
                error_text = f"partial: {error}" if access_confirmed else error
                return KubeListResult(items if access_confirmed else None, status, error_text, access_confirmed, False)
            if status != 200:
                error_text = _kube_status_message(status, payload) or f"unexpected status={status}"
                if access_confirmed:
                    error_text = f"partial: {error_text}"
                return KubeListResult(items if access_confirmed else None, status, error_text, access_confirmed, False)
            if not isinstance(payload, dict):
                error_text = "invalid kubernetes list response"
                if access_confirmed:
                    error_text = f"partial: {error_text}"
                return KubeListResult(items if access_confirmed else None, status, error_text, access_confirmed, False)
            raw_items = payload.get("items")
            if not isinstance(raw_items, list):
                error_text = "invalid kubernetes list items payload"
                if access_confirmed:
                    error_text = f"partial: {error_text}"
                return KubeListResult(items if access_confirmed else None, status, error_text, access_confirmed, False)
            access_confirmed = True
            for item in raw_items:
                if isinstance(item, dict):
                    if item_sink is None:
                        items.append(item)
                    else:
                        item_sink(item)
            metadata = payload.get("metadata")
            next_token = None
            if isinstance(metadata, dict):
                raw_continue = metadata.get("continue")
                if isinstance(raw_continue, str) and raw_continue.strip():
                    next_token = raw_continue.strip()
            if not next_token:
                return KubeListResult(items, status, None, True, True)
            repeated = (
                not token_history.claim(next_token) if token_history is not None else next_token in seen_continue_tokens
            )
            if next_token == continue_token or repeated:
                return KubeListResult(
                    items,
                    status,
                    "partial: pagination continue token repeated",
                    True,
                    False,
                )
            if token_history is None:
                seen_continue_tokens.add(next_token)
            continue_token = next_token
        return KubeListResult(items, last_status, "partial: pagination limit exceeded", access_confirmed, False)


def _metadata_name(item: dict[str, Any]) -> str:
    metadata = item.get("metadata")
    if not isinstance(metadata, dict):
        return "-"
    raw = metadata.get("name")
    return str(raw).strip() or "-"


def _metadata_namespace(item: dict[str, Any]) -> str:
    metadata = item.get("metadata")
    if not isinstance(metadata, dict):
        return "-"
    raw = metadata.get("namespace")
    return str(raw).strip() or "-"


def _decode_secret_data_value(raw_value: Any) -> str:
    if not isinstance(raw_value, str):
        return ""
    padded = raw_value + ("=" * (-len(raw_value) % 4))
    try:
        decoded = base64.b64decode(padded, validate=True)
    except Exception:
        return "<invalid-base64>"
    if not decoded:
        return "<empty>"
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return f"<binary:{len(decoded)}B>"
    return json.dumps(text, ensure_ascii=False)[1:-1]


def _list_namespaces(
    host: str,
    port: int,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    client: HttpApiClient | None = None,
    limit: int = _KUBE_LIST_PAGE_LIMIT,
    max_pages: int | None = None,
    response_size_cap: int = _KUBE_DATA_RESPONSE_CAP,
    retries: int = 0,
) -> KubeListResult:
    return run_sync(
        _list_namespaces_steps(
            host,
            port,
            timeout,
            use_https=use_https,
            insecure=insecure,
            ca_file=ca_file,
            token=token,
            username=username,
            password=password,
            client=client,
            limit=limit,
            max_pages=max_pages,
            response_size_cap=response_size_cap,
            retries=retries,
        )
    )


def _list_namespaces_steps(
    host: str,
    port: int,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    client: HttpApiClient | None = None,
    limit: int = _KUBE_LIST_PAGE_LIMIT,
    max_pages: int | None = None,
    response_size_cap: int = _KUBE_DATA_RESPONSE_CAP,
    retries: int = 0,
) -> Steps[KubeListResult]:
    result = _coerce_list_result(
        (
            yield DetectCall(
                _invoke_kube_list_items,
                (host, port, "/api/v1/namespaces", timeout),
                {
                    "use_https": use_https,
                    "insecure": insecure,
                    "ca_file": ca_file,
                    "token": token,
                    "username": username,
                    "password": password,
                    "client": client,
                    "limit": limit,
                    "max_pages": max_pages,
                    "response_size_cap": response_size_cap,
                    "retries": retries,
                },
            )
        )
    )
    items, status, error = result
    if items is None:
        return KubeListResult(None, status, error, result.access_confirmed, result.complete)
    out = sorted({_metadata_name(item) for item in items if _metadata_name(item) != "-"})
    return KubeListResult(out, status, error, result.access_confirmed, result.complete)


def _probe_namespace_access(
    host: str,
    port: int,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    client: HttpApiClient | None = None,
    retries: int = 0,
) -> tuple[bool | None, int, str | None]:
    return run_sync(
        _probe_namespace_access_steps(
            host,
            port,
            timeout,
            use_https=use_https,
            insecure=insecure,
            ca_file=ca_file,
            token=token,
            username=username,
            password=password,
            client=client,
            retries=retries,
        )
    )


def _probe_namespace_access_steps(
    host: str,
    port: int,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    client: HttpApiClient | None = None,
    retries: int = 0,
) -> Steps[tuple[bool | None, int, str | None]]:
    """Check namespace-list access with exactly one bounded response page."""

    namespaces, status, error = yield DetectCall(
        _list_namespaces,
        (host, port, timeout),
        {
            "use_https": use_https,
            "insecure": insecure,
            "ca_file": ca_file,
            "token": token,
            "username": username,
            "password": password,
            "client": client,
            "limit": 1,
            "max_pages": 1,
            "response_size_cap": _KUBE_AUTH_RESPONSE_CAP,
            "retries": retries,
        },
    )
    if namespaces is not None:
        # A continuation token is expected here: this probe intentionally reads
        # only one item to classify access and is not a truncated data request.
        return True, status, None
    if status in {401, 403}:
        return False, status, error
    return None, status, error


def _list_pods(
    host: str,
    port: int,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    namespaces: list[str],
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    client: HttpApiClient | None = None,
    retries: int = 0,
) -> KubeResourceResult:
    results: list[dict[str, Any]] = []
    access_confirmed = False
    all_denied = False
    complete = True
    if namespaces:
        target_namespaces = namespaces
    else:
        target_namespaces = []

    if not target_namespaces:
        list_result = _coerce_list_result(
            _invoke_kube_list_items(
                host,
                port,
                "/api/v1/pods",
                timeout,
                use_https=use_https,
                insecure=insecure,
                ca_file=ca_file,
                token=token,
                username=username,
                password=password,
                client=client,
                retries=retries,
            )
        )
        items, _status, error = list_result
        if items is None:
            return KubeResourceResult(None, error, access_denied=list_result.access_evidence is False)
        partial_errors: list[str] = [error] if error else []
        access_confirmed = list_result.access_confirmed
        complete = list_result.complete
        for item in items:
            spec = item.get("spec")
            status_obj = item.get("status")
            phase = "-"
            if isinstance(status_obj, dict):
                raw_phase = status_obj.get("phase")
                if isinstance(raw_phase, str) and raw_phase.strip():
                    phase = raw_phase.strip()
            containers = 0
            if isinstance(spec, dict):
                raw_containers = spec.get("containers")
                if isinstance(raw_containers, list):
                    containers = sum(1 for entry in raw_containers if isinstance(entry, dict))
            results.append(
                {
                    "namespace": _metadata_namespace(item),
                    "name": _metadata_name(item),
                    "phase": phase,
                    "containers": containers,
                }
            )
    else:
        partial_errors = []
        all_denied = True
        for namespace in target_namespaces:
            encoded_ns = urllib.parse.quote(namespace, safe="")
            list_result = _coerce_list_result(
                _invoke_kube_list_items(
                    host,
                    port,
                    f"/api/v1/namespaces/{encoded_ns}/pods",
                    timeout,
                    use_https=use_https,
                    insecure=insecure,
                    ca_file=ca_file,
                    token=token,
                    username=username,
                    password=password,
                    client=client,
                    retries=retries,
                )
            )
            items, _status, error = list_result
            all_denied = all_denied and list_result.access_evidence is False
            if items is None:
                error_text = f"{namespace}: {error}" if error else f"{namespace}: request failed"
                partial_errors.append(error_text)
                complete = False
                continue
            access_confirmed = True
            complete = complete and list_result.complete
            if error:
                partial_errors.append(f"{namespace}: {error}")
            for item in items:
                spec = item.get("spec")
                status_obj = item.get("status")
                phase = "-"
                if isinstance(status_obj, dict):
                    raw_phase = status_obj.get("phase")
                    if isinstance(raw_phase, str) and raw_phase.strip():
                        phase = raw_phase.strip()
                containers = 0
                if isinstance(spec, dict):
                    raw_containers = spec.get("containers")
                    if isinstance(raw_containers, list):
                        containers = sum(1 for entry in raw_containers if isinstance(entry, dict))
                results.append(
                    {
                        "namespace": namespace,
                        "name": _metadata_name(item),
                        "phase": phase,
                        "containers": containers,
                    }
                )
    results.sort(key=lambda item: (str(item.get("namespace") or ""), str(item.get("name") or "")))
    final_error = "; ".join(partial_errors) or None
    if access_confirmed and final_error and not final_error.startswith("partial:"):
        final_error = f"partial: {final_error}"
    return KubeResourceResult(
        results if access_confirmed else None, final_error, access_confirmed, complete, all_denied
    )


def _list_secrets(
    host: str,
    port: int,
    timeout: float,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    namespaces: list[str],
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    client: HttpApiClient | None = None,
    retries: int = 0,
    resource: str = "secrets",
    discovery_budget: KubeDiscoveryReadBudget | None = None,
    item_sink: Callable[[dict[str, Any]], None] | None = None,
) -> KubeResourceResult:
    results: list[dict[str, Any]] = SpoolingRecords() if discovery_budget is not None else []

    def add_item(item: dict[str, Any], forced_ns: str | None) -> None:
        data_map = item.get("data")
        decoded_data: dict[str, str] = {}
        if isinstance(data_map, dict):
            for key in sorted(data_map.keys()):
                decoded_data[str(key)] = (
                    str(data_map.get(key) or "")
                    if resource == "configmaps"
                    else _decode_secret_data_value(data_map.get(key))
                )
        if resource == "configmaps" and isinstance(item.get("binaryData"), dict):
            for key, value in item["binaryData"].items():
                decoded_data[str(key)] = _decode_secret_data_value(value)
        record = {
            "namespace": forced_ns or _metadata_namespace(item),
            "name": _metadata_name(item),
            "type": str(item.get("type") or "-"),
            "data": decoded_data,
        }
        if isinstance(results, SpoolingRecords):
            results.append(record, sort_key=f"{record['namespace']}\0{record['name']}")
        else:
            results.append(record)
        if item_sink is not None:
            # Scan on arrival, before the next list page is requested. Use the
            # original UTF-8 data rather than its escaped inventory display.
            source: dict[str, Any] = dict(record)
            source_data: dict[str, Any] = dict(decoded_data)
            encoded = item.get("binaryData") if resource == "configmaps" else data_map
            if isinstance(encoded, dict):
                for key, value in encoded.items():
                    try:
                        raw = base64.b64decode(str(value), validate=True)
                    except (ValueError, TypeError):
                        source_data.pop(str(key), None)
                        source.setdefault("data_errors", []).append(f"{key}: invalid_base64")
                    else:
                        # Preserve the declared byte source for shared encoding
                        # and archive dispatch. Inventory display stays above.
                        source_data[str(key)] = raw
            source["data"] = source_data
            item_sink(source)

    access_confirmed = False
    complete = True
    if not namespaces:
        list_result = _coerce_list_result(
            _invoke_kube_list_items(
                host,
                port,
                f"/api/v1/{resource}",
                timeout,
                use_https=use_https,
                insecure=insecure,
                ca_file=ca_file,
                token=token,
                username=username,
                password=password,
                client=client,
                retries=retries,
                **({"discovery_budget": discovery_budget} if discovery_budget is not None else {}),
                **({"item_sink": lambda item: add_item(item, None)} if discovery_budget is not None else {}),
            )
        )
        items, _status, error = list_result
        if items is None:
            return KubeResourceResult(None, error, False, False)
        partial_errors: list[str] = [error] if error else []
        access_confirmed = list_result.access_confirmed
        complete = list_result.complete
        for item in items:
            add_item(item, None)
    else:
        partial_errors = []
        for namespace in namespaces:
            if discovery_budget is not None and (budget_reason := discovery_budget.reason()) is not None:
                partial_errors.append(f"{namespace}: {budget_reason}")
                complete = False
                break
            encoded_ns = urllib.parse.quote(namespace, safe="")
            list_result = _coerce_list_result(
                _invoke_kube_list_items(
                    host,
                    port,
                    f"/api/v1/namespaces/{encoded_ns}/{resource}",
                    timeout,
                    use_https=use_https,
                    insecure=insecure,
                    ca_file=ca_file,
                    token=token,
                    username=username,
                    password=password,
                    client=client,
                    retries=retries,
                    **({"discovery_budget": discovery_budget} if discovery_budget is not None else {}),
                    **(
                        {"item_sink": lambda item, ns=namespace: add_item(item, ns)}
                        if discovery_budget is not None
                        else {}
                    ),
                )
            )
            items, _status, error = list_result
            if items is None:
                error_text = f"{namespace}: {error}" if error else f"{namespace}: request failed"
                partial_errors.append(error_text)
                complete = False
                continue
            access_confirmed = True
            complete = complete and list_result.complete
            if error:
                partial_errors.append(f"{namespace}: {error}")
            for item in items:
                add_item(item, namespace)
    if isinstance(results, SpoolingRecords):
        results.finish()
    else:
        results.sort(key=lambda item: (str(item.get("namespace") or ""), str(item.get("name") or "")))
    final_error = "; ".join(partial_errors) or None
    if access_confirmed and final_error and not final_error.startswith("partial:"):
        final_error = f"partial: {final_error}"
    return KubeResourceResult(results if access_confirmed else None, final_error, access_confirmed, complete)


def _auth_label(token: str | None, username: str | None, password: str | None) -> str:
    if token:
        return "token auth"
    if username is not None or password is not None:
        return f"{username or ''}:{password or ''}"
    return "anonymous access"


def _call_audit_kubeapi_host_with_thread_debug(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None,
    username: str | None,
    password: str | None,
    show_namespaces: bool,
    show_pods: bool,
    show_secrets: bool,
    namespace_filters: list[str],
    exec_pod: str | None,
    exec_command: str | None,
    debug: bool,
    run_deep_checks: bool,
    debug_emit: Callable[[str], None] | None,
) -> dict[str, Any]:
    def _invoke() -> dict[str, Any]:
        try:
            return _audit_kubeapi_host(
                host,
                port,
                timeout,
                retries,
                use_https=use_https,
                insecure=insecure,
                ca_file=ca_file,
                token=token,
                username=username,
                password=password,
                show_namespaces=show_namespaces,
                show_pods=show_pods,
                show_secrets=show_secrets,
                namespace_filters=namespace_filters,
                exec_pod=exec_pod,
                exec_command=exec_command,
                debug=debug,
                run_deep_checks=run_deep_checks,
            )
        except TypeError as exc:
            if not is_signature_compat_typeerror(exc, expected_keywords={"debug", "run_deep_checks"}):
                raise
            return _audit_kubeapi_host(
                host,
                port,
                timeout,
                retries,
                use_https=use_https,
                insecure=insecure,
                ca_file=ca_file,
                token=token,
                username=username,
                password=password,
                show_namespaces=show_namespaces,
                show_pods=show_pods,
                show_secrets=show_secrets,
                namespace_filters=namespace_filters,
                exec_pod=exec_pod,
                exec_command=exec_command,
            )

    if debug_emit is None:
        return _invoke()
    _THREAD_LOCAL_DEBUG_EMIT.callback = debug_emit
    try:
        return _invoke()
    finally:
        try:
            delattr(_THREAD_LOCAL_DEBUG_EMIT, "callback")
        except AttributeError:
            pass


def _deprecated_monolithic_audit_kubeapi_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None,
    username: str | None,
    password: str | None,
    show_namespaces: bool,
    show_pods: bool,
    show_secrets: bool,
    namespace_filters: list[str],
    exec_pod: str | None,
    exec_command: str | None,
    debug: bool = False,
    run_deep_checks: bool = True,
) -> dict[str, Any]:  # pragma: no cover - superseded by the lifecycle adapter below
    attempts = max(1, retries + 1)
    last_error: str | None = None
    debug_events: list[str] = []
    stages: list[dict[str, Any]] = []
    stage_durations_ms: dict[str, int] = {}
    stage_attempts: dict[str, int] = {}
    stage_failed_at: str | None = None
    debug_events_streamed = False

    def _debug(message: str) -> None:
        nonlocal debug_events_streamed
        if not debug:
            return
        debug_line = f"{host}:{port} {message}"
        debug_events.append(debug_line)
        live_emitter = _get_thread_debug_emitter()
        if live_emitter is not None:
            live_emitter(debug_line)
            debug_events_streamed = True

    def _debug_retry_decision(
        stage_name: str,
        *,
        attempt: int,
        max_attempts: int,
        delay_s: float,
        reason: str | None,
    ) -> None:
        reason_text = str(reason or "").strip() or "-"
        _debug(
            f"retry_decision stage={stage_name} attempt={attempt}/{max_attempts} "
            f"backoff={delay_s:.2f}s reason={reason_text}"
        )

    def _stage_trace(
        stage_name: str,
        *,
        attempt: int,
        started_at: float,
        result: str,
        error: str | None = None,
    ) -> None:
        nonlocal stage_failed_at
        duration_ms = int((time.monotonic() - started_at) * 1000)
        stage_attempts[stage_name] = max(int(stage_attempts.get(stage_name, 0)), int(attempt))
        stage_durations_ms[stage_name] = int(stage_durations_ms.get(stage_name, 0)) + duration_ms
        entry = {
            "stage_name": stage_name,
            "attempt": int(attempt),
            "duration_ms": int(duration_ms),
            "result": str(result),
            "error": str(error or "").strip() or None,
        }
        stages.append(entry)
        if stage_failed_at is None and result in {"fail", "timeout"}:
            stage_failed_at = stage_name
        _debug(
            f"stage_trace stage_name={stage_name} attempt={attempt} duration_ms={duration_ms} "
            f"result={result} error={str(error or '-').strip() or '-'}"
        )

    def _emit_stage_timing_summary(*, status: str, attempts_done: int, max_attempts: int) -> None:
        def _duration(stage_name: str) -> str:
            raw = stage_durations_ms.get(stage_name)
            if isinstance(raw, int):
                return f"{raw}ms"
            return "-"

        def _attempt_count(stage_name: str) -> int:
            raw = stage_attempts.get(stage_name)
            return int(raw) if isinstance(raw, int) else 0

        _debug(
            f"stage_timing_summary status={status} attempts={attempts_done}/{max_attempts} "
            f"detect={_duration(_STAGE_DETECT_PROTOCOL)} "
            f"auth={_duration(_STAGE_AUTH_INFERENCE)} "
            f"capabilities={_duration(_STAGE_ACCESS_CAPABILITIES)} "
            f"data={_duration(_STAGE_DATA)} "
            f"stage_attempts="
            f"detect:{_attempt_count(_STAGE_DETECT_PROTOCOL)},"
            f"auth:{_attempt_count(_STAGE_AUTH_INFERENCE)},"
            f"capabilities:{_attempt_count(_STAGE_ACCESS_CAPABILITIES)},"
            f"data:{_attempt_count(_STAGE_DATA)}"
        )

    def _record(payload: dict[str, Any], *, attempts_done: int, max_attempts: int) -> dict[str, Any]:
        if debug:
            _emit_stage_timing_summary(
                status=str(payload.get("status") or "fail"),
                attempts_done=attempts_done,
                max_attempts=max_attempts,
            )
        record = dict(payload)
        record["attempts"] = int(attempts_done)
        record["max_attempts"] = int(max_attempts)
        record["stages"] = list(stages)
        record["stage_failed_at"] = stage_failed_at
        record["stage_durations_ms"] = dict(stage_durations_ms)
        record["stage_attempts"] = dict(stage_attempts)
        record["debug_events"] = list(debug_events) if debug else []
        record["debug_events_streamed"] = bool(debug_events_streamed)
        return record

    for attempt in range(attempts):
        started = time.monotonic()
        _debug(f"attempt={attempt + 1}/{attempts} start timeout={timeout}s")
        stage1_started = time.monotonic()
        try:
            effective_insecure = bool(insecure)
            tls_auto_insecure = False
            version_status, version_payload, _vh, version_error = _api_get_json(
                host,
                port,
                "/version",
                timeout,
                use_https=use_https,
                insecure=effective_insecure,
                ca_file=ca_file,
            )
            api_status, api_payload, _ah, api_error = _api_get_json(
                host,
                port,
                "/api",
                timeout,
                use_https=use_https,
                insecure=effective_insecure,
                ca_file=ca_file,
            )
            if (
                use_https
                and not effective_insecure
                and not ca_file
                and (_is_tls_verify_error(version_error) or _is_tls_verify_error(api_error))
            ):
                effective_insecure = True
                tls_auto_insecure = True
                version_status, version_payload, _vh, version_error = _api_get_json(
                    host,
                    port,
                    "/version",
                    timeout,
                    use_https=use_https,
                    insecure=effective_insecure,
                    ca_file=ca_file,
                )
                api_status, api_payload, _ah, api_error = _api_get_json(
                    host,
                    port,
                    "/api",
                    timeout,
                    use_https=use_https,
                    insecure=effective_insecure,
                    ca_file=ca_file,
                )

            version_confirmed = version_status == 200 and _looks_like_kube_version_info(version_payload)
            api_confirmed = api_status == 200 and _looks_like_kube_api_versions(api_payload)
            auth_status_confirmed = (
                api_status == version_status
                and _looks_like_kube_auth_status(version_status, version_payload)
                and _looks_like_kube_auth_status(api_status, api_payload)
            )
            version_text = _kube_version_text(version_payload) if version_confirmed else None
            is_kubeapi = version_confirmed or api_confirmed or auth_status_confirmed

            if not is_kubeapi:
                if version_error and api_error:
                    raise ValueError(version_error if version_error == api_error else f"{version_error}; {api_error}")
                _stage_trace(
                    _STAGE_DETECT_PROTOCOL,
                    attempt=attempt + 1,
                    started_at=stage1_started,
                    result="not_kubeapi",
                    error=None,
                )
                return _record(
                    {
                        "timestamp": utc_now_iso(),
                        "host": host,
                        "port": port,
                        "https": use_https,
                        "insecure_effective": effective_insecure,
                        "tls_auto_insecure": tls_auto_insecure,
                        "is_kubeapi": False,
                        "status": "not_kubeapi",
                        "version": version_text,
                        "auth_required": None,
                        "auth_mode": None,
                        "auth_valid": None,
                        "namespace_filters": list(namespace_filters),
                        "show_namespaces": show_namespaces,
                        "show_pods": show_pods,
                        "show_secrets": show_secrets,
                        "exec_pod": exec_pod,
                        "exec_command": exec_command,
                        "exec_result": None,
                        "namespaces": [],
                        "pods": [],
                        "secrets": [],
                        "namespaces_error": None,
                        "pods_error": None,
                        "secrets_error": None,
                        "error": None,
                        "elapsed_ms": int((time.monotonic() - started) * 1000),
                        "can_list_namespaces": None,
                        "can_list_pods": None,
                        "can_list_secrets": None,
                        "can_exec_pod": None,
                    },
                    attempts_done=attempt + 1,
                    max_attempts=attempts,
                )
            _stage_trace(
                _STAGE_DETECT_PROTOCOL,
                attempt=attempt + 1,
                started_at=stage1_started,
                result="ok",
                error=None,
            )

            # Determine whether unauthenticated namespace listing is allowed.
            stage2_started = time.monotonic()
            unauth_ns_items, unauth_ns_status, unauth_ns_error = _list_namespaces(
                host,
                port,
                timeout,
                use_https=use_https,
                insecure=effective_insecure,
                ca_file=ca_file,
            )
            auth_required: bool | None
            if unauth_ns_items is not None:
                auth_required = False
            elif unauth_ns_status in {401, 403}:
                auth_required = True
            else:
                auth_required = None

            token_clean = (token or "").strip() or None
            username_value = username if username is not None else None
            password_value = password if password is not None else None
            auth_mode = "none"
            if token_clean:
                auth_mode = "token"
            elif username_value is not None or password_value is not None:
                auth_mode = "basic"

            auth_valid: bool | None = None
            auth_error: str | None = None
            access_namespaces: list[str] | None = None
            namespaces_error: str | None = None

            if auth_mode == "none":
                access_namespaces = unauth_ns_items if unauth_ns_items is not None else None
                namespaces_error = unauth_ns_error
            else:
                access_namespaces, auth_ns_status, auth_ns_error = _list_namespaces(
                    host,
                    port,
                    timeout,
                    use_https=use_https,
                    insecure=effective_insecure,
                    ca_file=ca_file,
                    token=token_clean,
                    username=username_value,
                    password=password_value,
                )
                if access_namespaces is not None:
                    auth_valid = True
                elif auth_ns_status in {401, 403}:
                    auth_valid = False
                    auth_error = auth_ns_error or "authentication failed"
                else:
                    auth_valid = None
                    auth_error = auth_ns_error
                namespaces_error = auth_ns_error

            if auth_mode == "none":
                if auth_required is False:
                    status = "open_no_auth"
                elif auth_required is True:
                    status = "auth_required"
                else:
                    status = "detected"
            else:
                if auth_valid is True:
                    status = "auth_valid"
                elif auth_valid is False:
                    status = "auth_failed"
                else:
                    status = "detected"

            can_list_namespaces: bool | None = None
            if auth_mode == "none":
                if auth_required is False:
                    can_list_namespaces = True
                elif auth_required is True:
                    can_list_namespaces = False
            else:
                if auth_valid is True:
                    can_list_namespaces = True
                elif auth_valid is False:
                    can_list_namespaces = False

            _stage_trace(
                _STAGE_AUTH_INFERENCE,
                attempt=attempt + 1,
                started_at=stage2_started,
                result=status,
                error=auth_error,
            )

            base_record = {
                "timestamp": utc_now_iso(),
                "host": host,
                "port": port,
                "https": use_https,
                "insecure_effective": effective_insecure,
                "tls_auto_insecure": tls_auto_insecure,
                "is_kubeapi": True,
                "status": status,
                "version": version_text,
                "auth_required": auth_required,
                "auth_mode": auth_mode,
                "auth_valid": auth_valid,
                "auth_error": auth_error,
                "namespace_filters": list(namespace_filters),
                "show_namespaces": show_namespaces,
                "show_pods": show_pods,
                "show_secrets": show_secrets,
                "exec_pod": exec_pod,
                "exec_command": exec_command,
                "exec_result": None,
                "namespaces": [],
                "pods": [],
                "secrets": [],
                "namespaces_error": namespaces_error,
                "pods_error": None,
                "secrets_error": None,
                "error": None,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "can_list_namespaces": can_list_namespaces,
                "can_list_pods": None,
                "can_list_secrets": None,
                "can_exec_pod": None,
            }

            if not run_deep_checks:
                _debug(f"attempt={attempt + 1}/{attempts} detect-only result={status}")
                return _record(base_record, attempts_done=attempt + 1, max_attempts=attempts)

            if status not in {"open_no_auth", "auth_valid"}:
                _debug(f"stage2_gate=skip reason=status={status}")
                return _record(base_record, attempts_done=attempt + 1, max_attempts=attempts)

            _debug(f"stage2_gate=run reason=status={status}")
            stage3_started = time.monotonic()
            _stage_trace(
                _STAGE_ACCESS_CAPABILITIES,
                attempt=attempt + 1,
                started_at=stage3_started,
                result="ok",
                error=None,
            )

            namespaces_out: list[str] = []
            pods_out: list[dict[str, Any]] = []
            secrets_out: list[dict[str, Any]] = []
            exec_out: dict[str, Any] | None = None
            pods_error: str | None = None
            secrets_error: str | None = None
            can_list_pods: bool | None = None
            can_list_secrets: bool | None = None
            can_exec_pod: bool | None = None

            list_token = token_clean if auth_mode == "token" and auth_valid is True else None
            list_user = username_value if auth_mode == "basic" and auth_valid is True else None
            list_pass = password_value if auth_mode == "basic" and auth_valid is True else None

            can_list = (auth_mode == "none" and auth_required is False) or (auth_valid is True)
            stage4_started = time.monotonic()
            if can_list:
                if show_namespaces and access_namespaces is not None:
                    namespaces_out = list(access_namespaces)
                elif show_namespaces:
                    ns_items, _ns_status, ns_error = _list_namespaces(
                        host,
                        port,
                        timeout,
                        use_https=use_https,
                        insecure=effective_insecure,
                        ca_file=ca_file,
                        token=list_token,
                        username=list_user,
                        password=list_pass,
                    )
                    if ns_items is not None:
                        namespaces_out = ns_items
                        namespaces_error = ns_error
                    else:
                        namespaces_error = ns_error

                if show_pods:
                    pods_items, pods_error = _list_pods(
                        host,
                        port,
                        timeout,
                        use_https=use_https,
                        insecure=effective_insecure,
                        ca_file=ca_file,
                        namespaces=namespace_filters,
                        token=list_token,
                        username=list_user,
                        password=list_pass,
                    )
                    if pods_items is not None:
                        pods_out = pods_items
                        can_list_pods = True
                    else:
                        can_list_pods = False

                if show_secrets:
                    secret_items, secrets_error = _list_secrets(
                        host,
                        port,
                        timeout,
                        use_https=use_https,
                        insecure=effective_insecure,
                        ca_file=ca_file,
                        namespaces=namespace_filters,
                        token=list_token,
                        username=list_user,
                        password=list_pass,
                    )
                    if secret_items is not None:
                        secrets_out = secret_items
                        can_list_secrets = True
                    else:
                        can_list_secrets = False

                if exec_pod and exec_command:
                    pods_for_resolution = pods_out if pods_out else None
                    if pods_for_resolution is None and not namespace_filters:
                        pods_items, pods_lookup_error = _list_pods(
                            host,
                            port,
                            timeout,
                            use_https=use_https,
                            insecure=effective_insecure,
                            ca_file=ca_file,
                            namespaces=[],
                            token=list_token,
                            username=list_user,
                            password=list_pass,
                        )
                        if pods_items is not None:
                            pods_for_resolution = pods_items
                        else:
                            exec_out = {
                                "namespace": None,
                                "pod": str(exec_pod),
                                "command": str(exec_command),
                                "ok": False,
                                "stdout": "",
                                "stderr": "",
                                "error": f"pod lookup failed: {pods_lookup_error or 'request failed'}",
                                "exit_code": None,
                            }
                    if exec_out is None:
                        resolved_ns, resolved_pod, resolve_error = _resolve_exec_pod_target(
                            exec_pod,
                            namespace_filters,
                            pods_for_resolution,
                        )
                        if resolve_error:
                            exec_out = {
                                "namespace": None,
                                "pod": str(exec_pod),
                                "command": str(exec_command),
                                "ok": False,
                                "stdout": "",
                                "stderr": "",
                                "error": resolve_error,
                                "exit_code": None,
                            }
                        else:
                            exec_out = _kube_exec_ws(
                                host,
                                port,
                                resolved_ns or "",
                                resolved_pod or "",
                                str(exec_command),
                                timeout,
                                use_https=use_https,
                                insecure=effective_insecure,
                                ca_file=ca_file,
                                token=list_token,
                                username=list_user,
                                password=list_pass,
                            )
                    if isinstance(exec_out, dict):
                        if bool(exec_out.get("ok")):
                            can_exec_pod = True
                        else:
                            exec_error_text = str(exec_out.get("error") or "").lower()
                            if any(
                                token_text in exec_error_text
                                for token_text in (
                                    "forbidden",
                                    "access denied",
                                    "unauthorized",
                                    "not allowed",
                                    "exec unavailable",
                                )
                            ):
                                can_exec_pod = False
                elif exec_pod or exec_command:
                    exec_out = {
                        "namespace": None,
                        "pod": str(exec_pod or ""),
                        "command": str(exec_command or ""),
                        "ok": False,
                        "stdout": "",
                        "stderr": "",
                        "error": "use --pod together with -X/--exec-command",
                        "exit_code": None,
                    }
                    can_exec_pod = False
            elif exec_pod or exec_command:
                exec_out = {
                    "namespace": None,
                    "pod": str(exec_pod or ""),
                    "command": str(exec_command or ""),
                    "ok": False,
                    "stdout": "",
                    "stderr": "",
                    "error": "exec unavailable without successful API access",
                    "exit_code": None,
                }
                can_exec_pod = False

            data_error = "; ".join(
                str(item)
                for item in (
                    namespaces_error,
                    pods_error,
                    secrets_error,
                    str(exec_out.get("error") or "").strip() if isinstance(exec_out, dict) else None,
                )
                if str(item or "").strip()
            )
            data_requested = bool(show_namespaces or show_pods or show_secrets or exec_pod or exec_command)
            _stage_trace(
                _STAGE_DATA,
                attempt=attempt + 1,
                started_at=stage4_started,
                result="error" if data_error else "ok" if data_requested else "skipped",
                error=data_error or None,
            )

            final_record = dict(base_record)
            final_record.update(
                {
                    "exec_result": exec_out,
                    "namespaces": namespaces_out,
                    "pods": pods_out,
                    "secrets": secrets_out,
                    "namespaces_error": namespaces_error,
                    "pods_error": pods_error,
                    "secrets_error": secrets_error,
                    "can_list_pods": can_list_pods,
                    "can_list_secrets": can_list_secrets,
                    "can_exec_pod": can_exec_pod,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "error": None,
                }
            )
            _debug(
                f"attempt={attempt + 1}/{attempts} result={status} total_ms={int((time.monotonic() - started) * 1000)}"
            )
            return _record(final_record, attempts_done=attempt + 1, max_attempts=attempts)
        except (OSError, ValueError, ConnectionError) as exc:
            last_error = str(exc)
            if attempt < attempts - 1:
                _stage_trace(
                    _STAGE_DETECT_PROTOCOL,
                    attempt=attempt + 1,
                    started_at=stage1_started,
                    result="retry",
                    error=last_error,
                )
                delay = _retry_delay(attempt)
                _debug_retry_decision(
                    _STAGE_DETECT_PROTOCOL,
                    attempt=attempt + 1,
                    max_attempts=attempts,
                    delay_s=delay,
                    reason=last_error,
                )
                time.sleep(delay)
                continue
            _stage_trace(
                _STAGE_DETECT_PROTOCOL,
                attempt=attempt + 1,
                started_at=stage1_started,
                result="fail",
                error=last_error,
            )
            if attempt >= attempts - 1:
                break
    return _record(
        {
            "timestamp": utc_now_iso(),
            "host": host,
            "port": port,
            "https": use_https,
            "insecure_effective": bool(insecure),
            "tls_auto_insecure": False,
            "is_kubeapi": False,
            "status": "fail",
            "version": None,
            "auth_required": None,
            "auth_mode": None,
            "auth_valid": None,
            "auth_error": None,
            "namespace_filters": list(namespace_filters),
            "show_namespaces": show_namespaces,
            "show_pods": show_pods,
            "show_secrets": show_secrets,
            "exec_pod": exec_pod,
            "exec_command": exec_command,
            "exec_result": None,
            "namespaces": [],
            "pods": [],
            "secrets": [],
            "namespaces_error": None,
            "pods_error": None,
            "secrets_error": None,
            "error": _friendly_error_text(last_error or "connection failed"),
            "elapsed_ms": None,
            "can_list_namespaces": None,
            "can_list_pods": None,
            "can_list_secrets": None,
            "can_exec_pod": None,
        },
        attempts_done=attempts,
        max_attempts=attempts,
    )


def _audit_kubeapi_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    use_https: bool,
    insecure: bool,
    ca_file: str | None,
    token: str | None,
    username: str | None,
    password: str | None,
    show_namespaces: bool,
    show_pods: bool,
    show_secrets: bool,
    namespace_filters: list[str],
    exec_pod: str | None,
    exec_command: str | None,
    debug: bool = False,
    run_deep_checks: bool = True,
) -> dict[str, Any]:
    """Compatibility adapter over the production detect/auth/data lifecycle."""

    state = KubeApiLifecycleState()
    args = SimpleNamespace(
        timeout=float(timeout),
        retries=int(retries),
        https=bool(use_https),
        insecure=bool(insecure),
        ca_file=ca_file,
        tls_ca=None,
        _proxy_config=None,
    )
    options = {
        "show_namespaces": bool(show_namespaces),
        "show_pods": bool(show_pods),
        "show_secrets": bool(show_secrets),
        "namespace_filters": list(namespace_filters),
        "exec_pod": exec_pod,
        "exec_command": exec_command,
    }
    credential = SimpleNamespace(token=token, username=username, password=password)
    ctx = SimpleNamespace(
        host=str(host),
        port=int(port),
        target=SimpleNamespace(scheme="https" if use_https else "http", path=""),
        args=args,
        credential=credential,
        lifecycle_state=state,
    )
    stages: list[dict[str, Any]] = []

    def _run_stage(name: str, operation: Callable[[], dict[str, Any]]) -> dict[str, Any]:
        started = time.monotonic()
        try:
            result = operation()
        except Exception as exc:  # noqa: BLE001 - compatibility boundary
            result = {
                "timestamp": utc_now_iso(),
                "host": str(host),
                "port": int(port),
                "is_kubeapi": False,
                "status": "fail",
                "error": _friendly_error_from_exception(exc),
            }
        stages.append(
            {
                "stage_name": name,
                "attempt": 1,
                "duration_ms": max(1, int((time.monotonic() - started) * 1000)),
                "result": "error" if result.get("status") == "fail" else "ok",
                "error": result.get("error"),
            }
        )
        return result

    try:
        record = _run_stage(_STAGE_DETECT_PROTOCOL, lambda: detect_kubeapi(ctx, options))
        if not record.get("is_kubeapi") or not run_deep_checks:
            return {**record, "stages": stages if debug else []}

        if token is not None or username is not None or password is not None:
            record = _run_stage(
                _STAGE_AUTH_INFERENCE,
                lambda: authenticate_kubeapi(ctx, record, options),
            )
        elif debug:
            stages.append(
                {
                    "stage_name": _STAGE_AUTH_INFERENCE,
                    "attempt": 1,
                    "duration_ms": 1,
                    "result": "ok",
                    "error": None,
                }
            )

        allowed = {
            "custom_header_access",
            "open_no_auth",
            "anonymous_limited",
            "auth_valid",
            "invalid_credentials_anonymous",
            "auth_unverified_anonymous",
        }
        if str(record.get("status") or "") in allowed:
            record = _run_stage(_STAGE_DATA, lambda: collect_kubeapi_data(ctx, record, options))
        if (exec_pod is None) != (exec_command is None):
            record["exec_result"] = {
                "namespace": None,
                "pod": exec_pod,
                "command": exec_command,
                "ok": False,
                "stdout": "",
                "stderr": "",
                "error": "use --pod together with -X/--exec-command",
                "exit_code": None,
            }
        if debug:
            stage_names = {str(item.get("stage_name")) for item in stages}
            if _STAGE_ACCESS_CAPABILITIES not in stage_names:
                stages.insert(
                    -1 if stages else 0,
                    {
                        "stage_name": _STAGE_ACCESS_CAPABILITIES,
                        "attempt": 1,
                        "duration_ms": 1,
                        "result": "ok",
                        "error": None,
                    },
                )
            record["debug_events"] = [
                f"{host}:{port} stage_timing_summary "
                + " ".join(f"{item['stage_name']}={item['duration_ms']}ms" for item in stages)
            ]
        record["stages"] = stages if debug else []
        record["elapsed_ms"] = _elapsed_ms(state)
        return record
    finally:
        state.close()


def _merge_stage2_record(detect_record: dict[str, Any], deep_record: dict[str, Any]) -> dict[str, Any]:
    merged = dict(detect_record)

    detect_debug_events = detect_record.get("debug_events")
    deep_debug_events = deep_record.get("debug_events")
    merged_debug_events: list[str] = []
    if isinstance(detect_debug_events, list):
        for item in detect_debug_events:
            if isinstance(item, str) and item.strip():
                merged_debug_events.append(item)
    if isinstance(deep_debug_events, list):
        for item in deep_debug_events:
            if isinstance(item, str) and item.strip():
                merged_debug_events.append(item)
    merged["debug_events"] = merged_debug_events
    merged["debug_events_streamed"] = bool(detect_record.get("debug_events_streamed")) or bool(
        deep_record.get("debug_events_streamed")
    )

    deep_fields = (
        "status",
        "version",
        "auth_required",
        "auth_mode",
        "auth_valid",
        "auth_error",
        "anonymous_access",
        "auth_verification_method",
        "auth_verified_identity",
        "exec_result",
        "namespaces",
        "pods",
        "secrets",
        "namespaces_error",
        "pods_error",
        "secrets_error",
        "elapsed_ms",
        "error",
        "can_list_namespaces",
        "can_list_pods",
        "can_list_secrets",
        "can_exec_pod",
        "namespaces_partial",
        "pods_partial",
        "secrets_partial",
        "attempts",
        "max_attempts",
        "stages",
        "stage_failed_at",
        "stage_durations_ms",
        "stage_attempts",
    )
    for field in deep_fields:
        merged[field] = deep_record.get(field)
    for field in (
        "token",
        "auth_observed_identity",
        "http_auth_context",
        "auth_inference_error",
        "inventory_source",
        "custom_header_scopes",
        "custom_header_auth_scopes",
    ):
        if field in deep_record:
            merged[field] = deep_record[field]
    return merged


def _kxc_prefix(record: dict[str, Any]) -> str:
    host = _clip(str(record.get("host") or "-"), 64)
    port = str(record.get("port") or "-")
    return f"{_KUBE_TAG:<8}\t{host}\t{port}\t"


def _bool_text(value: bool | None) -> str:
    if value is True:
        return "True"
    if value is False:
        return "False"
    return "unknown"


def _format_detect_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(record, ensure_ascii=False)

    prefix = _kxc_prefix(record)
    status = str(record.get("status") or "fail")
    if status == "fail":
        err = _clip(str(record.get("error") or "connection failed"), 96)
        return f"{prefix} [!] connection failed err={err}"
    if status == "not_kubeapi":
        return f"{prefix} [-] not a Kubernetes API"

    version_text = str(record.get("version") or "-")
    auth_required_text = _bool_text(record.get("auth_required"))
    return (
        f"{prefix} [*] Kubernetes API (auth required:{auth_required_text}) "
        f"(namespaces access:{_bool_text(record.get('can_list_namespaces'))}) "
        f"(pods access:{_bool_text(record.get('can_list_pods'))}) (version:{version_text})"
    )


def _status_summary_line(record: dict[str, Any]) -> str | None:
    status = str(record.get("status") or "fail")
    if status in {"fail", "not_kubeapi"}:
        return None
    auth_mode = str(record.get("auth_mode") or "none")
    auth_valid = record.get("auth_valid")
    if auth_valid is None and record.get("credentials_source") == "default":
        return None
    auth_error = str(record.get("auth_error") or "").strip()
    username = None
    password = None
    if auth_mode == "basic":
        # Not persisted in record intentionally; summary body is generic for JSON outputs.
        username = str(record.get("_username_display") or "")
        password = str(record.get("_password_display") or "")

    counts: list[str] = []
    for resource in ("namespaces", "pods", "secrets"):
        if not record.get(f"show_{resource}"):
            continue
        rows = record.get(resource)
        count = None
        partial = False
        if record.get(f"can_list_{resource}") is True and isinstance(rows, list):
            partial = bool(record.get(f"{resource}_partial") or record.get(f"{resource}_error"))
            if rows or not partial:
                count = len(rows)
        count_text = format_count_value(count, state="partial" if partial else None)
        counts.append(f"({resource}:{count_text})")
    counts_text = f" {' '.join(counts)}" if counts else ""

    if auth_mode == "none":
        auth_required = record.get("auth_required")
        if auth_required is True:
            # The detect line already renders ``auth required:True``. Repeating
            # the same state as a negative result adds noise and can be
            # mistaken for a second failed check.
            return None
        if auth_required is False:
            return None
        return "[*] detected"

    if auth_valid is True:
        if auth_mode == "token":
            return f"[+] token auth{counts_text}"
        cred_display = f"{username or ''}:{password or ''}" if (username or password) else "basic auth"
        return f"[+] {cred_display}{counts_text}"
    if auth_valid is False:
        if auth_mode == "token":
            body = "[-] token auth failed"
        else:
            cred_display = f"{username or ''}:{password or ''}" if (username or password) else "basic auth"
            body = f"[-] {cred_display} auth failed"
        if auth_error:
            body += f" err={_clip(auth_error, 80)}"
        return body
    if record.get("http_auth_context"):
        label = "token auth" if auth_mode == "token" else "authentication"
        return f"[*] {label} unverified (reason:custom HTTP authentication headers)"
    body = "[!] token auth verification unavailable" if auth_mode == "token" else "[!] authentication check unavailable"
    if auth_error:
        body += f" err={_clip(auth_error, 80)}"
    return body


def _format_detail_records(record: dict[str, Any], output_format: str, *, debug: bool = False) -> list[str]:
    if output_format == "json":
        return []
    status = str(record.get("status") or "fail")
    if status in {"fail", "not_kubeapi"}:
        return []
    access_blocked = status in {"auth_required", "auth_failed"}
    if access_blocked and not debug:
        return []

    prefix = _kxc_prefix(record)
    lines: list[str] = []
    if debug and record.get("auth_error"):
        lines.append(f"{prefix} [*] Authentication verification err={record['auth_error']}")
    anonymous_identity = str(record.get("auth_mode") or "none") == "none"

    if bool(record.get("show_namespaces")):
        namespaces = record.get("namespaces")
        err = str(record.get("namespaces_error") or "").strip()
        lines.append(f"{prefix} [*] Namespaces Enumeration")
        if isinstance(namespaces, list) and namespaces:
            for item in namespaces:
                lines.append(f"{prefix} {str(item)}")
        elif err:
            lines.append(
                f"{prefix} [-] namespaces unavailable: "
                f"{_format_resource_error(err, debug=debug, width=96, anonymous=anonymous_identity)}"
            )
        else:
            lines.append(f"{prefix} <no namespaces>")

    if bool(record.get("show_pods")) and not access_blocked:
        pods = record.get("pods")
        err = str(record.get("pods_error") or "").strip()
        filters = record.get("namespace_filters")
        ns_scope = ",".join(str(item) for item in filters) if isinstance(filters, list) and filters else "all"
        lines.append(f"{prefix} [*] Pods Enumeration (namespace:{ns_scope})")
        if isinstance(pods, list) and pods:
            for item in pods:
                if not isinstance(item, dict):
                    continue
                ns = str(item.get("namespace") or "-")
                name = str(item.get("name") or "-")
                phase = str(item.get("phase") or "-")
                containers = item.get("containers")
                containers_text = (
                    str(containers)
                    if isinstance(containers, int) and not isinstance(containers, bool) and containers >= 0
                    else "unknown"
                )
                lines.append(f"{prefix} {ns}/{name} (phase:{phase}) (containers:{containers_text})")
        elif err:
            lines.append(
                f"{prefix} [-] pods unavailable: "
                f"{_format_resource_error(err, debug=debug, width=96, anonymous=anonymous_identity)}"
            )
        else:
            lines.append(f"{prefix} <no pods>")

    if bool(record.get("show_secrets")) and not access_blocked:
        secrets = record.get("secrets")
        err = str(record.get("secrets_error") or "").strip()
        filters = record.get("namespace_filters")
        ns_scope = ",".join(str(item) for item in filters) if isinstance(filters, list) and filters else "all"
        lines.append(f"{prefix} [*] Secrets Enumeration (namespace:{ns_scope})")
        if isinstance(secrets, list) and secrets:
            for item in secrets:
                if not isinstance(item, dict):
                    continue
                ns = str(item.get("namespace") or "-")
                name = str(item.get("name") or "-")
                secret_type = str(item.get("type") or "-")
                data = item.get("data")
                key_count = len(data) if isinstance(data, dict) else 0
                lines.append(f"{prefix} {ns}/{name} (type:{secret_type}) (keys:{key_count})")
                if isinstance(data, dict):
                    for key in sorted(data.keys()):
                        lines.append(f"{prefix} {key}:{str(data.get(key) or '')}")
        elif err:
            lines.append(
                f"{prefix} [-] secrets unavailable: "
                f"{_format_resource_error(err, debug=debug, width=96, anonymous=anonymous_identity)}"
            )
        else:
            lines.append(f"{prefix} <no secrets>")

    for resource in ("namespaces", "pods", "secrets"):
        if not record.get(f"show_{resource}") or not record.get(resource):
            continue
        coverage_error = record.get(f"{resource}_error")
        if record.get(f"{resource}_partial") or coverage_error:
            reason = str(coverage_error or "incomplete inventory")
            lines.append(f"{prefix} [-] {resource} coverage:partial err={_clip(reason, 120)}")

    exec_result = record.get("exec_result") if not access_blocked else None
    if isinstance(exec_result, dict):
        exec_ns = str(exec_result.get("namespace") or "").strip()
        exec_pod = str(exec_result.get("pod") or "").strip() or str(record.get("exec_pod") or "").strip() or "-"
        exec_target = f"{exec_ns}/{exec_pod}" if exec_ns else exec_pod
        command_text = str(exec_result.get("command") or record.get("exec_command") or "").strip()
        lines.append(f"{prefix} [*] Exec Pod {exec_target}")
        if command_text:
            lines.append(f"{prefix} [*] Command: {command_text}")
        ok = bool(exec_result.get("ok"))
        error_text = str(exec_result.get("error") or "").strip()
        exit_code = exec_result.get("exit_code")
        if ok:
            tail = ""
            if isinstance(exit_code, int):
                tail = f" (exit:{exit_code})"
            lines.append(f"{prefix} [+] exec succeeded{tail}")
        else:
            tail = ""
            if isinstance(exit_code, int):
                tail = f" (exit:{exit_code})"
            if error_text:
                lines.append(f"{prefix} [-] exec failed{tail} err={_clip(error_text, 120)}")
            else:
                lines.append(f"{prefix} [-] exec failed{tail}")

        stdout_text = str(exec_result.get("stdout") or "")
        stderr_text = str(exec_result.get("stderr") or "")
        if stdout_text:
            lines.append(f"{prefix} [*] STDOUT")
            for line in stdout_text.splitlines():
                lines.append(f"{prefix} {line}")
            if isinstance(exec_result.get("stdout_base64"), str):
                try:
                    binary = base64.b64decode(exec_result["stdout_base64"], validate=True)
                    lines.extend(f"{prefix} {line}" for line in hex_preview(binary, limit=32))
                except ValueError:
                    pass
        if stderr_text:
            lines.append(f"{prefix} [*] STDERR")
            for line in stderr_text.splitlines():
                lines.append(f"{prefix} {line}")
            if isinstance(exec_result.get("stderr_base64"), str):
                try:
                    binary = base64.b64decode(exec_result["stderr_base64"], validate=True)
                    lines.extend(f"{prefix} {line}" for line in hex_preview(binary, limit=32))
                except ValueError:
                    pass
        if not stdout_text and not stderr_text:
            lines.append(f"{prefix} <no exec output>")

    return lines


def _render_colored_kubeapi_line(console: Console, line: str) -> bool:
    if render_colored_marker_line(
        console,
        line,
        tag=_KUBE_TAG,
        include_auth_required=False,
        booleans=(
            BooleanColorRule(
                "auth required", true_color="bright_green", false_color="true_red", unknown_color="orange"
            ),
            BooleanColorRule(
                "namespaces access", true_color="true_red", false_color="bright_green", unknown_color="orange"
            ),
            BooleanColorRule("pods access", true_color="true_red", false_color="bright_green", unknown_color="orange"),
        ),
        counts=(
            CountColorRule("secrets", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("pods", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("namespaces", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("keys", "true_red", unknown_color="orange", zero_color="bright_green"),
        ),
        regexes=(
            (r"coverage:partial.*", "orange"),
            (r"(?:token auth|authentication) unverified.*", "orange"),
            (r"Authentication verification err=.*", "orange"),
        ),
    ):
        return True
    if line.startswith(_KUBE_TAG) and "\t" in line:
        return render_tagged_detail_line(
            console, line, tag=_KUBE_TAG, default_color="orange", resource_counts=("containers", "keys")
        )
    return False


def _adopt_kubeapi_origin(state: KubeApiLifecycleState, headers: dict[str, str]) -> None:
    final_url = headers.pop(_KUBE_EFFECTIVE_URL_HEADER, None)
    if not final_url or state.host is None or state.port is None:
        return
    scheme, host, port = http_response_origin(
        SimpleNamespace(final_url=final_url),
        fallback_scheme="https" if state.use_https else "http",
        fallback_host=state.host,
        fallback_port=state.port,
    )
    state.use_https = scheme == "https"
    state.host = host
    state.port = port
    state.origin_resolved = True


def _lifecycle_get_json_with_retries(
    ctx: Any,
    state: KubeApiLifecycleState,
    path: str,
    *,
    response_size_cap: int,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
) -> tuple[int, Any, dict[str, str], str | None]:
    return run_sync(
        _lifecycle_get_json_with_retries_steps(
            ctx, state, path, response_size_cap=response_size_cap, token=token, username=username, password=password
        )
    )


def _lifecycle_get_json_with_retries_steps(
    ctx: Any,
    state: KubeApiLifecycleState,
    path: str,
    *,
    response_size_cap: int,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
) -> Steps[tuple[int, Any, dict[str, str], str | None]]:
    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    timeout = float(getattr(ctx.args, "timeout", 5.0))
    last_result: tuple[int, Any, dict[str, str], str | None] = (0, None, {}, "request failed")
    attempt = 0
    scheme_fallback_attempted = False
    while attempt < attempts:
        client = _state_http_client_or_none(state, response_size_cap=response_size_cap)
        last_result = yield DetectCall(
            _api_request_json_with_retries,
            (str(state.host or ctx.host), int(state.port or ctx.port), "GET", path, timeout),
            {
                "retries": 0,
                "use_https": state.use_https,
                "insecure": state.insecure,
                "ca_file": state.ca_file,
                "token": token,
                "username": username,
                "password": password,
                "response_size_cap": response_size_cap,
                **({"client": client} if client is not None else {}),
            },
        )
        _adopt_kubeapi_origin(state, last_result[2])
        error = last_result[3]
        if error and state.use_https and not state.insecure and not state.ca_file and _is_tls_verify_error(error):
            state.switch_to_insecure()
            # TLS fallback retries this endpoint immediately and does not
            # consume the caller's network retry budget.
            continue
        if error and state.ca_file and _is_tls_verify_error(error):
            return last_result
        if error and not scheme_fallback_attempted and not state.origin_resolved:
            scheme_fallback_attempted = True
            state.switch_scheme()
            continue
        if not _is_retryable_request_error(error):
            return last_result
        attempt += 1
        if attempt < attempts:
            (yield DetectDelay(_retry_delay(attempt - 1)))
    return last_result


def _lifecycle_request_json_with_retries(
    ctx: Any,
    state: KubeApiLifecycleState,
    method: str,
    path: str,
    *,
    response_size_cap: int,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
    json_body: Any = None,
) -> tuple[int, Any, dict[str, str], str | None]:
    if method.upper() == "GET" and json_body is None:
        return _lifecycle_get_json_with_retries(
            ctx,
            state,
            path,
            response_size_cap=response_size_cap,
            token=token,
            username=username,
            password=password,
        )
    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    result: tuple[int, Any, dict[str, str], str | None] = (0, None, {}, "request failed")
    attempt = 0
    while attempt < attempts:
        result = _api_request_json_with_retries(
            str(state.host or ctx.host),
            int(state.port or ctx.port),
            method,
            path,
            float(getattr(ctx.args, "timeout", 5.0)),
            retries=0,
            use_https=state.use_https,
            insecure=state.insecure,
            ca_file=state.ca_file,
            token=token,
            username=username,
            password=password,
            client=_state_http_client_or_none(state, response_size_cap=response_size_cap),
            response_size_cap=response_size_cap,
            json_body=json_body,
        )
        _adopt_kubeapi_origin(state, result[2])
        if (
            result[3]
            and state.use_https
            and not state.insecure
            and not state.ca_file
            and _is_tls_verify_error(result[3])
        ):
            state.switch_to_insecure()
            continue
        if result[3] and state.ca_file and _is_tls_verify_error(result[3]):
            return result
        if not _is_retryable_request_error(result[3]):
            return result
        attempt += 1
        if attempt < attempts:
            time.sleep(_retry_delay(attempt - 1))
    return result


def _elapsed_ms(state: KubeApiLifecycleState) -> int:
    started = state.started_at or time.monotonic()
    return max(0, int((time.monotonic() - started) * 1000))


def _probe_pod_access(
    ctx: Any,
    state: KubeApiLifecycleState,
    options: dict[str, Any],
    *,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
) -> tuple[bool | None, int, str | None]:
    return run_sync(_probe_pod_access_steps(ctx, state, options, token=token, username=username, password=password))


def _probe_pod_access_steps(
    ctx: Any,
    state: KubeApiLifecycleState,
    options: dict[str, Any],
    *,
    token: str | None = None,
    username: str | None = None,
    password: str | None = None,
) -> Steps[tuple[bool | None, int, str | None]]:
    """Check one PodList page per requested scope; never follow continuation."""
    namespaces = list(options.get("namespace_filters") or [])
    paths = (
        [f"/api/v1/namespaces/{urllib.parse.quote(ns, safe='')}/pods" for ns in namespaces]
        if namespaces
        else ["/api/v1/pods"]
    )
    allowed = False
    unknown = False
    last_status = 0
    errors: list[str] = []
    for path in paths:
        status, payload, _headers, error = yield DetectCall(
            _lifecycle_get_json_with_retries,
            (ctx, state, path + "?limit=1"),
            {"response_size_cap": _KUBE_AUTH_RESPONSE_CAP, "token": token, "username": username, "password": password},
        )
        last_status = status
        if (
            not error
            and status == 200
            and isinstance(payload, dict)
            and payload.get("kind") == "PodList"
            and isinstance(payload.get("items"), list)
        ):
            allowed = True  # Empty PodList proves the permission too.
        elif error or status not in {401, 403}:
            unknown = True
            errors.append(error or f"invalid pods access response status={status}")
        else:
            errors.append(_kube_status_message(status, payload) or f"pods access denied status={status}")
    return (True, 200, None) if allowed else (None if unknown else False, last_status, "; ".join(errors) or None)


def _resource_auth_required(namespaces: bool | None, pods: bool | None) -> bool | None:
    if namespaces is True or pods is True:
        return False
    if namespaces is False and pods is False:
        return True
    return None


def detect_kubeapi(ctx: Any, options: dict[str, Any]) -> dict[str, Any]:
    return run_sync(detect_kubeapi_steps(ctx, options))


def detect_kubeapi_steps(ctx: Any, options: dict[str, Any]) -> Steps[dict[str, Any]]:
    state = ctx.lifecycle_state
    if not isinstance(state, KubeApiLifecycleState):
        raise TypeError("kubeapi lifecycle state is unavailable")
    target_scheme = str(ctx.target.scheme or "").lower() if ctx.target is not None else ""
    state.use_https = (
        target_scheme == "https" if target_scheme in {"http", "https"} else bool(getattr(ctx.args, "https", True))
    )
    state.ca_file = getattr(ctx.args, "ca_file", None) or getattr(ctx.args, "tls_ca", None)
    state.insecure = not bool(state.ca_file)
    state.proxy = getattr(ctx.args, "_proxy_config", None)
    state.configure_transport(str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0)))
    version_status, version_payload, _headers, version_error = yield DetectCall(
        _lifecycle_get_json_with_retries, (ctx, state, "/version"), {"response_size_cap": _KUBE_DETECT_RESPONSE_CAP}
    )
    version_confirmed = version_status == 200 and _looks_like_kube_version_info(version_payload)
    version_auth_status = _looks_like_kube_auth_status(version_status, version_payload)
    api_status = 0
    api_payload: Any = None
    api_error: str | None = None
    if not version_confirmed:
        api_status, api_payload, _headers, api_error = yield DetectCall(
            _lifecycle_get_json_with_retries, (ctx, state, "/api"), {"response_size_cap": _KUBE_DETECT_RESPONSE_CAP}
        )

    api_confirmed = api_status == 200 and _looks_like_kube_api_versions(api_payload)
    api_auth_status = _looks_like_kube_auth_status(api_status, api_payload)
    auth_status_confirmed = version_auth_status and api_auth_status
    is_kubeapi = version_confirmed or api_confirmed or auth_status_confirmed
    # A gateway may hide version/core discovery while leaving public typed
    # discovery available. Require two independent coherent schemas, never a
    # realm/header/title, and keep resource authorization probes separate.
    discovery_errors: list[str] = []
    opaque_gate = not is_kubeapi and (version_status in {401, 403} or api_status in {401, 403})
    hidden_discovery = not is_kubeapi and version_status == api_status == 404
    if (opaque_gate or hidden_discovery) and not version_error and not api_error:
        groups_status, groups, _headers, groups_error = yield DetectCall(
            _lifecycle_get_json_with_retries, (ctx, state, "/apis"), {"response_size_cap": _KUBE_DETECT_RESPONSE_CAP}
        )
        if groups_error:
            discovery_errors.append(str(groups_error))
        if groups_status == 200 and _looks_like_kube_discovery_groups(groups):
            resources_status, resources, _headers, resources_error = yield DetectCall(
                _lifecycle_get_json_with_retries,
                (ctx, state, "/api/v1"),
                {"response_size_cap": _KUBE_DETECT_RESPONSE_CAP},
            )
            if resources_error:
                discovery_errors.append(str(resources_error))
            is_kubeapi = resources_status == 200 and _looks_like_kube_core_resources(resources)
    version = _kube_version_text(version_payload) if version_confirmed else None
    if not is_kubeapi:
        errors = [str(value) for value in (version_error, api_error, *discovery_errors) if value]
        last_error = "; ".join(errors) or None
        return {
            "timestamp": utc_now_iso(),
            "host": str(ctx.host),
            "port": int(ctx.port),
            "https": state.use_https,
            "insecure_effective": state.insecure,
            "tls_auto_insecure": state.tls_auto_insecure,
            "is_kubeapi": False,
            "status": "unverified" if opaque_gate else "fail" if last_error else "not_kubeapi",
            "version": version,
            "auth_required": None,
            "anonymous_access": "unknown",
            "auth_mode": "none",
            "auth_valid": None,
            "auth_error": None,
            "auth_verification_method": None,
            "auth_verified_identity": None,
            "namespaces_partial": False,
            "pods_partial": False,
            "secrets_partial": False,
            "elapsed_ms": _elapsed_ms(state),
            "error": last_error,
        }

    state.origin_resolved = True

    namespace_access: bool | None
    ns_status: int
    ns_error: str | None
    # Permissions on /version and /api do not establish resource-list rights.
    namespace_access, ns_status, ns_error = yield DetectCall(
        _probe_namespace_access,
        (str(state.host or ctx.host), int(state.port or ctx.port), float(getattr(ctx.args, "timeout", 5.0))),
        {
            "use_https": state.use_https,
            "insecure": state.insecure,
            "ca_file": state.ca_file,
            "client": _state_http_client_or_none(state, response_size_cap=_KUBE_AUTH_RESPONSE_CAP),
            "retries": int(getattr(ctx.args, "retries", 0) or 0),
        },
    )
    pod_probe = yield DetectCall(_probe_pod_access, (ctx, state, options), {})
    state.anonymous_pod_probe = state.access_pod_probe = pod_probe
    namespaces: list[str] | None = [] if namespace_access is True else None
    state.anonymous_namespaces = namespaces
    state.anonymous_namespaces_error = ns_error
    state.access_namespaces = namespaces
    state.access_namespaces_error = ns_error
    state.anonymous_namespace_status = ns_status
    state.access_namespace_status = ns_status
    if namespace_access is True:
        anonymous_access = "open"
        auth_required: bool | None = False
        record_status = "open_no_auth"
    elif ns_status == 403:
        anonymous_access = "limited"
        auth_required = False
        record_status = "anonymous_limited"
    elif ns_status == 401:
        anonymous_access = "disabled"
        auth_required = True
        record_status = "auth_required"
    else:
        anonymous_access = "unknown"
        auth_required = None
        record_status = "detected"
    state.anonymous_access = anonymous_access
    auth_required = _resource_auth_required(namespace_access, pod_probe[0])
    if pod_probe[0] is True:
        record_status = "open_no_auth"
    result = {
        "timestamp": utc_now_iso(),
        "host": str(ctx.host),
        "port": int(ctx.port),
        "https": state.use_https,
        "insecure_effective": state.insecure,
        "tls_auto_insecure": state.tls_auto_insecure,
        "is_kubeapi": True,
        "status": record_status,
        "version": version,
        "auth_required": auth_required,
        "anonymous_access": anonymous_access,
        "auth_mode": "none",
        "auth_valid": None,
        "auth_error": None,
        "auth_verification_method": None,
        "auth_verified_identity": None,
        "namespace_filters": list(options["namespace_filters"]),
        "show_namespaces": bool(options["show_namespaces"]),
        "show_pods": bool(options["show_pods"]),
        "show_secrets": bool(options["show_secrets"]),
        "exec_pod": options["exec_pod"],
        "exec_command": options["exec_command"],
        "exec_result": None,
        "namespaces": [],
        "pods": [],
        "secrets": [],
        "namespaces_error": ns_error,
        "pods_error": None,
        "secrets_error": None,
        "can_list_namespaces": namespace_access,
        "can_list_pods": pod_probe[0],
        "pods_access_error": pod_probe[2],
        "can_list_secrets": None,
        "can_exec_pod": None,
        "namespaces_partial": False,
        "pods_partial": False,
        "secrets_partial": False,
        "elapsed_ms": _elapsed_ms(state),
        "error": None,
    }
    if bool(getattr(ctx.args, "defcreds", False)):
        basic_status, _basic_payload, basic_headers, _basic_error = yield DetectCall(
            _lifecycle_get_json_with_retries,
            (ctx, state, "/api/v1/namespaces"),
            {"response_size_cap": _KUBE_AUTH_RESPONSE_CAP},
        )
        challenge = str(basic_headers.get("www-authenticate") or "")
        result["credential_verification_status"] = (
            "available" if basic_status == 401 and re.search(r"(?:^|,)\s*Basic\b", challenge, re.I) else "unavailable"
        )
    custom_context = _kube_custom_auth_context()
    if custom_context is not None:
        # access_* describes the request actually made. It is still usable
        # for data, but cannot serve as an anonymous credential differential.
        state.anonymous_namespaces = None
        state.anonymous_namespaces_error = str(custom_context["reason"])
        state.anonymous_namespace_status = 0
        state.anonymous_pod_probe = None
        state.anonymous_access = "unknown"
        result.update(
            auth_required=None,
            anonymous_access="unknown",
            auth_inference_error=custom_context["reason"],
            http_auth_context=custom_context,
            inventory_source="custom_headers",
            status="custom_header_access",
            custom_header_scopes={
                "namespaces": {"access": namespace_access, "status": ns_status, "error": ns_error},
                "pods": {"access": pod_probe[0], "status": pod_probe[1], "error": pod_probe[2]},
            },
        )
    return result


def _verify_self_subject_review(
    ctx: Any,
    state: KubeApiLifecycleState,
    token: str | None,
    *,
    username: str | None = None,
    password: str | None = None,
) -> tuple[bool | None, str | None, str | None]:
    status, payload, _headers, error = _lifecycle_request_json_with_retries(
        ctx,
        state,
        "POST",
        "/apis/authentication.k8s.io/v1/selfsubjectreviews",
        response_size_cap=_KUBE_AUTH_RESPONSE_CAP,
        token=token,
        username=username,
        password=password,
        json_body={"apiVersion": "authentication.k8s.io/v1", "kind": "SelfSubjectReview"},
    )
    header_context = http_auth_header_context(_kube_api_headers(token, username, password))
    custom_context = _kube_custom_auth_context(token, username, password)
    if custom_context is not None:
        # SelfSubjectReview identifies the request, not the input token. Even
        # matching fixed headers cannot manufacture an anonymous baseline.
        observed: str | None = None
        if status in {200, 201, 202} and isinstance(payload, dict):
            status_obj = payload.get("status")
            user_info = status_obj.get("userInfo") if isinstance(status_obj, dict) else None
            if (
                payload.get("apiVersion") == "authentication.k8s.io/v1"
                and payload.get("kind") == "SelfSubjectReview"
                and isinstance(user_info, dict)
                and isinstance(user_info.get("username"), str)
            ):
                observed = user_info["username"].strip() or None
        if (
            not error
            and header_context.matches_intended_credentials
            and _looks_like_kube_auth_status(status, payload)
            and status == 401
        ):
            return False, None, _kube_status_message(status, payload) or "authentication rejected"
        detail = error or _kube_status_message(status, payload) or f"verification unavailable status={status}"
        return None, observed, f"{custom_context['reason']}; {detail}"
    if error:
        return None, None, error
    if status == 401:
        if _looks_like_kube_auth_status(status, payload):
            return False, None, _kube_status_message(status, payload) or "authentication rejected"
        detail = _kube_status_message(status, payload) or "no native Kubernetes Status"
        return None, None, f"SelfSubjectReview verification unavailable status=401; {detail}"
    if status not in {200, 201, 202}:
        return None, None, _kube_status_message(status, payload) or f"verification unavailable status={status}"
    if not isinstance(payload, dict):
        return None, None, "invalid SelfSubjectReview response"
    if payload.get("apiVersion") != "authentication.k8s.io/v1" or payload.get("kind") != "SelfSubjectReview":
        return None, None, "invalid SelfSubjectReview response"
    status_obj = payload.get("status")
    user_info = status_obj.get("userInfo") if isinstance(status_obj, dict) else None
    principal = user_info.get("username") if isinstance(user_info, dict) else None
    groups = user_info.get("groups") if isinstance(user_info, dict) else None
    if not isinstance(principal, str) or not principal:
        return None, None, "SelfSubjectReview response has no valid username"
    if groups is not None and (not isinstance(groups, list) or any(not isinstance(value, str) for value in groups)):
        return None, None, "SelfSubjectReview response has invalid groups"
    username = principal
    group_values = set(groups or [])
    if username in {"system:anonymous", "system:unauthenticated"} or "system:unauthenticated" in group_values:
        return False, username, "credential resolved to an anonymous identity"
    return True, username, None


def authenticate_kubeapi(ctx: Any, detect_record: Any, _options: dict[str, Any]) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, KubeApiLifecycleState):
        raise TypeError("kubeapi lifecycle state is unavailable")
    record = dict(detect_record.to_dict() if hasattr(detect_record, "to_dict") else detect_record)
    credential = ctx.credential
    if credential.token is None and credential.username is None and credential.password is None:
        return record
    record["token"] = credential.token
    if getattr(credential, "source", "") == "default" and record.get("credential_verification_status") != "available":
        record.update(
            {
                "status": "custom_header_access" if record.get("http_auth_context") else "auth_unverified",
                "auth_valid": None,
                "auth_mode": "basic",
                "credentials_source": "default",
                "auth_error": "Basic authentication is not advertised",
                "auth_verification_method": "unsupported_basic",
            }
        )
        return record
    namespace_access, status, error = _probe_namespace_access(
        str(state.host or ctx.host),
        int(state.port or ctx.port),
        float(getattr(ctx.args, "timeout", 5.0)),
        use_https=state.use_https,
        insecure=state.insecure,
        ca_file=state.ca_file,
        token=credential.token,
        username=credential.username,
        password=credential.password,
        client=_state_http_client_or_none(state, response_size_cap=_KUBE_AUTH_RESPONSE_CAP),
        retries=int(getattr(ctx.args, "retries", 0) or 0),
    )
    anonymous_usable = state.anonymous_access in {"open", "limited"} or state.anonymous_namespaces is not None
    custom_context = _kube_custom_auth_context(credential.token, credential.username, credential.password)
    method = "namespace_list"
    identity: str | None = None
    auth_valid: bool | None
    if custom_context is not None:
        method = "self_subject_review_custom_headers"
        auth_valid, identity, auth_error = _verify_self_subject_review(
            ctx, state, credential.token, username=credential.username, password=credential.password
        )
    elif namespace_access is True and credential.token is not None and state.anonymous_namespace_status in {401, 403}:
        auth_valid = True
        auth_error = None
    elif status in {200, 401, 403} and (credential.token is not None or credential.username is not None):
        method = "self_subject_review"
        auth_valid, identity, auth_error = _verify_self_subject_review(
            ctx,
            state,
            credential.token,
            username=credential.username,
            password=credential.password,
        )
        if auth_valid is True and anonymous_usable:
            if state.anonymous_self_review is None:
                state.anonymous_self_review = _verify_self_subject_review(ctx, state, None)
            baseline_valid, baseline_identity, baseline_error = state.anonymous_self_review
            new_identity = baseline_valid is False or (baseline_valid is True and baseline_identity != identity)
            protected_review = baseline_valid is None and any(
                marker in str(baseline_error or "").lower() for marker in ("forbidden", "status=403")
            )
            if not new_identity and not protected_review:
                auth_valid = None
                auth_error = "observed identity does not establish credential-specific access"
    else:
        auth_valid = None
        auth_error = error or (
            f"authentication verification unavailable status={status}"
            if status
            else "authentication verification unavailable"
        )

    if auth_valid is True or custom_context is not None:
        state.access_namespaces = [] if namespace_access is True else None
        state.access_namespaces_error = error
        state.access_namespace_status = status
        state.token, state.username, state.password = credential.token, credential.username, credential.password
        state.access_pod_probe = _probe_pod_access(
            ctx, state, _options, token=credential.token, username=credential.username, password=credential.password
        )
    else:
        state.token = state.username = state.password = None
        state.access_namespaces = state.anonymous_namespaces
        state.access_namespaces_error = state.anonymous_namespaces_error
        state.access_namespace_status = state.anonymous_namespace_status
        state.access_pod_probe = state.anonymous_pod_probe
    if auth_valid is True:
        record_status = "auth_valid"
    elif auth_valid is False:
        record_status = "invalid_credentials_anonymous" if anonymous_usable else "auth_failed"
    else:
        record_status = "auth_unverified_anonymous" if anonymous_usable else "auth_unverified"
    if custom_context is not None:
        # Resource reads remain available in their effective context without
        # turning the submitted candidate into an accepted credential.
        record_status = "custom_header_access"
        record.update(
            http_auth_context=custom_context,
            inventory_source="custom_headers",
            custom_header_auth_scopes={
                "namespaces": {"access": namespace_access, "status": status, "error": error},
                "pods": {
                    "access": state.access_pod_probe[0],
                    "status": state.access_pod_probe[1],
                    "error": state.access_pod_probe[2],
                }
                if state.access_pod_probe is not None
                else None,
            },
        )
    record.update(
        {
            "timestamp": utc_now_iso(),
            "status": record_status,
            "auth_mode": "token" if credential.token else "basic",
            "credentials_source": str(getattr(credential, "source", "provided")),
            "auth_valid": auth_valid,
            "auth_error": auth_error,
            "auth_verification_method": method,
            "auth_verified_identity": identity if auth_valid is True else None,
            "auth_observed_identity": identity,
            "namespaces_error": state.access_namespaces_error,
            "can_list_namespaces": True
            if state.access_namespaces is not None
            else False
            if state.access_namespace_status in {401, 403}
            else None,
            "can_list_pods": state.access_pod_probe[0] if state.access_pod_probe is not None else None,
            "pods_access_error": state.access_pod_probe[2] if state.access_pod_probe is not None else None,
            "elapsed_ms": _elapsed_ms(state),
        }
    )
    return record


def collect_kubeapi_data(ctx: Any, source_record: Any, options: dict[str, Any]) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, KubeApiLifecycleState):
        raise TypeError("kubeapi lifecycle state is unavailable")
    if state.deep_record is not None:
        return state.deep_record
    record = dict(source_record.to_dict() if hasattr(source_record, "to_dict") else source_record)
    token, username, password = state.token, state.username, state.password
    custom_context = record.get("http_auth_context")
    if record.get("auth_valid") is True or isinstance(custom_context, dict):
        # A prior accepted candidate may be selected after a later failed
        # attempt; mutable lifecycle state belongs to that last attempt.
        credential = ctx.credential
        token, username, password = credential.token, credential.username, credential.password
        state.access_namespace_status = 200 if record.get("can_list_namespaces") is True else 0
        state.access_namespaces_error = record.get("namespaces_error")
        state.access_pod_probe = (
            record.get("can_list_pods"),
            403 if record.get("can_list_pods") is False else 200 if record.get("can_list_pods") is True else 0,
            record.get("pods_access_error"),
        )
    if str(record.get("status") or "") in {"invalid_credentials_anonymous", "auth_unverified_anonymous"}:
        token = username = password = None
        state.access_namespaces = state.anonymous_namespaces
        state.access_namespaces_error = state.anonymous_namespaces_error
        state.access_namespace_status = state.anonymous_namespace_status
    needs_http_data = bool(options["show_namespaces"] or options["show_pods"] or options["show_secrets"])
    discover_budget = None
    collector = None
    source_manifest = SourceManifest()
    if bool(getattr(ctx.args, "discover", False)):
        started_at = getattr(ctx, "discovery_started_at", None) or state.started_at or time.monotonic()
        discover_budget = KubeDiscoveryReadBudget(
            remaining=int(getattr(ctx.args, "discover_max_bytes", None) or UNLIMITED_DISCOVER_BYTES),
            deadline=float(started_at) + float(getattr(ctx.args, "discover_time", None) or DEFAULT_DISCOVER_TIME),
        )
        collector = DiscoveryCollector("kubeapi", ctx, record)

    scanned_sources = {"secrets": 0, "configmaps": 0}
    source_decode_errors: set[str] = set()

    def scan_source(resource: str, item: dict[str, Any]) -> None:
        assert collector is not None
        scanned_sources[resource] += 1
        for error in item.get("data_errors", []):
            source_decode_errors.add(resource)
            collector.partial(f"{resource}.{item.get('namespace')}.{item.get('name')}", error)
        data = item.get("data")
        if resource == "configmaps" and item.get("name") == "kube-root-ca.crt" and isinstance(data, dict):
            data = {key: value for key, value in data.items() if key != "ca.crt"}
        if data:
            collector.add(f"{resource}.{item.get('namespace')}.{item.get('name')}", data, charge=False)

    data_client = (
        _state_http_client_or_none(state, response_size_cap=_KUBE_DATA_RESPONSE_CAP) if needs_http_data else None
    )
    request_host = str(state.host or ctx.host)
    request_port = int(state.port or ctx.port)
    namespaces_out: list[str] = []
    namespaces_error = state.access_namespaces_error
    namespaces_partial = False
    namespace_access_evidence: bool | None = None
    if options["show_namespaces"]:
        # Detection already performed this exact anonymous probe. Preserve a
        # known denial instead of issuing a duplicate request.
        reuse_denial = (
            token is None and username is None and password is None and state.anonymous_namespace_status == 403
        )
        if reuse_denial:
            namespace_access_evidence = False
        else:
            namespace_result = _coerce_list_result(
                _list_namespaces(
                    request_host,
                    request_port,
                    float(getattr(ctx.args, "timeout", 5.0)),
                    use_https=state.use_https,
                    insecure=state.insecure,
                    ca_file=state.ca_file,
                    token=token,
                    username=username,
                    password=password,
                    client=data_client,
                    retries=int(getattr(ctx.args, "retries", 0) or 0),
                )
            )
            full_namespaces, _namespace_status, namespaces_error = namespace_result
            namespaces_out = list(full_namespaces or [])
            namespace_access_evidence = namespace_result.access_evidence
            namespaces_partial = namespace_result.access_confirmed and not namespace_result.complete
    pods_out: list[dict[str, Any]] = []
    secrets_out: list[dict[str, Any]] = []
    pods_error: str | None = None
    secrets_error: str | None = None
    pods_result = KubeResourceResult(None, None, False, False)
    secrets_result = KubeResourceResult(None, None, False, False)
    if options["show_pods"] or (options["exec_pod"] and not options["namespace_filters"]):
        known_denial = (
            state.access_pod_probe is not None
            and state.access_pod_probe[0] is False
            and state.access_pod_probe[1] in {401, 403}
        )
        if known_denial:
            assert state.access_pod_probe is not None
            pods_result = KubeResourceResult(None, state.access_pod_probe[2], access_denied=True)
        else:
            pods_result = _coerce_resource_result(
                _list_pods(
                    request_host,
                    request_port,
                    float(getattr(ctx.args, "timeout", 5.0)),
                    use_https=state.use_https,
                    insecure=state.insecure,
                    ca_file=state.ca_file,
                    namespaces=list(options["namespace_filters"]),
                    token=token,
                    username=username,
                    password=password,
                    client=data_client,
                    retries=int(getattr(ctx.args, "retries", 0) or 0),
                )
            )
        pods, pods_error = pods_result
        if pods is None and not pods_error:
            pods_error = "pods request failed"
        pods_out = list(pods or [])
    if options["show_secrets"]:
        discovery_kwargs: dict[str, Any] = {}
        if discover_budget is not None:
            discovery_kwargs["discovery_budget"] = discover_budget
            discovery_kwargs["item_sink"] = lambda item: scan_source("secrets", item)
        secrets_result = _coerce_resource_result(
            _list_secrets(
                request_host,
                request_port,
                float(getattr(ctx.args, "timeout", 5.0)),
                use_https=state.use_https,
                insecure=state.insecure,
                ca_file=state.ca_file,
                namespaces=list(options["namespace_filters"]),
                token=token,
                username=username,
                password=password,
                client=data_client,
                retries=int(getattr(ctx.args, "retries", 0) or 0),
                **discovery_kwargs,
            )
        )
        secrets, secrets_error = secrets_result
        if secrets is None and not secrets_error:
            secrets_error = "secrets request failed"
        secrets_out = secrets if isinstance(secrets, SpoolingRecords) else list(secrets or [])
    configmaps_out: list[dict[str, Any]] = []
    configmaps_error: str | None = None
    configmaps_result = KubeResourceResult(None, None, False, False)
    if bool(getattr(ctx.args, "discover", False)):
        configmap_kwargs: dict[str, Any] = {}
        if discover_budget is not None:
            configmap_kwargs["discovery_budget"] = discover_budget
        if collector is not None:
            configmap_kwargs["item_sink"] = lambda item: scan_source("configmaps", item)
        configmaps_result = _coerce_resource_result(
            _list_secrets(
                request_host,
                request_port,
                float(getattr(ctx.args, "timeout", 5.0)),
                use_https=state.use_https,
                insecure=state.insecure,
                ca_file=state.ca_file,
                namespaces=list(options["namespace_filters"]),
                token=token,
                username=username,
                password=password,
                client=data_client,
                retries=int(getattr(ctx.args, "retries", 0) or 0),
                resource="configmaps",
                **configmap_kwargs,
            )
        )
        configmaps, configmaps_error = configmaps_result
        configmaps_out = configmaps if isinstance(configmaps, SpoolingRecords) else list(configmaps or [])
    exec_result: dict[str, Any] | None = None
    if options["exec_pod"] and options["exec_command"]:
        resolved_ns, resolved_pod, resolve_error = _resolve_exec_pod_target(
            options["exec_pod"],
            list(options["namespace_filters"]),
            pods_out or None,
        )
        if resolve_error:
            exec_result = {
                "namespace": None,
                "pod": options["exec_pod"],
                "command": options["exec_command"],
                "ok": False,
                "stdout": "",
                "stderr": "",
                "error": resolve_error,
                "exit_code": None,
            }
        else:
            exec_result = _kube_exec_ws(
                request_host,
                request_port,
                resolved_ns or "",
                resolved_pod or "",
                str(options["exec_command"]),
                float(getattr(ctx.args, "timeout", 5.0)),
                use_https=state.use_https,
                insecure=state.insecure,
                ca_file=state.ca_file,
                token=token,
                username=username,
                password=password,
                retries=int(getattr(ctx.args, "retries", 0) or 0),
            )
    record.update(
        {
            "namespaces": namespaces_out,
            "pods": pods_out if options["show_pods"] else [],
            "secrets": secrets_out,
            "configmaps": configmaps_out,
            "configmaps_error": configmaps_error,
            "configmaps_partial": bool(getattr(ctx.args, "discover", False) and not configmaps_result.complete),
            "exec_result": exec_result,
            "namespaces_error": namespaces_error,
            "pods_error": pods_error,
            "secrets_error": secrets_error,
            "can_list_namespaces": namespace_access_evidence
            if options["show_namespaces"]
            else record.get("can_list_namespaces"),
            "can_list_pods": record.get("can_list_pods") if not options["show_pods"] else pods_result.access_evidence,
            "can_list_secrets": None if not options["show_secrets"] else secrets_result.access_confirmed,
            "can_exec_pod": None if exec_result is None else bool(exec_result.get("ok")),
            "namespaces_partial": namespaces_partial,
            "pods_partial": bool(options["show_pods"] and not pods_result.complete),
            "secrets_partial": bool(options["show_secrets"] and not secrets_result.complete),
            "elapsed_ms": _elapsed_ms(state),
        }
    )
    if collector is not None:
        for resource, result in (("secrets", secrets_result), ("configmaps", configmaps_result)):
            source_manifest.request(
                resource, scope="selected_namespaces" if options["namespace_filters"] else "all_accessible_namespaces"
            )
            if result.access_confirmed:
                collector.mark_accessible_source()
            # Compatibility with alternate readers which return records rather
            # than forwarding them to the sink.
            if not scanned_sources[resource]:
                for item in result.items or []:
                    scan_source(resource, item)
            source_manifest.read(resource, scanned_sources[resource])
            denied = not result.access_confirmed and any(
                part in str(result.error or "").lower() for part in ("denied", "forbidden", "unauthorized")
            )
            source_manifest.finish(
                resource, complete=result.complete and resource not in source_decode_errors, denied=denied
            )
            if not result.complete:
                error = str(result.error or "incomplete source")
                if not result.access_confirmed and any(
                    part in error.lower() for part in ("denied", "forbidden", "unauthorized")
                ):
                    error = "access_denied: " + error
                collector.partial(resource, error)
        from .discover import scan_workload_env

        def read_workload(path: str, sink: Callable[[dict[str, Any]], None]) -> KubeListResult:
            return _coerce_list_result(
                _invoke_kube_list_items(
                    request_host,
                    request_port,
                    path,
                    float(getattr(ctx.args, "timeout", 5.0)),
                    use_https=state.use_https,
                    insecure=state.insecure,
                    ca_file=state.ca_file,
                    token=token,
                    username=username,
                    password=password,
                    client=data_client,
                    retries=int(getattr(ctx.args, "retries", 0) or 0),
                    discovery_budget=discover_budget,
                    item_sink=sink,
                )
            )

        scan_workload_env(
            collector, namespaces=list(options["namespace_filters"]), list_items=read_workload, manifest=source_manifest
        )
        if discover_budget is not None:
            collector.bytes_read = discover_budget.bytes_read
        record["content_discovery"] = collector.result()
        record["content_discovery"]["sources"] = source_manifest.result()
    state.deep_record = record
    return record


# Typed runner boundary -----------------------------------------------------
host_stage = _call_audit_kubeapi_host_with_thread_debug


# Only these original helper identities may execute in native detection.

_ASYNC_DETECT_STEPS: dict[Callable[..., Any], Callable[..., Steps[Any]]] = {
    _api_get_json: _api_get_json_steps,
    _api_request_json: _api_request_json_steps,
    _api_request_json_with_retries: _api_request_json_with_retries_steps,
    _http_request: _http_request_steps,
    _invoke_kube_list_items: _invoke_kube_list_items_steps,
    _kube_list_items: _kube_list_items_steps,
    _lifecycle_get_json_with_retries: _lifecycle_get_json_with_retries_steps,
    _list_namespaces: _list_namespaces_steps,
    _probe_namespace_access: _probe_namespace_access_steps,
    _probe_pod_access: _probe_pod_access_steps,
    detect_kubeapi: detect_kubeapi_steps,
    _kube_http_response: _native_kube_http_response_steps,
}
