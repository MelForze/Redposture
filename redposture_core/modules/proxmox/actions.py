"""Proxmox API audit stage."""

from __future__ import annotations

import base64
import binascii
import inspect
import json
import re
import secrets
import ssl
import string
import threading
import time
import urllib.error
import urllib.parse
from collections.abc import Callable, Iterable
from typing import Any

from ...clients import transport
from ...clients.http_api import (
    HttpApiClient,
    HttpClientConfig,
    build_http_target_url,
    http_response_origin,
    http_response_requires_https,
    http_scheme_candidates,
)
from ...clients.http_session import HttpSessionPool
from ...clients.tls_cache import shared_client_ssl_context
from ...console import Console
from ...detection_io import DetectCall, DetectDelay, HttpRead, run_sync
from ...discovery_rendering import discovery_color_spans, format_discovery_finding_line
from ...rendering import BooleanColorRule, CountColorRule, render_colored_marker_line, render_tagged_detail_line
from ...scheduler import NestedSchedulerCancelled
from ...stage_runtime import (
    StageTelemetryBuilder,
    format_retry_decision,
    merge_stage_records,
)
from ...utils import (
    format_credential_attempts_suffix,
    is_signature_compat_typeerror,
    utc_now_iso,
)

# Connection-error classification + framed reads are shared via the transport layer.
_is_connection_refused_error = transport.is_connection_refused
_is_connection_timeout_error = transport.is_connection_timeout

_PROXMOX_API_PREFIX = "/api2/json"
_MAX_HTTP_BODY_BYTES = 262_144
_ADD_USER_PASSWORD_LENGTH = 20
_ADD_USER_PASSWORD_ALPHABET = string.ascii_letters + string.digits
_ADD_USER_PRIV_ROLE = "Administrator"
_ADD_USER_PRIV_PATH = "/"
_STAGE_DETECT_PROTOCOL = "detect_protocol"
_STAGE_AUTH_INFERENCE = "auth_inference_credentials"
_STAGE_ACCESS_CAPABILITIES = "access_capabilities"
_STAGE_DATA = "data"
_PROXMOX_DEEP_STATUSES = {"token_ok", "weak_default_creds", "insufficient_privileges"}
_THREAD_LOCAL_HTTP = threading.local()


def activate_proxmox_transport(pool: HttpSessionPool | None, origin_state: Any | None = None) -> None:
    _THREAD_LOCAL_HTTP.pool = pool
    _THREAD_LOCAL_HTTP.origin_state = origin_state


_SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "accesskey",
    "secret_key",
    "secretkey",
    "private_key",
    "privatekey",
    "client_secret",
    "clientsecret",
    "credential",
)

_NON_SECRET_KEY_TOKENS = {
    # Proxmox non-secret operational fields that may look sensitive by name.
    "csrfpreventiontoken",
    "tokenid",
    "nodeid",
    "userid",
    "username",
    "vmid",
    "volid",
    "upid",
    "clustername",
    "ticketid",
}

_NON_SECRET_LITERALS = {
    "",
    "-",
    "<empty>",
    "<none>",
    "none",
    "null",
    "n/a",
    "na",
    "true",
    "false",
    "enabled",
    "disabled",
}

_TEXT_SECRET_RE = re.compile(
    r"(?i)([A-Za-z_][A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key|credential))\s*[:=]\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s,;{}\[\]\"']+))"
)
_XML_SECRET_RE = re.compile(r"(?is)<([A-Za-z][\w:.-]{0,79})\b[^>]{0,2048}>([^<>]{4,})</\1\s*>")
_URL_BASIC_AUTH_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:([^@\s/]+)@")
_AUTH_BASIC_RE = re.compile(r"(?i)\bauthorization\s*[:=]\s*basic\s+[A-Za-z0-9+/=]{8,}")
_AUTH_BEARER_RE = re.compile(r"(?i)\bauthorization\s*[:=]\s*bearer\s+[A-Za-z0-9._~+/-]{10,}")
_URI_WITH_AUTH_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]{1,128}:[^@\s/]{4,}@[^ \t\r\n\"'<>]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_OPAQUE_TOKEN_RE = re.compile(
    # Unlabelled hex also matches machine IDs and content digests in pvereport.
    # A labelled hex credential is still captured by _TEXT_SECRET_RE above.
    r"\b(?:glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{20,}|ya29\.[A-Za-z0-9._-]{20,})\b"
)
_PVE_VM_CONFIG_PATH_RE = re.compile(r"^/nodes/[^/]+/(?:qemu|lxc)/\d+/config(?:\?.*)?$")
_PVE_CONFIG_DIGEST_RE = re.compile(r"^[A-Fa-f0-9]{40}$")
_BASE64_TEXT_RE = re.compile(r"\b[A-Za-z0-9+/]{20,}={0,2}\b")
_PEM_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_PERMISSION_TOKEN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*\.[A-Za-z][A-Za-z0-9_.-]*$")
_PROXMOX_DEFAULT_CREDENTIALS: tuple[tuple[str, str], ...] = (
    ("admin@pam", "admin"),
    ("admin@pve", "admin"),
    ("admin@pve", "password"),
    ("root@pam", "admin"),
    ("root@pam", "changeme"),
    ("root@pam", "password"),
    ("root@pam", "proxmox"),
    ("root@pam", "Proxmox123"),
    ("root@pam", "root"),
    ("root@pam", "toor"),
    ("root@pam", "12345678"),
)


def _clip(text: str, width: int = 90) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _retry_delay(attempt_index: int) -> float:
    return min(1.50, 0.20 * (2**attempt_index))


def _friendly_error_text(value: str) -> str:
    from ...utils import friendly_error_text

    return friendly_error_text(value, tls_hint="check server TLS configuration")


def _friendly_error_from_exception(exc: BaseException) -> str:
    from ...utils import friendly_error_from_exception

    return friendly_error_from_exception(exc, tls_hint="check server TLS configuration")


def _is_suppressed_fail_record(record: dict[str, Any]) -> bool:
    return str(record.get("status") or "") == "fail"


def _ssl_context(*, use_https: bool, insecure: bool) -> ssl.SSLContext | None:
    if not use_https:
        return None
    return shared_client_ssl_context(insecure=insecure)


def _auth_header_value(pve_api_token: str) -> str:
    token = str(pve_api_token or "").strip()
    if token.lower().startswith("pveapitoken="):
        return token
    return f"PVEAPIToken={token}"


def _proxmox_auth_headers(pve_api_token: str, auth_headers: dict[str, str] | None = None) -> dict[str, str]:
    if auth_headers is not None:
        return dict(auth_headers)
    token = str(pve_api_token or "").strip()
    if not token:
        return {}
    return {"Authorization": _auth_header_value(token)}


def _generate_random_password(length: int = _ADD_USER_PASSWORD_LENGTH) -> str:
    size = max(1, int(length))
    return "".join(secrets.choice(_ADD_USER_PASSWORD_ALPHABET) for _ in range(size))


def _normalize_add_user_id(raw_username: str) -> str | None:
    user_value = str(raw_username or "").strip()
    if not user_value:
        return None
    if any(ch.isspace() for ch in user_value):
        return None
    if "@" not in user_value:
        return f"{user_value}@pve"
    return user_value


def _proxmox_request_once(
    host: str,
    port: int,
    path: str,
    timeout: float,
    *,
    pve_api_token: str,
    use_https: bool,
    insecure: bool,
    proxy: Any | None,
    method: str = "GET",
    form: dict[str, Any] | None = None,
    auth_headers: dict[str, str] | None = None,
    response_size_cap: int = _MAX_HTTP_BODY_BYTES,
) -> tuple[int, bytes, dict[str, str], str | None]:
    return run_sync(
        _detect_proxmox_request_once_steps(
            host,
            port,
            path,
            timeout,
            pve_api_token=pve_api_token,
            use_https=use_https,
            insecure=insecure,
            proxy=proxy,
            method=method,
            form=form,
            auth_headers=auth_headers,
            response_size_cap=response_size_cap,
        )
    )


def _detect_proxmox_request_once_steps(
    host: str,
    port: int,
    path: str,
    timeout: float,
    *,
    pve_api_token: str,
    use_https: bool,
    insecure: bool,
    proxy: Any | None,
    method: str = "GET",
    form: dict[str, Any] | None = None,
    auth_headers: dict[str, str] | None = None,
    response_size_cap: int = _MAX_HTTP_BODY_BYTES,
) -> Any:
    request_method = str(method or "GET").upper()
    request_body = urllib.parse.urlencode(form or {}, doseq=True).encode("utf-8") if form else None
    requested_scheme = "https" if use_https else "http"
    request_headers = {
        "User-Agent": "RedPosture/1.0",
        "Accept": "application/json,text/plain,*/*",
    }
    request_headers.update(_proxmox_auth_headers(pve_api_token, auth_headers))
    if request_body:
        request_headers["Content-Type"] = "application/x-www-form-urlencoded"
    pool = getattr(_THREAD_LOCAL_HTTP, "pool", None)
    origin_state = getattr(_THREAD_LOCAL_HTTP, "origin_state", None)
    if isinstance(pool, HttpSessionPool):
        request_host = str(getattr(origin_state, "host", None) or host)
        request_port = int(getattr(origin_state, "port", None) or port)
        preferred = str(getattr(origin_state, "scheme", None) or requested_scheme)
        response = None
        schemes = (
            (preferred,)
            if request_method not in {"GET", "HEAD"}
            else http_scheme_candidates(preferred, request_port, tls_ports=frozenset({443, 8006}))
        )
        for scheme in schemes:
            url = build_http_target_url(
                request_host,
                request_port,
                f"{_PROXMOX_API_PREFIX}{path}",
                default_scheme=scheme,
                override_bound_scheme=True,
            )
            response = yield HttpRead(
                pool,
                request_method,
                url,
                {
                    "headers": request_headers,
                    "body": request_body,
                    "timeout": timeout,
                    "response_size_cap": response_size_cap,
                    "replay_safe": request_method in {"GET", "HEAD"},
                },
            )
            if response.error is None and not (
                scheme == "http"
                and http_response_requires_https(
                    response.status, getattr(response, "body", getattr(response, "text", ""))
                )
            ):
                effective_scheme, effective_host, effective_port = http_response_origin(
                    response,
                    fallback_scheme=scheme,
                    fallback_host=request_host,
                    fallback_port=request_port,
                )
                if origin_state is not None:
                    origin_state.scheme = effective_scheme
                    origin_state.host = effective_host
                    origin_state.port = effective_port
                    origin_state.origin_resolved = True
                break
        assert response is not None
    else:
        url = build_http_target_url(host, port, f"{_PROXMOX_API_PREFIX}{path}", default_scheme=requested_scheme)
        response = HttpApiClient(
            HttpClientConfig(
                timeout=timeout,
                insecure=bool(use_https and insecure),
                proxy=proxy,
                response_size_cap=response_size_cap,
            )
        ).request(
            request_method,
            url,
            headers=request_headers,
            body=request_body,
            timeout=timeout,
        )
    if response.error:
        return 0, b"", {}, _friendly_error_text(response.error)
    response_headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
    if bool(getattr(response, "truncated", False)):
        response_headers["x-redposture-truncated"] = "true"
    return int(response.status), response.body, response_headers, None


def _proxmox_request(
    host: str,
    port: int,
    path: str,
    timeout: float,
    retries: int,
    *,
    pve_api_token: str,
    use_https: bool,
    insecure: bool,
    proxy: Any | None,
    method: str = "GET",
    form: dict[str, Any] | None = None,
    auth_headers: dict[str, str] | None = None,
    response_size_cap: int = _MAX_HTTP_BODY_BYTES,
) -> tuple[int, bytes, dict[str, str], str | None]:
    return run_sync(
        _detect_proxmox_request_steps(
            host,
            port,
            path,
            timeout,
            retries,
            pve_api_token=pve_api_token,
            use_https=use_https,
            insecure=insecure,
            proxy=proxy,
            method=method,
            form=form,
            auth_headers=auth_headers,
            response_size_cap=response_size_cap,
        )
    )


def _detect_proxmox_request_steps(
    host: str,
    port: int,
    path: str,
    timeout: float,
    retries: int,
    *,
    pve_api_token: str,
    use_https: bool,
    insecure: bool,
    proxy: Any | None,
    method: str = "GET",
    form: dict[str, Any] | None = None,
    auth_headers: dict[str, str] | None = None,
    response_size_cap: int = _MAX_HTTP_BODY_BYTES,
) -> Any:
    attempts = max(1, retries + 1)
    last_error: str | None = None
    for attempt in range(attempts):
        status, payload, response_headers, error = yield DetectCall(
            _proxmox_request_once,
            (host, port, path, timeout),
            {
                "pve_api_token": pve_api_token,
                "use_https": use_https,
                "insecure": insecure,
                "proxy": proxy,
                "method": method,
                "form": form,
                "auth_headers": auth_headers,
                **({"response_size_cap": response_size_cap} if response_size_cap != _MAX_HTTP_BODY_BYTES else {}),
            },
        )
        if error is None:
            return status, payload, response_headers, None
        if method.upper() not in {"GET", "HEAD"}:
            return (
                status,
                payload,
                response_headers,
                f"{error}; outcome uncertain; retry suppressed for {method.upper()}",
            )
        last_error = error
        if attempt >= attempts - 1:
            break
        (yield DetectDelay(_retry_delay(attempt)))
    return 0, b"", {}, last_error or "connection failed"


def _decode_body_text(payload: bytes) -> str:
    return payload.decode("utf-8", errors="replace")


def _parse_json_payload(payload: bytes) -> Any | None:
    from .discovery import StreamedPayload

    if isinstance(payload, StreamedPayload):
        return payload.snapshot
    try:
        return json.loads(_decode_body_text(payload))
    except json.JSONDecodeError:
        return None


def _extract_error_message(payload: bytes) -> str | None:
    parsed = _parse_json_payload(payload)
    if isinstance(parsed, dict):
        for key in ("errors", "error", "message"):
            value = parsed.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
            if isinstance(value, dict):
                parts: list[str] = []
                for item in value.values():
                    text = str(item or "").strip()
                    if text:
                        parts.append(text)
                if parts:
                    return "; ".join(parts)
        data = parsed.get("data")
        if isinstance(data, str) and data.strip():
            return data.strip()
    text = _decode_body_text(payload).strip()
    return text or None


def _is_proxmox_version_data(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    version, release, repoid = (data.get(key) for key in ("version", "release", "repoid"))
    return bool(
        isinstance(version, str)
        and re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", version, re.ASCII)
        and isinstance(release, str)
        and re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,2}", release, re.ASCII)
        and isinstance(repoid, str)
        and re.fullmatch(r"[0-9A-Za-z]{6,64}", repoid, re.ASCII)
    )


def _looks_like_proxmox_version_response(status: int, payload: bytes, headers: dict[str, str]) -> bool:
    """A hidden access route needs a complete version envelope, not just a header."""
    if status != 200 or any(
        key.lower() == "x-redposture-truncated" and value.lower() == "true" for key, value in headers.items()
    ):
        return False
    parsed = _parse_json_payload(payload)
    return isinstance(parsed, dict) and _is_proxmox_version_data(parsed.get("data"))


def _looks_like_proxmox_response(
    status: int,
    payload: bytes,
    headers: dict[str, str] | None = None,
) -> bool:
    """Require a Proxmox-specific response shape instead of a bare HTTP status."""

    if status not in {200, 401, 403}:
        return False
    normalized_headers = {str(key).lower(): str(value) for key, value in (headers or {}).items()}
    server = normalized_headers.get("server", "").lower()
    if "pve-api-daemon" in server or any(key.startswith("x-pve-") for key in normalized_headers):
        return True
    parsed = _parse_json_payload(payload)
    if not isinstance(parsed, dict) or "data" not in parsed:
        return False
    data = parsed.get("data")
    if status == 200 and isinstance(data, dict):
        # /api2/json/version has a product-specific three-field response. A
        # reverse proxy may replace Server: pve-api-daemon with Server: nginx.
        if _is_proxmox_version_data(data):
            return True
    if status not in {401, 403}:
        return False
    message = (_extract_error_message(payload) or "").lower()
    return any(
        marker in message
        for marker in (
            "pve",
            "proxmox",
            "pve authentication failure",
            "invalid pve ticket",
            "pve ticket",
        )
    )


def _proxmox_access_hint(payload: bytes) -> bool:
    """A compatible access envelope warrants correlation, not confirmation."""
    parsed = _parse_json_payload(payload)
    if not isinstance(parsed, dict):
        return False
    data = parsed.get("data")
    return (
        isinstance(data, list)
        or isinstance(data, dict)
        and bool({"clustername", "ticket", "CSRFPreventionToken", "cap"}.intersection(data))
    )


def _is_invalid_token_message(value: str | None) -> bool:
    text = str(value or "").strip().lower()
    if not text:
        return False
    needles = (
        "invalid token",
        "invalid api token",
        "authentication failed",
        "invalid pve ticket",
        "no such token",
        "token not found",
    )
    return any(needle in text for needle in needles)


def _is_invalid_password_message(value: str | None) -> bool:
    """Only a recognizable login rejection is evidence against a password."""

    text = str(value or "").strip().lower()
    return text.startswith("pve credential rejected:")


def _is_permission_denied_message(value: str | None) -> bool:
    text = str(value or "").strip().lower()
    if not text:
        return False
    needles = (
        "permission check failed",
        "insufficient privileges",
        "insufficient permission",
        "not enough permissions",
        "access denied",
        "forbidden",
    )
    return any(needle in text for needle in needles)


def _classify_auth_failure(status: int, error_message: str | None) -> str:
    if _is_permission_denied_message(error_message):
        return "insufficient_privileges"
    if status == 401:
        return "auth_failed"
    if _is_invalid_token_message(error_message):
        return "auth_failed"
    if status == 403:
        return "insufficient_privileges"
    return "auth_failed"


def _unwrap_api_data(payload: Any) -> Any:
    if isinstance(payload, dict) and "data" in payload:
        return payload.get("data")
    return payload


def _collect_nodes(payload: bytes) -> list[str]:
    from .discovery import StreamedPayload

    if isinstance(payload, StreamedPayload):
        return payload.ids("node")
    parsed = _parse_json_payload(payload)
    data = _unwrap_api_data(parsed)
    if not isinstance(data, list):
        return []
    nodes: list[str] = []
    seen: set[str] = set()
    for item in data:
        if not isinstance(item, dict):
            continue
        node = str(item.get("node") or "").strip()
        if not node or node in seen:
            continue
        seen.add(node)
        nodes.append(node)
    return nodes


def _collect_vmids(payload: bytes) -> list[str]:
    from .discovery import StreamedPayload

    if isinstance(payload, StreamedPayload):
        return payload.ids("vmid")
    parsed = _parse_json_payload(payload)
    data = _unwrap_api_data(parsed)
    if not isinstance(data, list):
        return []
    vmids: list[str] = []
    seen: set[str] = set()
    for item in data:
        if not isinstance(item, dict):
            continue
        vmid = str(item.get("vmid") or "").strip()
        if not vmid or vmid in seen:
            continue
        seen.add(vmid)
        vmids.append(vmid)
    return vmids


def _collect_storage_ids(payload: bytes) -> list[str]:
    from .discovery import StreamedPayload

    if isinstance(payload, StreamedPayload):
        return payload.ids("storage")
    parsed = _parse_json_payload(payload)
    data = _unwrap_api_data(parsed)
    if not isinstance(data, list):
        return []
    storage_ids: list[str] = []
    seen: set[str] = set()
    for item in data:
        if not isinstance(item, dict):
            continue
        storage_id = str(item.get("storage") or "").strip()
        if not storage_id or storage_id in seen:
            continue
        seen.add(storage_id)
        storage_ids.append(storage_id)
    return storage_ids


def _collect_volids(payload: bytes) -> list[str]:
    from .discovery import StreamedPayload

    if isinstance(payload, StreamedPayload):
        return payload.ids("volid")
    parsed = _parse_json_payload(payload)
    data = _unwrap_api_data(parsed)
    if not isinstance(data, list):
        return []
    volids: list[str] = []
    seen: set[str] = set()
    for item in data:
        if not isinstance(item, dict):
            continue
        volid = str(item.get("volid") or "").strip()
        if not volid or volid in seen:
            continue
        seen.add(volid)
        volids.append(volid)
    return volids


def _collect_user_ids(payload: bytes) -> list[str]:
    from .discovery import StreamedPayload

    if isinstance(payload, StreamedPayload):
        return payload.ids("userid") or payload.ids("user")
    parsed = _parse_json_payload(payload)
    data = _unwrap_api_data(parsed)
    if not isinstance(data, list):
        return []
    user_ids: list[str] = []
    seen: set[str] = set()
    for item in data:
        if not isinstance(item, dict):
            continue
        user_id = str(item.get("userid") or item.get("user") or "").strip()
        if not user_id or user_id in seen:
            continue
        seen.add(user_id)
        user_ids.append(user_id)
    return user_ids


def _read_catalogue_ids(payload: bytes, field: str) -> tuple[list[str] | None, str | None]:
    """Keep completed IDs, but distinguish an incomplete catalogue from zero."""
    from .discovery import StreamedPayload

    if isinstance(payload, StreamedPayload):
        return payload.ids(field), payload.catalogue_error
    data = _unwrap_api_data(_parse_json_payload(payload))
    if not isinstance(data, list):
        return None, f"invalid {field} catalogue: expected an array"
    names: list[str] = []
    seen: set[str] = set()
    invalid = False
    for item in data:
        value = item.get(field, item.get("user") if field == "userid" else None) if isinstance(item, dict) else None
        if not isinstance(value, str) or not value.strip():
            invalid = True
            continue
        value = value.strip()
        if value not in seen:
            seen.add(value)
            names.append(value)
    return (names if names or not invalid else None), f"invalid {field} catalogue rows" if invalid else None


def _collect_permission_tokens(value: Any, sink: set[str]) -> None:
    if isinstance(value, dict):
        for key, inner in value.items():
            key_text = str(key or "").strip()
            if _PERMISSION_TOKEN_RE.fullmatch(key_text):
                if isinstance(inner, bool):
                    if inner:
                        sink.add(key_text)
                elif isinstance(inner, int):
                    if inner != 0:
                        sink.add(key_text)
                else:
                    sink.add(key_text)
            _collect_permission_tokens(inner, sink)
        return
    if isinstance(value, list):
        for item in value:
            _collect_permission_tokens(item, sink)
        return
    if isinstance(value, str):
        candidate = value.strip()
        if _PERMISSION_TOKEN_RE.fullmatch(candidate):
            sink.add(candidate)


def _has_any_permission(permission_tokens: set[str], required: tuple[str, ...]) -> bool:
    for token in required:
        if token in permission_tokens:
            return True
    return False


def _derive_permission_caps(permission_tokens: set[str]) -> dict[str, bool]:
    return {
        "adduser": {"User.Modify", "Realm.AllocateUser"}.issubset(permission_tokens),
        "read": _has_any_permission(
            permission_tokens,
            (
                "Sys.Audit",
                "Sys.Syslog",
                "VM.Audit",
                "Datastore.Audit",
                "Pool.Audit",
                "SDN.Audit",
            ),
        ),
        "modify": _has_any_permission(
            permission_tokens,
            (
                "VM.Config.Options",
                "VM.Config.CPU",
                "VM.Config.Disk",
                "VM.Config.Network",
                "VM.PowerMgmt",
                "Datastore.Allocate",
                "Datastore.AllocateSpace",
                "SDN.Use",
            ),
        ),
        "backup": "VM.Backup" in permission_tokens,
    }


def _permission_response_tokens(
    status: int, payload: bytes, error: str | None, scope: str = "/"
) -> tuple[set[str] | None, set[str], str | None]:
    if error or status != 200:
        return None, set(), error or f"permissions endpoint returned HTTP {status}"
    envelope = _parse_json_payload(payload)
    if not isinstance(envelope, dict) or not isinstance(envelope.get("data"), dict):
        return None, set(), "invalid permissions payload"
    data = envelope["data"]
    # Retain the historical fixture envelope, but never recursively search
    # arbitrary metadata or borrow privileges from a different ACL path.
    if set(data) == {"permissions"} and isinstance(data["permissions"], dict):
        data = data["permissions"]
    if data == {}:
        privileges = {}
    elif set(data) == {scope} and isinstance(data[scope], dict):
        privileges = data[scope]
    else:
        return None, set(), f"invalid permissions map for requested scope {scope}"
    if any(not _PERMISSION_TOKEN_RE.fullmatch(key) for key in privileges):
        return None, set(), "invalid privilege names in permissions payload"
    # PVE returns privilege -> PROPAGATE boolean. Zero means the privilege
    # is granted here without inheritance, not that the privilege is denied.
    granted = {key for key, value in privileges.items() if type(value) in {int, bool} and value in (0, 1)}
    uncertain = set(privileges) - granted
    reason = "invalid permissions propagation values: " + ", ".join(sorted(uncertain)) if uncertain else None
    return granted, uncertain, reason


def _permission_response_caps(
    status: int, payload: bytes, error: str | None
) -> tuple[dict[str, bool | None], str | None]:
    granted, uncertain, reason = _permission_response_tokens(status, payload, error)
    if granted is None:
        return {name: None for name in ("adduser", "read", "modify", "backup")}, reason
    known, unresolved = _derive_permission_caps(granted), _derive_permission_caps(granted | uncertain)
    caps = {name: True if known[name] else None if unresolved[name] else False for name in known}
    return caps, reason


def _create_user_permission_cap(fetch: Any, requested_user: str | None) -> tuple[bool | None, str | None]:
    """Read effective ACLs for the groupless user creation this module sends.

    Root ACL propagation cannot establish the result: child ACLs can override
    it. Both paths must be evaluated by the server for the current identity.
    No user or group is created by this passive check.
    """
    user = _normalize_add_user_id(requested_user or "redposture-probe@pve")
    if not user or not re.fullmatch(r"[^:/@\s]+@[A-Za-z][A-Za-z0-9._-]*", user):
        return None, "invalid target user for create-user permission check"
    realm = user.rsplit("@", 1)[1]
    checks: list[bool | None] = []
    reasons: list[str] = []
    for scope, privilege in ((f"/access/realm/{realm}", "Realm.AllocateUser"), ("/access/groups", "User.Modify")):
        status, payload, error = fetch("/access/permissions?" + urllib.parse.urlencode({"path": scope}))
        granted, uncertain, reason = _permission_response_tokens(status, payload, error, scope)
        checks.append(None if granted is None or privilege in uncertain else privilege in granted)
        if reason:
            reasons.append(f"{scope}: {reason}")
    value = False if False in checks else None if None in checks else True
    return value, "; ".join(reasons) or None


def _cap_text(value: Any) -> str:
    if value is True:
        return "true"
    if value is False:
        return "false"
    return "unknown"


def _caps_suffix(record: dict[str, Any]) -> str:
    return " ".join(
        (
            f"(adduser:{_cap_text(record.get('cap_adduser'))})",
            f"(modify:{_cap_text(record.get('cap_modify'))})",
            f"(backup:{_cap_text(record.get('cap_backup'))})",
            f"(read:{_cap_text(record.get('cap_read'))})",
        )
    )


def _password_auth_attempts_suffix(record: dict[str, Any]) -> str:
    suffix = format_credential_attempts_suffix(
        record,
        field="auth_attempts",
        min_attempts=1,
        skip_username_dash=True,
        cap=4,
    )
    return suffix


def _normalize_key_token(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", value.lower())


def _key_is_non_secret(key: str) -> bool:
    normalized = _normalize_key_token(key)
    if not normalized:
        return False
    return normalized in _NON_SECRET_KEY_TOKENS


def _clean_value_text(value: Any) -> str:
    text = str(value if value is not None else "").strip()
    while text and text[-1] in ",;)}]>":
        text = text[:-1].strip()
    while text and text[0] in "({[<":
        text = text[1:].strip()
    if len(text) >= 2 and (
        (text.startswith('"') and text.endswith('"')) or (text.startswith("'") and text.endswith("'"))
    ):
        text = text[1:-1].strip()
    return text


def _value_looks_secret(value: Any) -> bool:
    text = _clean_value_text(value)
    if not text:
        return False
    if text.lower() in _NON_SECRET_LITERALS:
        return False
    if set(text) <= {"*", "x", "X", "."} and len(text) >= 3:
        return False
    if len(text) < 4:
        return False
    return True


def _key_looks_sensitive(key: str) -> bool:
    if _key_is_non_secret(key):
        return False
    normalized = _normalize_key_token(key)
    if not normalized:
        return False
    return any(token in normalized for token in _SENSITIVE_KEY_TOKENS)


def _decode_base64_text(value: str) -> str | None:
    raw = str(value or "").strip()
    if not raw:
        return None
    if len(raw) < 20 or len(raw) > 4096:
        return None
    if not _BASE64_TEXT_RE.fullmatch(raw):
        return None

    padded = raw + ("=" * ((4 - (len(raw) % 4)) % 4))
    try:
        decoded = base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return None
    if not decoded:
        return None
    if len(decoded) > 8192:
        return None
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text.strip():
        return None
    printable_ratio = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t") / max(1, len(text))
    if printable_ratio < 0.90:
        return None
    return text


def _extract_api_data_dict(payload: bytes) -> dict[str, Any]:
    parsed = _parse_json_payload(payload)
    data = _unwrap_api_data(parsed)
    return data if isinstance(data, dict) else {}


def _login_proxmox_password(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    username: str,
    password: str,
    use_https: bool,
    insecure: bool,
    proxy: Any | None,
) -> tuple[dict[str, str] | None, str | None]:
    status, payload, headers, error = _proxmox_request(
        host,
        port,
        "/access/ticket",
        timeout,
        retries,
        pve_api_token="",
        use_https=use_https,
        insecure=insecure,
        proxy=proxy,
        method="POST",
        form={"username": username, "password": password},
        auth_headers={},
    )
    if error:
        return None, error
    if status != 200:
        message = _extract_error_message(payload) or f"unexpected HTTP {status} from /access/ticket"
        if status == 401 and _looks_like_proxmox_response(status, payload, headers):
            return None, f"pve credential rejected: {message}"
        return None, f"pve login response inconclusive: {message}"
    data = _extract_api_data_dict(payload)
    ticket = str(data.get("ticket") or "").strip()
    csrf = str(data.get("CSRFPreventionToken") or "").strip()
    if data.get("NeedTFA") or ticket.startswith("PVE:tfa!"):
        return None, "second factor required"
    if not ticket:
        return None, "missing Proxmox auth ticket"
    headers = {"Cookie": f"PVEAuthCookie={ticket}"}
    if csrf:
        headers["CSRFPreventionToken"] = csrf
    return headers, None


def _resolve_proxmox_auth_headers(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    pve_api_token: str,
    username: str | None,
    password: str | None,
    defcreds: bool,
    use_https: bool,
    insecure: bool,
    proxy: Any | None,
) -> tuple[dict[str, str], str, str | None, str | None, list[dict[str, str]]]:
    token = str(pve_api_token or "").strip()
    if token:
        return _proxmox_auth_headers(token), "pveapitoken", None, None, []

    candidates: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add_candidate(user: str, secret: str, source: str) -> None:
        pair = (user, secret)
        if pair in seen:
            return
        seen.add(pair)
        candidates.append((user, secret, source))

    if username is not None and password is not None:
        add_candidate(str(username), str(password), "provided")
    if defcreds:
        for user, secret in _PROXMOX_DEFAULT_CREDENTIALS:
            add_candidate(user, secret, "defcreds")

    attempts: list[dict[str, str]] = []
    first_success: tuple[dict[str, str], str, str] | None = None
    for user, secret, source in candidates:
        headers, login_error = _login_proxmox_password(
            host,
            port,
            timeout,
            retries,
            username=user,
            password=secret,
            use_https=use_https,
            insecure=insecure,
            proxy=proxy,
        )
        attempt = {
            "username": user,
            "password": secret,
            "source": source,
            "ok": str(headers is not None),
        }
        if headers is None and not _is_invalid_password_message(login_error):
            attempt["status"] = "fail"
            attempt["verification_reason"] = str(login_error or "login response inconclusive")
        attempts.append(attempt)
        if headers is not None and first_success is None:
            first_success = (dict(headers), user, secret)
            if not defcreds:
                break
    if first_success is not None:
        headers, winning_user, winning_secret = first_success
        return headers, "password", winning_user, winning_secret, attempts
    return {}, "password", None, None, attempts or [{"username": "-", "source": "none", "ok": "False"}]


def _looks_like_cloud_init_secret_blob(value: str) -> bool:
    text = str(value or "")
    lower = text.lower()
    if "#cloud-config" not in lower:
        return False
    needles = ("chpasswd:", "password:", "plain_text_passwd", "passwd:", "ssh_authorized_keys:")
    return any(needle in lower for needle in needles)


def _add_finding(
    findings: list[dict[str, str]],
    seen: set[tuple[str, str, str]],
    *,
    endpoint: str,
    reason: str,
    path: str,
    sample: str,
) -> None:
    cleaned_sample = _clean_value_text(sample)
    sample_text = cleaned_sample
    normalized_value = (
        cleaned_sample.split("=", 1)[1]
        if reason.startswith(("text_", "xml_")) and "=" in cleaned_sample
        else cleaned_sample
    )
    key = (endpoint, path, normalized_value)
    if key in seen:
        return
    seen.add(key)
    findings.append(
        {
            "endpoint": endpoint,
            "reason": reason,
            "path": path,
            "sample": sample_text,
        }
    )


def _collect_shared_findings(
    value: Any,
    endpoint: str,
    findings: list[dict[str, Any]],
    seen: Any,
    *,
    path: Any,
    field_name: str | None = None,
    deadline: float | None = None,
) -> bool:
    """Adapt PVE source context to the common detector/value policy."""
    from ...discovery_engine import _scan_portioned_value
    from ...secret_detection import fingerprint

    matches, _size, complete = _scan_portioned_value(value, path, 65536, _field_name=field_name, _deadline=deadline)
    for match in matches:
        # Keep the shared low-confidence candidate policy. Confidence travels
        # with the finding; an adapter must not silently discard or promote it.
        identity = (endpoint, match.object_path, fingerprint(match.value))
        if identity in seen:
            continue
        seen.add(identity)
        findings.append(
            {
                "endpoint": endpoint,
                "reason": match.detector,
                "path": match.object_path,
                "sample": match.value,
                "type": match.detector,
                **({"confidence": "low"} if match.confidence == "low" else {}),
                "rule_ids": list(match.rule_ids),
            }
        )
    return complete


def _collect_text_findings(
    text: str,
    endpoint: str,
    findings: list[dict[str, Any]],
    seen: Any,
    *,
    path: str,
    limit: int | None,
    depth: int = 0,
) -> None:
    # Compatibility entry point; shared readers own grammar/depth bounds.
    _collect_shared_findings(text, endpoint, findings, seen, path=path)


def _collect_json_findings(
    payload: Any,
    endpoint: str,
    findings: list[dict[str, Any]],
    seen: Any,
    *,
    path: str = "$",
) -> None:
    _collect_shared_findings(payload, endpoint, findings, seen, path=path)


def _pve_auth_metadata_field(endpoint: str, name: object) -> bool:
    # This field belongs to the response's own authentication protocol, not
    # stored VM/config content. Do not suppress it in unrelated source objects.
    return endpoint in {"/access", "/access/ticket"} and name == "CSRFPreventionToken"


def _scan_endpoint_payload(
    endpoint: str,
    payload: bytes,
    findings: list[dict[str, str]],
    seen: set[tuple[str, str, str]],
) -> bool:
    parsed = _parse_json_payload(payload)
    data = _unwrap_api_data(parsed) if parsed is not None else None
    if endpoint in {"/access", "/access/ticket"} and isinstance(data, dict):
        data = {key: value for key, value in data.items() if not _pve_auth_metadata_field(endpoint, key)}
    if _PVE_VM_CONFIG_PATH_RE.fullmatch(endpoint) and isinstance(data, dict):
        digest = data.get("digest")
        if isinstance(digest, str) and _PVE_CONFIG_DIGEST_RE.fullmatch(digest):
            # pmxcfs inserts this SHA1 checksum into every VM/LXC config. Scan
            # the remaining JSON for both text and structured secrets.
            data = {key: value for key, value in data.items() if key != "digest"}
    return _collect_shared_findings(
        payload if parsed is None else data,
        endpoint,
        findings,
        seen,
        path="$text" if parsed is None else "$",
    )


def _audit_proxmox_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    pve_api_token: str,
    use_https: bool,
    insecure: bool,
    proxy: Any | None,
    *,
    username: str | None = None,
    password: str | None = None,
    defcreds: bool = False,
    discover_creds: bool = False,
    show_nodes: bool = False,
    show_users: bool = False,
    add_user: str | None = None,
    grant_role: str | None = None,
    grant_path: str = "/",
    grant_propagate: bool = True,
    on_status_ready: Callable[[dict[str, Any]], None] | None = None,
    on_discovered_url: Callable[[str], None] | None = None,
    on_credential_finding: Callable[[dict[str, str]], None] | None = None,
    _resolved_auth: tuple[dict[str, str], str, str | None, str | None, list[dict[str, str]]] | None = None,
    _nested_scheduler: Any | None = None,
    _transport_pool: HttpSessionPool | None = None,
    _origin_state: Any | None = None,
    _debug_emit: Callable[[str], None] | None = None,
    _discover_time: float | None = None,
    _discover_max_bytes: int | None = None,
    _discovery_started_at: float | None = None,
    _global_config_node_selected: bool = False,
    _global_config_vm_selected: bool = False,
    _completed_checkpoint: Any | None = None,
) -> dict[str, Any]:
    from ...discovery_sources import SourceManifest
    from ...discovery_spool import SpoolingRecords
    from .discovery import FindingIndex, ProxmoxFindings

    endpoint_results: list[dict[str, Any]] = SpoolingRecords() if discover_creds else []
    findings: list[dict[str, Any]] = (
        _completed_checkpoint.findings
        if discover_creds and _completed_checkpoint is not None
        else ProxmoxFindings()
        if discover_creds
        else []
    )
    findings_seen: Any = FindingIndex() if discover_creds else set()
    stream_started = False
    streamed_url_count = 0
    streamed_finding_count = 0
    requested_add_user = str(add_user or "").strip()
    requested_grant_role = str(grant_role or "").strip()
    requested_grant_path = str(grant_path or "/").strip() or "/"
    result_lock = threading.RLock()
    started = time.monotonic()
    discover_started = started if _discovery_started_at is None else _discovery_started_at
    discover_deadline = discover_started + _discover_time if _discover_time is not None else None
    discover_bytes_scanned = 0
    discover_limit_reason: str | None = None
    discover_content_incomplete = False
    source_manifest = SourceManifest()
    pending_sources: dict[str, int] = {}
    config_diagnostics: dict[str, dict[str, int]] = {}
    source_kinds = (
        "auth_metadata",
        "global_storage_config",
        "realm_catalog",
        "realm_configs",
        "node_catalog",
        "qemu_catalog",
        "lxc_catalog",
        "qemu_configs",
        "lxc_configs",
        "storage_catalog",
        "storage_content_catalog",
        "storage_contents",
        "syslog",
        "reports",
        "task_catalog",
        "other_api",
    )
    if discover_creds:
        for kind in source_kinds:
            source_manifest.declare("proxmox." + kind)

    def source_rows() -> list[dict[str, Any]]:
        # SourceManifest aggregates completed attempts. A snapshot taken while
        # one of the same source's requests is still in flight must not expose
        # its initially optimistic completion bit as an acknowledged traversal.
        return [
            {**row, "complete": bool(row["complete"] and not pending_sources.get(row["id"], 0))}
            for row in source_manifest.result()
        ]

    def checkpoint_sources() -> None:
        if _completed_checkpoint is not None:
            _completed_checkpoint.source_snapshot(source_rows())

    checkpoint_sources()

    def source_kind(path: str) -> str:
        parts = path.split("?", 1)[0].strip("/").split("/")
        if parts == ["storage"]:
            kind = "global_storage_config"
        elif parts == ["access", "domains"]:
            kind = "realm_catalog"
        elif len(parts) == 3 and parts[:2] == ["access", "domains"]:
            kind = "realm_configs"
        elif parts[0] == "access":
            kind = "auth_metadata"
        elif parts == ["nodes"]:
            kind = "node_catalog"
        elif len(parts) >= 3 and parts[0] == "nodes":
            resource = parts[2]
            if resource in {"qemu", "lxc"}:
                kind = resource + ("_catalog" if len(parts) == 3 else "_configs")
            elif resource == "storage":
                kind = (
                    "storage_catalog"
                    if len(parts) == 3
                    else "storage_content_catalog"
                    if len(parts) == 5 and parts[4] == "content"
                    else "storage_contents"
                )
            else:
                kind = {"syslog": "syslog", "report": "reports", "tasks": "task_catalog"}.get(resource, "other_api")
        else:
            kind = "other_api"
        return "proxmox." + kind

    if _resolved_auth is None:
        auth_headers, auth_method, auth_username, auth_password, auth_attempts = _resolve_proxmox_auth_headers(
            host,
            port,
            timeout,
            retries,
            pve_api_token=pve_api_token,
            username=username,
            password=password,
            defcreds=defcreds,
            use_https=use_https,
            insecure=insecure,
            proxy=proxy,
        )
    else:
        resolved_headers, auth_method, auth_username, auth_password, resolved_attempts = _resolved_auth
        auth_headers = dict(resolved_headers)
        auth_attempts = [dict(item) for item in resolved_attempts]
    success_status = "open_no_auth" if auth_method == "anonymous" else "token_ok"

    def flush_stream_buffers() -> None:
        nonlocal streamed_url_count, streamed_finding_count
        if not stream_started:
            return
        if discover_creds and on_discovered_url is not None:
            new_endpoints = (
                endpoint_results.iter_appended(streamed_url_count)
                if isinstance(endpoint_results, SpoolingRecords)
                else iter(endpoint_results[streamed_url_count:])
            )
            for item in new_endpoints:
                streamed_url_count += 1
                path = str(item.get("path") or "").strip()
                if path.startswith("/"):
                    on_discovered_url(path)
        if discover_creds and on_credential_finding is not None:
            new_findings = (
                findings.iter_appended(streamed_finding_count)
                if isinstance(findings, (SpoolingRecords, ProxmoxFindings))
                else iter(findings[streamed_finding_count:])
            )
            for finding in new_findings:
                streamed_finding_count += 1
                if isinstance(finding, dict):
                    on_credential_finding(finding)

    def accept_stream_finding(finding: dict[str, Any]) -> None:
        nonlocal streamed_finding_count
        with result_lock:
            before = len(findings)
            findings.append(finding)
            publish = len(findings) > before and on_credential_finding is not None
            streamed_finding_count = len(findings)
        if publish:
            assert on_credential_finding is not None
            on_credential_finding(finding)

    def perform_request(
        path: str,
        *,
        method: str = "GET",
        form: dict[str, Any] | None = None,
    ) -> tuple[int, bytes, dict[str, str], str | None]:
        observe = discover_creds and str(method or "GET").upper() == "GET"
        source = source_kind(path)
        if bool(getattr(_nested_scheduler, "cancelled", False)):
            raise NestedSchedulerCancelled("Proxmox discovery cancelled")
        if observe:
            with result_lock:
                source_manifest.request(source, scope="selected_api_responses")
                pending_sources[source] = pending_sources.get(source, 0) + 1
                checkpoint_sources()
        try:
            return read_request(path, method=method, form=form)
        except BaseException:
            if observe:
                with result_lock:
                    source_manifest.finish(source, complete=False)
                    pending_sources[source] -= 1
                    checkpoint_sources()
            raise

    def read_request(
        path: str,
        *,
        method: str = "GET",
        form: dict[str, Any] | None = None,
    ) -> tuple[int, bytes, dict[str, str], str | None]:
        request_method = str(method or "GET").upper()
        request_kwargs: dict[str, Any] = {
            "pve_api_token": pve_api_token,
            "use_https": use_https,
            "insecure": insecure,
            "proxy": proxy,
            "auth_headers": auth_headers,
        }
        request_timeout = timeout
        if discover_creds and request_method == "GET":
            if discover_deadline is not None:
                request_timeout = min(timeout, max(0.001, discover_deadline - time.monotonic()))
            if _discover_max_bytes is not None:
                parameters = inspect.signature(_proxmox_request).parameters
                if "response_size_cap" in parameters or any(
                    parameter.kind is inspect.Parameter.VAR_KEYWORD for parameter in parameters.values()
                ):
                    request_kwargs["response_size_cap"] = min(_MAX_HTTP_BODY_BYTES, max(1, _discover_max_bytes))
        if request_method != "GET" or form:
            request_kwargs["method"] = request_method
            request_kwargs["form"] = form
        try:
            status, payload, response_headers, error = _proxmox_request(
                host,
                port,
                path,
                request_timeout,
                retries,
                **request_kwargs,
            )
        except TypeError as exc:
            if not is_signature_compat_typeerror(exc, expected_keywords={"auth_headers"}):
                raise
            request_kwargs.pop("auth_headers", None)
            status, payload, response_headers, error = _proxmox_request(
                host,
                port,
                path,
                request_timeout,
                retries,
                **request_kwargs,
            )
        stream_pool = _transport_pool or getattr(_THREAD_LOCAL_HTTP, "pool", None)
        if (
            discover_creds
            and request_method == "GET"
            and status == 200
            and response_headers.get("x-redposture-truncated") == "true"
            and callable(getattr(stream_pool, "request_stream", None))
        ):
            from .discovery import stream_proxmox_response

            scheme = str(getattr(_origin_state, "scheme", None) or ("https" if use_https else "http"))
            url = build_http_target_url(
                str(getattr(_origin_state, "host", None) or host),
                int(getattr(_origin_state, "port", None) or port),
                f"{_PROXMOX_API_PREFIX}{path}",
                default_scheme=scheme,
                override_bound_scheme=True,
            )
            return stream_proxmox_response(
                stream_pool,
                url,
                path,
                headers={"User-Agent": "RedPosture/1.0", "Accept": "application/json,text/plain,*/*", **auth_headers},
                timeout=request_timeout,
                deadline=discover_deadline if discover_deadline is not None else discover_started + 900,
                on_finding=accept_stream_finding if stream_started else None,
                cancelled=lambda: bool(getattr(_nested_scheduler, "cancelled", False)),
            )
        return status, payload, response_headers, error

    def record_response(
        path: str,
        *,
        method: str,
        status: int,
        payload: bytes,
        response_headers: dict[str, str],
        error: str | None,
    ) -> None:
        nonlocal discover_bytes_scanned, discover_limit_reason, streamed_finding_count, discover_content_incomplete
        from .discovery import StreamedPayload

        request_method = str(method or "GET").upper()
        with result_lock:
            endpoint_results.append(
                {
                    "path": path,
                    "status": status,
                    "error": error or response_headers.get("x-redposture-discovery-error"),
                    "method": request_method,
                    "truncated": response_headers.get("x-redposture-truncated") == "true",
                }
            )
            scan_complete = True
            if discover_creds and request_method == "GET" and status == 200 and payload:
                if isinstance(payload, StreamedPayload):
                    discover_bytes_scanned += payload.bytes_read
                    for finding in payload.findings:
                        findings.append(dict(finding))
                    if stream_started and on_credential_finding is not None:
                        streamed_finding_count = len(findings)
                    if any("discover_time" in reason for reason in payload.partial_reasons):
                        discover_limit_reason = "discover_time"
                elif response_headers.get("x-redposture-truncated") == "true":
                    discover_limit_reason = (
                        "discover_max_bytes"
                        if _discover_max_bytes is not None and _discover_max_bytes <= _MAX_HTTP_BODY_BYTES
                        else "response_truncated"
                    )
                elif discover_deadline is not None and time.monotonic() >= discover_deadline:
                    discover_limit_reason = "discover_time"
                elif discover_limit_reason is None:
                    inspected = payload[:_discover_max_bytes] if _discover_max_bytes is not None else payload
                    discover_bytes_scanned += len(inspected)
                    if not _scan_endpoint_payload(path, inspected, findings, findings_seen):
                        scan_complete = False
                        discover_content_incomplete = True
                    if len(payload) > len(inspected):
                        discover_limit_reason = "discover_max_bytes"
            if discover_creds and request_method == "GET":
                source = source_kind(path)
                catalogue_field = {"/nodes": "node", "/access/users": "userid"}.get(path.split("?", 1)[0])
                if status == 200 and catalogue_field and _read_catalogue_ids(payload, catalogue_field)[1]:
                    scan_complete = False
                    discover_content_incomplete = True
                complete = (
                    status == 200
                    and not error
                    and not response_headers.get("x-redposture-discovery-error")
                    and response_headers.get("x-redposture-truncated") != "true"
                    and scan_complete
                    and discover_limit_reason is None
                )
                if complete:
                    source_manifest.read(source)
                source_manifest.finish(
                    source, complete=bool(complete), denied=status in {401, 403}, unsupported=status in {404, 405, 501}
                )
                pending_sources[source] -= 1
                checkpoint_sources()
            flush_stream_buffers()

    def fetch(
        path: str,
        *,
        method: str = "GET",
        form: dict[str, Any] | None = None,
    ) -> tuple[int, bytes, str | None]:
        nonlocal discover_limit_reason
        if discover_creds and method == "GET":
            if discover_deadline is not None and time.monotonic() >= discover_deadline:
                discover_limit_reason = "discover_time"
            if discover_limit_reason is not None:
                return 0, b"", "discover budget reached"
        status, payload, response_headers, error = perform_request(path, method=method, form=form)
        record_response(
            path,
            method=method,
            status=status,
            payload=payload,
            response_headers=response_headers,
            error=error,
        )
        return status, payload, error

    def fetch_paths(paths: Iterable[str]) -> Iterable[tuple[str, tuple[int, bytes, str | None]]]:
        from ...discovery_frontier import DiscoveryFrontier

        def fetch_nested(path: str) -> tuple[int, bytes, dict[str, str], str | None]:
            nonlocal discover_limit_reason
            if bool(getattr(_nested_scheduler, "cancelled", False)):
                raise NestedSchedulerCancelled("Proxmox discovery cancelled")
            with result_lock:
                if discover_limit_reason is not None or (
                    discover_deadline is not None and time.monotonic() >= discover_deadline
                ):
                    discover_limit_reason = discover_limit_reason or "discover_time"
                    return 0, b"", {}, "discover budget reached"
            if _transport_pool is not None:
                activate_proxmox_transport(_transport_pool, _origin_state)
            try:
                return perform_request(path)
            finally:
                if _transport_pool is not None:
                    activate_proxmox_transport(None, None)

        def accept(path: str, value: tuple[int, bytes, dict[str, str], str | None]) -> tuple[int, bytes, str | None]:
            status, payload, response_headers, error = value
            if error != "discover budget reached":
                record_response(
                    path, method="GET", status=status, payload=payload, response_headers=response_headers, error=error
                )
            return status, payload, error

        with DiscoveryFrontier() as requested:

            def unique_paths() -> Iterable[str]:
                for path in paths:
                    if requested.claim(path):
                        yield path

            if _nested_scheduler is None or (discover_creds and _discover_max_bytes is not None):
                for path in unique_paths():
                    yield path, accept(path, fetch_nested(path))
            else:
                from itertools import islice

                iterator = iter(unique_paths())
                while window := list(islice(iterator, 8)):
                    completed = dict(
                        _nested_scheduler.iter_completed(
                            window,
                            fetch_nested,
                            key=("proxmox-discover", host, port),
                            per_key_limit=8,
                        )
                    )
                    for path in window:
                        yield path, accept(path, completed[path])

    def attach_completeness(result: dict[str, Any]) -> dict[str, Any]:
        truncated_count = sum(bool(item.get("truncated")) for item in endpoint_results)
        denied_count = (
            sum(
                item.get("method") == "GET"
                and not str(item.get("path") or "").startswith("/access")
                and (
                    item.get("status") in {401, 403, 408, 429}
                    or (isinstance(item.get("status"), int) and item["status"] >= 500 and item["status"] != 501)
                    or bool(item.get("error"))
                )
                for item in endpoint_results
            )
            if discover_creds
            else 0
        )
        if discover_creds:
            result["discover_sources"] = source_rows()
            for source_row in result["discover_sources"]:
                if source_row["id"] in {
                    "proxmox.global_storage_config",
                    "proxmox.realm_catalog",
                    "proxmox.realm_configs",
                }:
                    source_row["diagnostics"] = config_diagnostics.get(source_row["id"], {})
        result["responses_truncated"] = truncated_count
        result["discover_bytes_scanned"] = discover_bytes_scanned
        result["partial"] = (
            truncated_count > 0
            or discover_limit_reason is not None
            or denied_count > 0
            or discover_content_incomplete
            or any(pending_sources.values())
        )
        if discover_limit_reason is not None:
            result["partial_error"] = discover_limit_reason
        elif truncated_count:
            result["partial_error"] = f"{truncated_count} endpoint response(s) exceeded the body limit"
        elif denied_count:
            result["partial_error"] = f"{denied_count} discovery endpoint(s) denied or unreadable"
        elif discover_content_incomplete or any(pending_sources.values()):
            result["partial_error"] = "incomplete_payload"
        else:
            result["partial_error"] = None
        if isinstance(findings_seen, FindingIndex):
            findings_seen.close()
        if isinstance(findings, (SpoolingRecords, ProxmoxFindings)):
            findings.finish()
        if _completed_checkpoint is not None:
            _completed_checkpoint.metadata_snapshot(result)
        return result

    access_status, access_payload, access_headers, access_error = perform_request("/access")
    record_response(
        "/access",
        method="GET",
        status=access_status,
        payload=access_payload,
        response_headers=access_headers,
        error=access_error,
    )
    if access_error:
        result = {
            "timestamp": utc_now_iso(),
            "host": host,
            "port": port,
            "is_proxmox": False,
            "status": "fail",
            "auth_method": auth_method,
            "auth_username": auth_username,
            "auth_password": auth_password,
            "auth_attempts": auth_attempts,
            "discover_creds": discover_creds,
            "use_https": use_https,
            "show_nodes": show_nodes,
            "nodes": None,
            "nodes_error": None,
            "show_users": show_users,
            "users": None,
            "users_error": None,
            "add_user": requested_add_user or None,
            "added_user": None,
            "added_password": None,
            "add_user_error": None,
            "add_user_privileges_granted": None,
            "add_user_privileges_role": None,
            "add_user_privileges_error": None,
            "cap_adduser": None,
            "cap_read": None,
            "cap_modify": None,
            "cap_backup": None,
            "checked_endpoints": len(endpoint_results),
            "successful_endpoints": 0,
            "findings": findings,
            "credential_hits": len(findings),
            "endpoint_results": endpoint_results,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "error": access_error,
        }
        result = attach_completeness(result)
        if on_status_ready is not None:
            on_status_ready(result)
        return result

    if access_status in {401, 403}:
        access_error_text = _extract_error_message(access_payload)
        access_confirmed = _looks_like_proxmox_response(access_status, access_payload, access_headers)
        inconclusive_attempts = [item for item in auth_attempts if item.get("status") == "fail"]
        auth_status = (
            _classify_auth_failure(access_status, access_error_text)
            if access_confirmed and not inconclusive_attempts
            else "fail"
        )

        permissions_status, permissions_payload, permissions_error = fetch("/access/permissions?path=/")
        caps, permissions_error = _permission_response_caps(permissions_status, permissions_payload, permissions_error)
        caps["adduser"], create_user_permissions_error = _create_user_permission_cap(fetch, requested_add_user)
        if create_user_permissions_error:
            permissions_error = "; ".join(filter(None, (permissions_error, create_user_permissions_error)))
        if permissions_error and _debug_emit is not None:
            _debug_emit(f"proxmox permissions scope=/ unverified reason={permissions_error}")
        cap_adduser, cap_read, cap_modify, cap_backup = (caps[name] for name in ("adduser", "read", "modify", "backup"))

        users: list[str] | None = None
        users_error: str | None = None
        if show_users:
            users_status, users_payload, users_fetch_error = fetch("/access/users")
            if users_fetch_error:
                users_error = users_fetch_error
            elif users_status != 200:
                users_error = f"unexpected HTTP {users_status} from /access/users"
            else:
                users, users_error = _read_catalogue_ids(users_payload, "userid")
            if users_error and _debug_emit is not None:
                _debug_emit(f"proxmox catalogue source=/access/users unverified reason={users_error}")

        result = {
            "timestamp": utc_now_iso(),
            "host": host,
            "port": port,
            "is_proxmox": access_confirmed,
            "status": auth_status,
            "credential_verification_status": "unavailable" if auth_status == "fail" else None,
            "credential_verification_reason": (
                str(inconclusive_attempts[0].get("verification_reason") or "login response inconclusive")
                if inconclusive_attempts
                else "product response inconclusive"
            )
            if auth_status == "fail"
            else None,
            "auth_method": auth_method,
            "auth_username": auth_username,
            "auth_password": auth_password,
            "auth_attempts": auth_attempts,
            "discover_creds": discover_creds,
            "use_https": use_https,
            "show_nodes": show_nodes,
            "nodes": None,
            "nodes_error": access_error_text
            or ("authentication failed" if auth_status == "auth_failed" else "permission denied"),
            "show_users": show_users,
            "users": users,
            "users_error": users_error,
            "add_user": requested_add_user or None,
            "added_user": None,
            "added_password": None,
            "add_user_error": None,
            "add_user_privileges_granted": None,
            "add_user_privileges_role": None,
            "add_user_privileges_error": None,
            "cap_adduser": cap_adduser,
            "cap_read": cap_read,
            "cap_modify": cap_modify,
            "cap_backup": cap_backup,
            "permissions_error": permissions_error,
            "permissions_scope": "/",
            "checked_endpoints": len(endpoint_results),
            "successful_endpoints": 0,
            "findings": findings,
            "credential_hits": len(findings),
            "endpoint_results": endpoint_results,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "error": access_error_text
            or ("authentication failed" if auth_status == "auth_failed" else "insufficient privileges"),
        }
        result = attach_completeness(result)
        if on_status_ready is not None:
            on_status_ready(result)
        return result

    if access_status != 200:
        result = {
            "timestamp": utc_now_iso(),
            "host": host,
            "port": port,
            "is_proxmox": False,
            "status": "fail",
            "auth_method": auth_method,
            "auth_username": auth_username,
            "auth_password": auth_password,
            "auth_attempts": auth_attempts,
            "discover_creds": discover_creds,
            "use_https": use_https,
            "show_nodes": show_nodes,
            "nodes": None,
            "nodes_error": None,
            "show_users": show_users,
            "users": None,
            "users_error": None,
            "add_user": requested_add_user or None,
            "added_user": None,
            "added_password": None,
            "add_user_error": None,
            "add_user_privileges_granted": None,
            "add_user_privileges_role": None,
            "add_user_privileges_error": None,
            "cap_adduser": None,
            "cap_read": None,
            "cap_modify": None,
            "cap_backup": None,
            "checked_endpoints": len(endpoint_results),
            "successful_endpoints": 0,
            "findings": findings,
            "credential_hits": len(findings),
            "endpoint_results": endpoint_results,
            "elapsed_ms": int((time.monotonic() - started) * 1000),
            "error": f"unexpected HTTP {access_status} from /access",
        }
        result = attach_completeness(result)
        if on_status_ready is not None:
            on_status_ready(result)
        return result

    permissions_status, permissions_payload, permissions_error = fetch("/access/permissions?path=/")
    caps, permissions_error = _permission_response_caps(permissions_status, permissions_payload, permissions_error)
    caps["adduser"], create_user_permissions_error = _create_user_permission_cap(fetch, requested_add_user)
    if create_user_permissions_error:
        permissions_error = "; ".join(filter(None, (permissions_error, create_user_permissions_error)))
    if permissions_error and _debug_emit is not None:
        _debug_emit(f"proxmox permissions scope=/ unverified reason={permissions_error}")
    cap_adduser, cap_read, cap_modify, cap_backup = (caps[name] for name in ("adduser", "read", "modify", "backup"))

    added_user: str | None = None
    added_password: str | None = None
    add_user_error: str | None = None
    add_user_privileges_granted: bool | None = None
    add_user_privileges_role: str | None = None
    add_user_privileges_error: str | None = None
    if requested_add_user:
        add_user_id = _normalize_add_user_id(requested_add_user)
        if not add_user_id:
            add_user_error = "invalid username format for -add-user"
        else:
            candidate_password = _generate_random_password()
            add_status, add_payload, add_fetch_error = fetch(
                "/access/users",
                method="POST",
                form={
                    "userid": add_user_id,
                    "password": candidate_password,
                    "enable": "1",
                },
            )
            if add_fetch_error:
                add_user_error = add_fetch_error
            elif add_status not in {200, 201}:
                add_user_error = (
                    _extract_error_message(add_payload) or f"unexpected HTTP {add_status} from /access/users"
                )
            else:
                added_user = add_user_id
                added_password = candidate_password
                if requested_grant_role:
                    acl_status, acl_payload, acl_fetch_error = fetch(
                        "/access/acl",
                        method="PUT",
                        form={
                            "path": requested_grant_path,
                            "users": add_user_id,
                            "roles": requested_grant_role,
                            "propagate": "1" if grant_propagate else "0",
                        },
                    )
                    if acl_fetch_error:
                        add_user_privileges_granted = None
                        add_user_privileges_error = acl_fetch_error
                    elif acl_status not in {200, 201}:
                        add_user_privileges_granted = False if acl_status in {400, 401, 403, 404} else None
                        add_user_privileges_error = (
                            _extract_error_message(acl_payload) or f"unexpected HTTP {acl_status} from /access/acl"
                        )
                    else:
                        add_user_privileges_granted = True
                        add_user_privileges_role = requested_grant_role
                    if add_user_privileges_granted is None and add_user_privileges_error and _debug_emit is not None:
                        _debug_emit(f"proxmox ACL grant outcome unverified reason={add_user_privileges_error}")

    users = None
    users_error = None
    if show_users:
        users_status, users_payload, users_fetch_error = fetch("/access/users")
        if users_fetch_error:
            users_error = users_fetch_error
        elif users_status != 200:
            users_error = f"unexpected HTTP {users_status} from /access/users"
        else:
            users, users_error = _read_catalogue_ids(users_payload, "userid")
        if users_error and _debug_emit is not None:
            _debug_emit(f"proxmox catalogue source=/access/users unverified reason={users_error}")
        if users_error and discover_creds:
            discover_content_incomplete = True
    else:
        users = None
        users_error = None

    status_preview = {
        "timestamp": utc_now_iso(),
        "host": host,
        "port": port,
        "is_proxmox": True,
        "status": success_status,
        "auth_required": auth_method != "anonymous",
        "auth_method": auth_method,
        "auth_username": auth_username,
        "auth_password": auth_password,
        "auth_attempts": auth_attempts,
        "cap_adduser": cap_adduser,
        "cap_read": cap_read,
        "cap_modify": cap_modify,
        "cap_backup": cap_backup,
        "permissions_error": permissions_error,
        "permissions_scope": "/",
        "add_user": requested_add_user or None,
        "grant_role": requested_grant_role or None,
        "grant_path": requested_grant_path if requested_grant_role else None,
        "grant_propagate": bool(grant_propagate) if requested_grant_role else None,
        "added_user": added_user,
        "added_password": added_password,
        "add_user_error": add_user_error,
        "add_user_privileges_granted": add_user_privileges_granted,
        "add_user_privileges_role": add_user_privileges_role,
        "add_user_privileges_error": add_user_privileges_error,
        "error": None,
    }
    if _completed_checkpoint is not None:
        _completed_checkpoint.metadata_snapshot(status_preview)
    if on_status_ready is not None:
        on_status_ready(status_preview)
    stream_started = True
    flush_stream_buffers()

    # Root-level capabilities cannot rule out permissions granted on a node
    # or individual VM. Let the API's filtered /nodes response decide scope.
    discover_creds_crawl = discover_creds

    nodes: list[str] | None = None
    nodes_error: str | None = None
    if show_nodes or discover_creds_crawl:
        nodes_status, nodes_payload, nodes_fetch_error = fetch("/nodes")
        if nodes_fetch_error:
            nodes_error = nodes_fetch_error
        elif nodes_status == 200:
            nodes, nodes_error = _read_catalogue_ids(nodes_payload, "node")
        elif nodes_status in {401, 403}:
            nodes_error = _extract_error_message(nodes_payload) or "permission denied"
        else:
            nodes_error = f"unexpected HTTP {nodes_status} from /nodes"
        if nodes_error and _debug_emit is not None:
            _debug_emit(f"proxmox catalogue source=/nodes unverified reason={nodes_error}")
        if nodes_error and discover_creds_crawl:
            discover_content_incomplete = True

    if discover_creds_crawl:
        if _debug_emit is not None:
            nested_budget = int(getattr(_nested_scheduler, "max_workers", 1) or 1)
            discover_workers = 1 if _discover_max_bytes is not None else min(8, nested_budget)
            _debug_emit(f"{host}:{port} proxmox discover workers={discover_workers}")

        from itertools import islice

        from ...discovery_frontier import DiscoveryFrontier

        def node_groups() -> Iterable[list[str]]:
            iterator = iter(nodes or ())
            while group := list(islice(iterator, 2)):
                yield group

        for group in node_groups():
            root_results = dict(
                fetch_paths(
                    f"/nodes/{urllib.parse.quote(node, safe='')}/{suffix}"
                    for node in group
                    for suffix in ("syslog", "report", "tasks", "qemu", "lxc", "storage")
                )
            )
            for node in group:
                node_id = urllib.parse.quote(node, safe="")

                def configurations(
                    node_id: str, root_results: dict[str, tuple[int, bytes, str | None]]
                ) -> Iterable[str]:
                    for kind in ("qemu", "lxc"):
                        status, payload, _error = root_results.get(f"/nodes/{node_id}/{kind}", (0, b"", None))
                        if status == 200:
                            for vmid in _collect_vmids(payload):
                                yield f"/nodes/{node_id}/{kind}/{urllib.parse.quote(vmid, safe='')}/config"

                for _path, _value in fetch_paths(configurations(node_id, root_results)):
                    pass
                storage_status, storage_payload, _error = root_results.get(f"/nodes/{node_id}/storage", (0, b"", None))
                if storage_status != 200:
                    continue
                for storage_id in _collect_storage_ids(storage_payload):
                    base = f"/nodes/{node_id}/storage/{urllib.parse.quote(storage_id, safe='')}"
                    content_results = dict(fetch_paths((f"{base}/content", f"{base}/content?content=backup")))
                    with DiscoveryFrontier() as volumes:

                        def volume_paths(
                            base: str,
                            content_results: dict[str, tuple[int, bytes, str | None]],
                            volumes: DiscoveryFrontier,
                        ) -> Iterable[str]:
                            for content_status, content_payload, _error in content_results.values():
                                if content_status != 200:
                                    continue
                                for volid in _collect_volids(content_payload):
                                    if not volumes.claim(volid):
                                        continue
                                    yield f"{base}/content/{urllib.parse.quote(volid, safe='')}"
                                    yield f"{base}/download?{urllib.parse.urlencode({'volumeid': volid})}"

                        for _path, _value in fetch_paths(volume_paths(base, content_results, volumes)):
                            pass
        for _path, _value in fetch_paths(("/sdn", "/cluster/backup")):
            pass

    if discover_creds and not (_global_config_node_selected or _global_config_vm_selected):
        from .discovery import stream_proxmox_config_response

        config_halted = False
        config_pool = _transport_pool or getattr(_THREAD_LOCAL_HTTP, "pool", None)
        owned_config_pool: HttpSessionPool | None = None
        if not callable(getattr(config_pool, "request_stream", None)):
            owned_config_pool = HttpSessionPool(timeout=timeout, insecure=bool(insecure), proxy=proxy)
            config_pool = owned_config_pool

        def fetch_config(path: str) -> Any:
            nonlocal config_halted, discover_content_incomplete, discover_limit_reason
            if config_halted or discover_limit_reason is not None:
                return None
            if bool(getattr(_nested_scheduler, "cancelled", False)):
                raise NestedSchedulerCancelled("Proxmox discovery cancelled")
            if discover_deadline is not None and time.monotonic() >= discover_deadline:
                discover_limit_reason = "discover_time"
                return None
            scheme = str(getattr(_origin_state, "scheme", None) or ("https" if use_https else "http"))
            url = build_http_target_url(
                str(getattr(_origin_state, "host", None) or host),
                int(getattr(_origin_state, "port", None) or port),
                f"{_PROXMOX_API_PREFIX}{path}",
                default_scheme=scheme,
                override_bound_scheme=True,
            )
            source = source_kind(path)
            # Never replay an accepted response prefix after a transport fault.
            attempts = max(1, retries + 1)
            for attempt in range(attempts):
                source_manifest.request(source, scope="selected_api_responses")
                pending_sources[source] = pending_sources.get(source, 0) + 1
                checkpoint_sources()
                try:
                    status, config_payload, response_headers, error = stream_proxmox_config_response(
                        config_pool,
                        url,
                        path,
                        headers={"User-Agent": "RedPosture/1.0", "Accept": "application/json", **auth_headers},
                        timeout=timeout,
                        deadline=discover_deadline if discover_deadline is not None else discover_started + 900,
                        on_finding=accept_stream_finding if stream_started else None,
                        cancelled=lambda: bool(getattr(_nested_scheduler, "cancelled", False)),
                    )
                except BaseException:
                    source_manifest.finish(source, complete=False)
                    pending_sources[source] -= 1
                    checkpoint_sources()
                    raise
                record_response(
                    path,
                    method="GET",
                    status=status,
                    payload=config_payload,
                    response_headers=response_headers,
                    error=error,
                )
                if not config_payload.completed:
                    discover_content_incomplete = True
                diagnostics = config_diagnostics.setdefault(source, {})
                for code, count in config_payload.diagnostics.items():
                    diagnostics[code] = diagnostics.get(code, 0) + count
                config_halted = config_payload.halted
                if config_payload.deadline_exceeded:
                    discover_limit_reason = "discover_time"
                if _debug_emit is not None and not config_payload.completed:
                    _debug_emit(
                        f"proxmox configuration source={path} diagnostics={config_payload.diagnostics} error={error}"
                    )
                if not (
                    error
                    and status == 0
                    and config_payload.bytes_read == 0
                    and not config_halted
                    and attempt + 1 < attempts
                ):
                    return config_payload
                time.sleep(_retry_delay(attempt))
            return None

        try:
            storage_config = fetch_config("/storage")
            del storage_config
            realm_catalog = fetch_config("/access/domains")
            if realm_catalog is not None:
                for realm in realm_catalog.ids("realm"):
                    if config_halted:
                        break
                    fetch_config("/access/domains/" + urllib.parse.quote(realm, safe=""))
        finally:
            if owned_config_pool is not None:
                owned_config_pool.close()

    successful_endpoints = sum(1 for item in endpoint_results if int(item.get("status") or 0) == 200)
    result = {
        "timestamp": utc_now_iso(),
        "host": host,
        "port": port,
        "is_proxmox": True,
        "status": success_status,
        "auth_required": auth_method != "anonymous",
        "auth_method": auth_method,
        "auth_username": auth_username,
        "auth_password": auth_password,
        "auth_attempts": auth_attempts,
        "discover_creds": discover_creds,
        "use_https": use_https,
        "show_nodes": show_nodes,
        "nodes": nodes if show_nodes else None,
        "nodes_error": nodes_error,
        "show_users": show_users,
        "users": users,
        "users_error": users_error,
        "add_user": requested_add_user or None,
        "grant_role": requested_grant_role or None,
        "grant_path": requested_grant_path if requested_grant_role else None,
        "grant_propagate": bool(grant_propagate) if requested_grant_role else None,
        "added_user": added_user,
        "added_password": added_password,
        "add_user_error": add_user_error,
        "add_user_privileges_granted": add_user_privileges_granted,
        "add_user_privileges_role": add_user_privileges_role,
        "add_user_privileges_error": add_user_privileges_error,
        "cap_adduser": cap_adduser,
        "cap_read": cap_read,
        "cap_modify": cap_modify,
        "cap_backup": cap_backup,
        "checked_endpoints": len(endpoint_results),
        "successful_endpoints": successful_endpoints,
        "permissions_error": permissions_error,
        "permissions_scope": "/",
        "findings": findings,
        "credential_hits": len(findings),
        "endpoint_results": endpoint_results,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "error": None,
    }
    return attach_completeness(result)


def _nxc_prefix(record: dict[str, Any]) -> str:
    host = _clip(str(record.get("host") or "-"), 64)
    port = str(record.get("port") or "-")
    return f"{'PROXMOX':<8}\t{host}\t{port}\t"


def _format_detect_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(
            {
                "timestamp": record.get("timestamp"),
                "type": "detect",
                "host": record.get("host"),
                "port": record.get("port"),
                "service": "proxmox",
                "detected": bool(record.get("is_proxmox")),
            },
            ensure_ascii=False,
        )
    suffix = " (auth required:unknown)" if record.get("status") == "auth_unknown" else ""
    return f"{_nxc_prefix(record)} [*] Proxmox API{suffix}"


def _proxmox_sweep_attempts(record: dict[str, Any]) -> list[dict[str, Any]]:
    runtime_attempts = record.get("attempted_credentials")
    if isinstance(runtime_attempts, list) and runtime_attempts:
        return [item for item in runtime_attempts if isinstance(item, dict)]
    internal_attempts = record.get("auth_attempts")
    if not isinstance(internal_attempts, list) or not any(
        isinstance(item, dict) and str(item.get("source") or "") in {"default", "defcreds"}
        for item in internal_attempts
    ):
        return []
    return [item for item in internal_attempts if isinstance(item, dict)]


def _format_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(record, ensure_ascii=False)

    if record.get("status") in {"auth_required", "auth_unknown"}:
        return ""
    prefix = _nxc_prefix(record)
    status = str(record.get("status") or "fail")
    if _proxmox_sweep_attempts(record) and status in {
        "auth_failed",
        "token_ok",
        "weak_default_creds",
        "insufficient_privileges",
    }:
        return ""
    if status in {"token_ok", "weak_default_creds"}:
        if str(record.get("auth_method") or "") == "password":
            username = str(record.get("auth_username") or "-")
            password = str(record.get("auth_password") or "-")
            return f"{prefix} [+] {username}:{password} {_caps_suffix(record)}"
        return f"{prefix} [+] token accepted {_caps_suffix(record)}"
    if status == "insufficient_privileges":
        return f"{prefix} [+] token valid but insufficient privileges {_caps_suffix(record)}"
    if status == "auth_failed":
        if str(record.get("auth_method") or "") == "password":
            suffix = _password_auth_attempts_suffix(record)
            suffix_text = f" {suffix}" if suffix else ""
            return f"{prefix} [-] password authentication failed{suffix_text}"
        return f"{prefix} [-] invalid pve api token"
    if record.get("credential_verification_status") == "unavailable":
        reason = _clip(str(record.get("credential_verification_reason") or "product response inconclusive"), 100)
        return f"{prefix} [*] credential verification unavailable (reason:{reason})"
    err = _clip(str(record.get("error") or "connection failed"), 90)
    return f"{prefix} [!] connection failed err={err}"


def _format_credential_attempts_records(record: dict[str, Any], output_format: str) -> list[str]:
    if output_format != "txt":
        return []
    attempts = _proxmox_sweep_attempts(record)
    if not attempts:
        return []
    prefix = _nxc_prefix(record)
    success_statuses = {"token_ok", "weak_default_creds", "insufficient_privileges"}
    lines: list[str] = []
    for attempt in attempts:
        username = attempt.get("username")
        password = attempt.get("password")
        status = str(attempt.get("status") or "")
        auth_method = str(attempt.get("auth_method") or "")
        source = str(attempt.get("source") or "provided")
        if auth_method in {"pveapitoken", "token"} or ("status" in attempt and username is None and password is None):
            label = f"token (source:{source})"
        else:
            username_text = str(username or "-")
            if password is None:
                password_text = "<no-password>"
            elif password == "":
                password_text = "<empty>"
            else:
                password_text = str(password)
            label = f"{username_text}:{password_text}"
        if status:
            if status not in success_statuses and status != "auth_failed":
                continue
            ok = status in success_statuses
        else:
            ok = attempt.get("ok") is True or str(attempt.get("ok") or "").lower() == "true"
        suffix = " (insufficient privileges)" if status == "insufficient_privileges" else ""
        lines.append(f"{prefix} {'[+]' if ok else '[-]'} {label}{suffix}")
    return lines


def _format_partial_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    """Make incomplete discovery explicit in the human-readable result stream."""
    if output_format != "txt" or not bool(record.get("partial")):
        return []
    count = int(record.get("responses_truncated") or 0)
    error = _clip(str(record.get("partial_error") or "response body limit exceeded"), 120)
    if count == 0:
        return [f"{_nxc_prefix(record)} [!] partial results err={error}"]
    return [f"{_nxc_prefix(record)} [!] partial results responses_truncated={count} err={error}"]


def _format_findings_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if output_format == "txt" and record.get("_proxmox_views_streamed"):
        return []
    if output_format == "txt" and record.get("_discover_findings_streamed"):
        return []
    findings = record.get("findings")
    if not isinstance(findings, list) or not findings:
        return []

    if output_format == "json":
        lines: list[str] = []
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            lines.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "credential_hit",
                        "service": "proxmox",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "endpoint": finding.get("endpoint"),
                        "reason": finding.get("reason"),
                        "path": finding.get("path"),
                        "sample": finding.get("sample"),
                    },
                    ensure_ascii=False,
                )
            )
        return lines

    lines = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        lines.append(_format_single_finding_detail_line(record, finding))
    return lines


def _format_single_finding_detail_line(record: dict[str, Any], finding: dict[str, Any]) -> str:
    reason = str(finding.get("reason") or "credential")
    path = str(finding.get("path") or "-")
    sample = str(finding.get("sample") or "-")
    endpoint = str(finding.get("endpoint") or "-")
    from .discovery import finding_type

    return format_discovery_finding_line(
        "PROXMOX",
        record.get("host"),
        record.get("port"),
        severity=finding.get("confidence") or "high",
        finding_type=finding_type(reason),
        value=sample,
        place=f"{endpoint}{path}",
    )


def _credential_finding_endpoints(record: dict[str, Any]) -> set[str]:
    findings = record.get("findings")
    if not isinstance(findings, list):
        return set()
    endpoints: set[str] = set()
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        endpoint = str(finding.get("endpoint") or "").strip()
        if endpoint.startswith("/"):
            endpoints.add(endpoint)
        for location in finding.get("locations") or ():
            endpoint = location.get("endpoint")
            if isinstance(endpoint, str) and endpoint.startswith("/"):
                endpoints.add(endpoint)
    return endpoints


def _format_discovered_urls_detail_records(
    record: dict[str, Any], output_format: str, *, include_all_urls: bool = False
) -> list[str]:
    if output_format == "txt" and record.get("_proxmox_views_streamed"):
        return []
    if output_format != "txt":
        return []
    if not bool(record.get("discover_creds")):
        return []

    endpoint_results = record.get("endpoint_results")
    if not isinstance(endpoint_results, list):
        return []

    host = str(record.get("host") or "").strip()
    port_text = str(record.get("port") or "").strip()
    if not host or not port_text:
        return []
    scheme = "https" if bool(record.get("use_https")) else "http"

    findings = record.get("findings")
    findings_by_endpoint: dict[str, list[dict[str, Any]]] = {}
    if isinstance(findings, list):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            endpoint = str(finding.get("endpoint") or "").strip()
            if not endpoint.startswith("/"):
                continue
            findings_by_endpoint.setdefault(endpoint, []).append(finding)

    candidate_endpoints = set(findings_by_endpoint)
    urls: list[tuple[str, str]] = []
    seen_urls: set[str] = set()
    for item in endpoint_results:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or "").strip()
        if not path.startswith("/"):
            continue
        if not include_all_urls and path not in candidate_endpoints:
            continue
        url = f"{scheme}://{host}:{port_text}{_PROXMOX_API_PREFIX}{path}"
        if url in seen_urls:
            continue
        seen_urls.add(url)
        urls.append((path, url))

    for path in candidate_endpoints:
        url = f"{scheme}://{host}:{port_text}{_PROXMOX_API_PREFIX}{path}"
        if url in seen_urls:
            continue
        seen_urls.add(url)
        urls.append((path, url))

    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [*] Discovered Credentials"]
    if not urls:
        lines.append(f"{prefix} [*] Discovered URL")
        lines.append(f"{prefix} [*] <none>")
        return lines
    lines.append(f"{prefix} [*] Discovered URL")
    for path, url in urls:
        lines.append(f"{prefix} [*] {url}")
        if not record.get("_discover_findings_streamed"):
            for finding in findings_by_endpoint.get(path, []):
                lines.append(_format_single_finding_detail_line(record, finding))
    return lines


def _format_nodes_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if output_format == "txt" and record.get("_proxmox_views_streamed"):
        return []
    if not bool(record.get("show_nodes")):
        return []

    nodes = record.get("nodes")
    nodes_error = record.get("nodes_error")

    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "nodes_dump",
                    "service": "proxmox",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "nodes": [str(item) for item in nodes] if isinstance(nodes, list) else None,
                    "error": str(nodes_error) if nodes_error else None,
                },
                ensure_ascii=False,
            )
        ]

    prefix = _nxc_prefix(record)
    count = len(nodes) if isinstance(nodes, list) and not nodes_error else "unknown"
    lines = [f"{prefix} [*] Nodes Enumeration (Count:{count})"]
    if nodes_error:
        lines.append(f"{prefix} <error:{_clip(str(nodes_error), 120)}>")
        return lines
    if isinstance(nodes, list) and nodes:
        for node in nodes:
            lines.append(f"{prefix} {str(node)}")
        return lines
    lines.append(f"{prefix} <nodes unavailable>" if nodes is None else f"{prefix} <no nodes>")
    return lines


def _format_users_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if output_format == "txt" and record.get("_proxmox_views_streamed"):
        return []
    if not bool(record.get("show_users")):
        return []

    users = record.get("users")
    users_error = record.get("users_error")

    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "users_dump",
                    "service": "proxmox",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "users": [str(item) for item in users] if isinstance(users, list) else None,
                    "error": str(users_error) if users_error else None,
                },
                ensure_ascii=False,
            )
        ]

    prefix = _nxc_prefix(record)
    count = len(users) if isinstance(users, list) and not users_error else "unknown"
    lines = [f"{prefix} [*] Users Enumeration (Count:{count})"]
    if users_error:
        lines.append(f"{prefix} <error:{_clip(str(users_error), 120)}>")
        return lines
    if isinstance(users, list) and users:
        for user in users:
            lines.append(f"{prefix} {str(user)}")
        return lines
    lines.append(f"{prefix} <users unavailable>" if users is None else f"{prefix} <no users>")
    return lines


def _format_add_user_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    requested_user = str(record.get("add_user") or "").strip()
    if not requested_user:
        return []

    added_user = str(record.get("added_user") or "").strip()
    added_password = str(record.get("added_password") or "").strip()
    add_user_error = str(record.get("add_user_error") or "").strip()
    add_user_privileges_granted = record.get("add_user_privileges_granted")
    requested_grant_role = str(record.get("grant_role") or "").strip()
    add_user_privileges_role = str(record.get("add_user_privileges_role") or requested_grant_role).strip()
    add_user_privileges_error = str(record.get("add_user_privileges_error") or "").strip()

    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "add_user",
                    "service": "proxmox",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "requested_user": requested_user,
                    "added_user": added_user or None,
                    "added_password": added_password or None,
                    "privileges_granted": bool(add_user_privileges_granted)
                    if add_user_privileges_granted is not None
                    else None,
                    "privileges_role": add_user_privileges_role or None,
                    "privileges_error": add_user_privileges_error or None,
                    "error": add_user_error or None,
                },
                ensure_ascii=False,
            )
        ]

    prefix = _nxc_prefix(record)
    if added_user and added_password and add_user_privileges_granted is True:
        return [
            f"{prefix} [+] User {added_user} added with password {added_password} "
            f"and granted privileges {add_user_privileges_role or _ADD_USER_PRIV_ROLE}"
        ]
    if (
        added_user
        and added_password
        and not requested_grant_role
        and add_user_privileges_granted is None
        and not add_user_privileges_error
    ):
        return [f"{prefix} [+] User {added_user} added with password {added_password} (no ACL grant requested)"]
    if added_user and added_password:
        error_text = _clip(add_user_privileges_error or "failed to grant administrator privileges", 120)
        if add_user_privileges_granted is None:
            return [
                f"{prefix} [!] User {added_user} added with password {added_password}, ACL grant outcome unverified err={error_text}"
            ]
        return [
            f"{prefix} [!] User {added_user} added with password {added_password}, but privileges were not granted err={error_text}"
        ]
    error_text = _clip(add_user_error or "failed to add user", 120)
    return [f"{prefix} [-] failed to add user {requested_user} err={error_text}"]


def _render_colored_proxmox_line(console: Console, line: str) -> bool:
    def _extra_spans(marker: str, payload: str) -> list[tuple[int, int, str]]:
        spans = discovery_color_spans(marker, payload)
        if "ACL grant outcome unverified" in payload:
            start = payload.index("ACL grant outcome unverified")
            spans.append((0, start - 2, "true_red"))
            spans.append((start, len(payload), "orange"))
        if marker == "[+]" and payload.startswith("token accepted"):
            spans.append((0, len("token accepted"), "true_red"))
        if marker == "[+]" and payload.startswith("token valid but insufficient privileges"):
            spans.append((0, len("token valid"), "true_red"))
            start = payload.index("insufficient privileges")
            spans.append((start, start + len("insufficient privileges"), "bright_green"))
        if marker == "[*]" and payload.startswith(("http://", "https://")):
            spans.append((0, len(payload), "orange"))
        if marker == "[*]" and payload.startswith("VM="):
            spans.extend(
                (match.start(), match.end(), "orange") for match in re.finditer(r"\b(?:VM|Name)=[^\s()]+", payload)
            )
            spans.extend(
                (match.start(1), match.end(1), "orange")
                for match in re.finditer(r"\((type:[^)]*|node:[^)]*|status:[^)]*)\)", payload)
            )
        if "(reason:" in payload:
            start = payload.index("(reason:") + 8
            spans.append((start, len(payload) - 1, "orange"))
        if "credential verification unavailable" in payload:
            spans.append((payload.index("unavailable"), payload.index("unavailable") + len("unavailable"), "orange"))
            reason = re.search(r"\(reason:([^)]*)\)", payload)
            if reason is not None:
                spans.append((reason.start(1), reason.end(1), "orange"))
        return spans

    if render_colored_marker_line(
        console,
        line,
        tag="PROXMOX",
        include_auth_required=False,
        booleans=(
            BooleanColorRule(
                "auth required", true_color="bright_green", false_color="true_red", unknown_color="orange"
            ),
            BooleanColorRule("adduser", unknown_color="orange"),
            BooleanColorRule("modify", unknown_color="orange"),
            BooleanColorRule("backup", unknown_color="orange"),
            BooleanColorRule("read", unknown_color="orange"),
            BooleanColorRule(
                "execute",
                false_color="orange"
                if any(
                    reason in line.lower()
                    for reason in (
                        "timed out",
                        "deadline",
                        "unconfirmed",
                        "not confirmed",
                        "invalid",
                        "incomplete",
                        "control marker",
                    )
                )
                else "bright_green",
                unknown_color="orange",
            ),
        ),
        counts=(CountColorRule("Count", "true_red", unknown_color="orange", zero_color="bright_green"),),
        extra_spans=_extra_spans,
    ):
        return True
    return render_tagged_detail_line(console, line, tag="PROXMOX", default_color="orange")


def _attach_proxmox_stage_telemetry(
    record: dict[str, Any],
    *,
    host: str,
    port: int,
    retries: int,
    run_deep_checks: bool,
    debug: bool,
    debug_emit: Callable[[str], None] | None,
    started: float,
) -> dict[str, Any]:
    result: dict[str, Any] = dict(record)
    attempts = max(1, retries + 1)
    status = str(result.get("status") or "fail")
    is_proxmox = bool(result.get("is_proxmox"))
    elapsed_ms = int((time.monotonic() - started) * 1000)
    telemetry = StageTelemetryBuilder(host=host, port=port, attempts=attempts, debug=debug, debug_emit=debug_emit)
    if attempts > 1 and status == "fail":
        telemetry.debug(format_retry_decision(_STAGE_DETECT_PROTOCOL, 1, attempts, _retry_delay(0), "error"))

    detect_result = "ok" if is_proxmox else ("error" if status == "fail" else "skip")
    detect_error = str(result.get("error") or "") if detect_result == "error" else None
    telemetry.stage(_STAGE_DETECT_PROTOCOL, detect_result, detect_error, 0)

    auth_result = "ok" if is_proxmox and status in _PROXMOX_DEEP_STATUSES.union({"auth_failed"}) else detect_result
    telemetry.stage(_STAGE_AUTH_INFERENCE, auth_result, detect_error if auth_result == "error" else None, 0)

    if run_deep_checks and status in _PROXMOX_DEEP_STATUSES:
        telemetry.stage(_STAGE_ACCESS_CAPABILITIES, "ok", None, 0)
        data_result = "error" if status == "fail" and result.get("error") else "ok"
        telemetry.stage(
            _STAGE_DATA,
            data_result,
            str(result.get("error") or "") if data_result == "error" else None,
            elapsed_ms,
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
    return telemetry.attach(result, status=status, total_ms=elapsed_ms)


def _call_audit_proxmox_host_with_stage_debug(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    pve_api_token: str,
    use_https: bool,
    insecure: bool,
    proxy: Any | None,
    *,
    username: str | None,
    password: str | None,
    defcreds: bool,
    discover_creds: bool,
    show_nodes: bool,
    show_users: bool,
    add_user: str | None,
    run_deep_checks: bool,
    debug: bool,
    debug_emit: Callable[[str], None] | None,
    on_status_ready: Callable[[dict[str, Any]], None] | None = None,
    on_discovered_url: Callable[[str], None] | None = None,
    on_credential_finding: Callable[[dict[str, str]], None] | None = None,
    grant_role: str | None = None,
    grant_path: str = "/",
    grant_propagate: bool = True,
    _global_config_node_selected: bool = False,
    _global_config_vm_selected: bool = False,
) -> dict[str, Any]:
    started = time.monotonic()
    audit_kwargs: dict[str, Any] = {
        "username": username,
        "password": password,
        "defcreds": defcreds,
        "discover_creds": discover_creds if run_deep_checks else False,
        "show_nodes": show_nodes if run_deep_checks else False,
        "show_users": show_users if run_deep_checks else False,
        "add_user": add_user if run_deep_checks else None,
        "on_status_ready": on_status_ready if run_deep_checks else None,
        "on_discovered_url": on_discovered_url if run_deep_checks else None,
        "on_credential_finding": on_credential_finding if run_deep_checks else None,
    }
    if run_deep_checks:
        parameters = inspect.signature(_audit_proxmox_host).parameters
        accepts_keywords = any(parameter.kind is inspect.Parameter.VAR_KEYWORD for parameter in parameters.values())
        for key, value in (
            ("_global_config_node_selected", _global_config_node_selected),
            ("_global_config_vm_selected", _global_config_vm_selected),
        ):
            if key in parameters or accepts_keywords:
                audit_kwargs[key] = value
    if run_deep_checks and grant_role:
        audit_kwargs.update(
            {
                "grant_role": grant_role,
                "grant_path": grant_path,
                "grant_propagate": grant_propagate,
            }
        )
    try:
        record = _audit_proxmox_host(
            host,
            port,
            timeout,
            retries,
            pve_api_token,
            use_https,
            insecure,
            proxy,
            **audit_kwargs,
        )
    except TypeError as exc:
        if not is_signature_compat_typeerror(exc, expected_keywords={"username", "password", "defcreds"}):
            raise
        audit_kwargs.pop("username", None)
        audit_kwargs.pop("password", None)
        audit_kwargs.pop("defcreds", None)
        record = _audit_proxmox_host(
            host,
            port,
            timeout,
            retries,
            pve_api_token,
            use_https,
            insecure,
            proxy,
            **audit_kwargs,
        )

    return _attach_proxmox_stage_telemetry(
        record,
        host=host,
        port=port,
        retries=retries,
        run_deep_checks=run_deep_checks,
        debug=debug,
        debug_emit=debug_emit,
        started=started,
    )


def _merge_stage2_record(detect_record: dict[str, Any], deep_record: dict[str, Any]) -> dict[str, Any]:
    return merge_stage_records(detect_record, deep_record)


# Typed runner boundary -----------------------------------------------------
host_stage = _call_audit_proxmox_host_with_stage_debug


_ASYNC_DETECT_STEPS: dict[Any, Any] = {
    _proxmox_request: _detect_proxmox_request_steps,
    _proxmox_request_once: _detect_proxmox_request_once_steps,
}
