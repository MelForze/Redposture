"""Docker Registry v2 and Harbor audit stage."""

from __future__ import annotations

import base64
import json
import math
import os
import re
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import xml.etree.ElementTree as ET
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from dataclasses import field as dc_field
from datetime import datetime
from typing import Any

from ...clients.http_api import (
    HttpApiClient,
    HttpClientConfig,
    build_http_target_url,
    format_http_authority,
    http_response_origin,
    http_response_requires_https,
    http_scheme_candidates,
    infer_http_base_path,
    resolve_http_scheme,
)
from ...clients.http_session import HttpSessionPool
from ...console import Console
from ...detection_io import DetectCall, DetectDelay, HttpRead, run_sync
from ...html_fingerprint import markup_evidence
from ...rendering import CountColorRule, format_count_value, render_colored_marker_line, render_tagged_detail_line
from ...utils import (
    is_signature_compat_typeerror,
    utc_now_iso,
)

_REGISTRY_MANIFEST_ACCEPT = ",".join(
    (
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.index.v1+json",
    )
)
_REGISTRY_DOWNLOAD_LIMIT_BYTES = 100 * 1024 * 1024
_REGISTRY_MAX_INSPECT_IMAGES = 100
_REGISTRY_MAX_HISTORY_LINES = 20
_CONNECTION_TIMEOUT_PREFIX = "connection timeout"
_CONNECTION_REFUSED_PREFIX = "connection refused"
_SUSPICIOUS_TEXT_RE = re.compile(
    r"(?i)(password|passwd|secret|token|api[_-]?key|access[_-]?key|aws[_-]?secret|private[_-]?key)"
)
_STAGE_DETECT_PROTOCOL = "detect_protocol"
_STAGE_AUTH_INFERENCE = "auth_inference_credentials"
_STAGE_ACCESS_CAPABILITIES = "access_capabilities"
_STAGE_DATA = "data"
_THREAD_LOCAL_DEBUG_EMIT = threading.local()
_RegistryProbe = tuple[int, bytes, dict[str, str], str | None]
_RegistryCredentialKey = tuple[str | None, str | None, str | None, str]
_RegistryBearerKey = tuple[str, str, str, str, str, str, int, str]
_REGISTRY_TOKEN_CACHE_ENTRIES = 256


@dataclass
class RegistryLifecycleState:
    anonymous_probe: _RegistryProbe | None = None
    anonymous_nexus: tuple[dict[str, Any] | None, str | None] | None = None
    anonymous_nexus_repositories: list[dict[str, Any]] | None = None
    anonymous_nexus_repository_error: str | None = None
    credential_probes: dict[_RegistryCredentialKey, _RegistryProbe] = dc_field(default_factory=dict)
    credential_nexus: dict[_RegistryCredentialKey, tuple[dict[str, Any] | None, str | None]] = dc_field(
        default_factory=dict
    )
    bearer_tokens: dict[_RegistryBearerKey, tuple[str, float]] = dc_field(default_factory=dict)
    bearer_lock: Any = dc_field(default_factory=threading.Lock, repr=False)
    http: HttpSessionPool | None = None
    scheme: str | None = None
    host: str | None = None
    port: int | None = None
    base_path: str = ""
    origin_resolved: bool = False
    download_client: HttpApiClient | None = None
    closed: bool = False

    def close(self) -> None:
        self.closed = True
        with self.bearer_lock:
            self.bearer_tokens.clear()
        self.download_client = None
        if getattr(_THREAD_LOCAL_HTTP, "state", None) is self:
            _THREAD_LOCAL_HTTP.state = None
        if self.http is not None:
            pool = self.http
            self.http = None
            pool.close()


_THREAD_LOCAL_HTTP = threading.local()
_DETECT_RESPONSE_CAP = 256 * 1024


def registry_lifecycle_state_factory(ctx: Any) -> RegistryLifecycleState:
    target_scheme = str(getattr(getattr(ctx, "target", None), "scheme", "") or "").lower()
    return RegistryLifecycleState(
        http=HttpSessionPool(
            timeout=float(getattr(ctx.args, "timeout", 1.0)),
            insecure=True,
            proxy=getattr(ctx.args, "_proxy_config", None),
        ),
        scheme=target_scheme if target_scheme in {"http", "https"} else None,
        host=str(getattr(ctx, "host", "") or "") or None,
        port=int(ctx.port) if getattr(ctx, "port", None) is not None else None,
        base_path=infer_http_base_path(
            str(getattr(getattr(ctx, "target", None), "path", "") or ""),
            ("/v2", "/service/rest", "/api/v2.0", "/jwt/auth"),
        ),
    )


def _activate_registry_transport(state: RegistryLifecycleState) -> None:
    if state.closed:
        raise ValueError("cannot activate a closed Registry lifecycle")
    _THREAD_LOCAL_HTTP.state = state


def _current_registry_transport() -> RegistryLifecycleState | None:
    state = getattr(_THREAD_LOCAL_HTTP, "state", None)
    return state if isinstance(state, RegistryLifecycleState) and not state.closed else None


def _registry_inventory_issue(evidence: dict[str, Any], field: str, rows: object, error: str | None) -> None:
    """Keep incomplete reads separate from a successful empty catalogue."""
    if error is not None or rows is None:
        evidence[field] = {
            "complete": False,
            "observed": len(rows) if isinstance(rows, list) else None,
            "error": error or f"{field}: catalogue response unavailable",
        }


def _registry_inventory_partial(record: Mapping[str, Any], field: str) -> bool:
    evidence = record.get("inventory_evidence")
    item = evidence.get(field) if isinstance(evidence, Mapping) else None
    return isinstance(item, Mapping) and item.get("complete") is False


def _registry_inventory_error(record: Mapping[str, Any], field: str) -> str | None:
    evidence = record.get("inventory_evidence")
    item = evidence.get(field) if isinstance(evidence, Mapping) else None
    return str(item.get("error") or "incomplete inventory") if isinstance(item, Mapping) else None


def _registry_inventory_count(rows: object, *, incomplete: bool = False) -> int | None:
    if isinstance(rows, list) and (rows or not incomplete):
        return len(rows)
    return None


def _clip(text: str, width: int = 72) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _retry_delay(attempt_index: int) -> float:
    return min(1.50, 0.20 * (2**attempt_index))


def _get_thread_debug_emitter() -> Callable[[str], None] | None:
    callback = getattr(_THREAD_LOCAL_DEBUG_EMIT, "callback", None)
    if callable(callback):
        return callback
    return None


def _friendly_error_text(value: str) -> str:
    from ...utils import friendly_error_text

    return friendly_error_text(value)


def _friendly_error_from_exception(exc: BaseException) -> str:
    from ...utils import friendly_error_from_exception

    return friendly_error_from_exception(exc)


def _is_connection_timeout_fail_record(record: dict[str, Any]) -> bool:
    if str(record.get("status") or "") != "fail":
        return False
    error_text = str(record.get("error") or "").strip().lower()
    return bool(error_text) and (
        error_text.startswith(_CONNECTION_TIMEOUT_PREFIX) or error_text.startswith(_CONNECTION_REFUSED_PREFIX)
    )


def _human_bytes(value: int | float | None) -> str:
    if value is None:
        return "-"
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(size)}B"
            return f"{size:.1f}{unit}"
        size /= 1024
    return f"{int(size)}B"


def _normalize_path(path: str) -> str:
    clean = str(path or "").strip()
    if not clean:
        return "/"
    if not clean.startswith("/"):
        clean = "/" + clean
    return clean


def _safe_slug(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value))
    slug = slug.strip("._-")
    return slug or "item"


def _quote_repo(repo: str) -> str:
    return urllib.parse.quote(repo, safe="/._-")


def _quote_ref(reference: str) -> str:
    return urllib.parse.quote(reference, safe=":@._-")


def _json_loads_bytes(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8", errors="replace"))


def _auth_headers(username: str | None, password: str | None, token: str | None) -> dict[str, str]:
    if token:
        return {"Authorization": f"Bearer {token}"}
    if username is not None and password is not None:
        encoded = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
        return {"Authorization": f"Basic {encoded}"}
    return {}


def _fetch_registry_bearer_token(
    challenge: str, timeout: float, *, request_headers: Mapping[str, str]
) -> tuple[str | None, str | None]:
    return run_sync(_fetch_registry_bearer_token_steps(challenge, timeout, request_headers=request_headers))


def _registry_token_cache_lifetime(payload: Mapping[str, Any]) -> float:
    """Use issuer lifetime metadata without interpreting an opaque token."""
    duration = payload.get("expires_in", 60)
    if isinstance(duration, bool) or not isinstance(duration, (int, float)):
        return 0.0
    try:
        remaining = float(duration)
    except OverflowError:
        return 0.0
    if not math.isfinite(remaining) or remaining <= 0:
        return 0.0
    if "issued_at" in payload:
        issued = payload["issued_at"]
        if not isinstance(issued, str):
            return 0.0
        try:
            parsed = datetime.fromisoformat(issued)
            if parsed.tzinfo is None:
                return 0.0
            remaining = min(remaining, parsed.timestamp() + remaining - time.time())
        except (ValueError, OverflowError, OSError):
            return 0.0
    return max(0.0, remaining)


def _discard_registry_bearer_token(token: str, request_headers: Mapping[str, str]) -> None:
    state = _current_registry_transport()
    if state is None:
        return
    authorization = next(
        (str(value) for key, value in request_headers.items() if str(key).lower() == "authorization"), ""
    )
    with state.bearer_lock:
        for key, cached in tuple(state.bearer_tokens.items()):
            if cached[0] == token and key[3] == authorization:
                state.bearer_tokens.pop(key, None)


def _fetch_registry_bearer_token_steps(challenge: str, timeout: float, *, request_headers: Mapping[str, str]) -> Any:
    scheme, params = _parse_www_authenticate(challenge)
    if scheme != "bearer":
        return None, "unsupported registry authentication challenge"
    realm = str(params.get("realm") or "").strip()
    if not realm:
        return None, "registry bearer challenge is missing realm"
    try:
        parsed = urllib.parse.urlsplit(realm)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return None, "registry bearer realm URL is invalid"
    except ValueError:
        return None, "registry bearer realm URL is invalid"

    service = str(params.get("service") or "").strip()
    scope = str(params.get("scope") or "").strip()
    authorization = next(
        (str(value) for key, value in request_headers.items() if str(key).lower() == "authorization"),
        "",
    )
    if authorization and not authorization.lower().startswith("basic "):
        # In particular, a rejected supplied Bearer must not become accepted
        # by silently replacing it with an anonymous issuer credential.
        return None, "registry bearer exchange cannot replace the supplied authorization"
    basic_authorization = authorization if authorization.lower().startswith("basic ") else ""
    state = _current_registry_transport()
    cache_key: _RegistryBearerKey = (
        realm,
        service,
        scope,
        basic_authorization,
        str(state.scheme or "") if state else "",
        str(state.host or "") if state else "",
        int(state.port or 0) if state else 0,
        state.base_path if state else "",
    )
    if state is not None:
        with state.bearer_lock:
            cached = state.bearer_tokens.get(cache_key)
            if cached is not None and cached[1] > time.monotonic():
                return cached[0], None
            state.bearer_tokens.pop(cache_key, None)

    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    if service and "service" not in query:
        query["service"] = [service]
    if scope and "scope" not in query:
        query["scope"] = [scope]
    token_url = urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path or "/", urllib.parse.urlencode(query, doseq=True), "")
    )
    token_headers = {"User-Agent": "RedPosture/1.0", "Accept": "application/json"}
    if basic_authorization:
        token_headers["Authorization"] = basic_authorization
    if isinstance(state, RegistryLifecycleState) and state.http is not None:
        response = yield HttpRead(
            state.http,
            "GET",
            token_url,
            {"headers": token_headers, "timeout": timeout, "response_size_cap": _DETECT_RESPONSE_CAP},
        )
    else:
        response = yield DetectCall(
            HttpApiClient(
                HttpClientConfig(
                    timeout=timeout, response_size_cap=_DETECT_RESPONSE_CAP, insecure=parsed.scheme == "https"
                )
            ).get,
            (token_url,),
            {"headers": token_headers, "timeout": timeout},
        )
    if response.error:
        return None, _friendly_error_text(response.error)
    if response.status != 200:
        return None, f"registry bearer realm returned status {response.status}"
    try:
        payload = response.json()
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None, "registry bearer realm returned invalid JSON"
    raw_token = payload.get("token") or payload.get("access_token") if isinstance(payload, dict) else None
    token = raw_token.strip() if isinstance(raw_token, str) else ""
    if not token:
        return None, "registry bearer realm did not return a token"
    lifetime = _registry_token_cache_lifetime(payload)
    if state is not None and lifetime > 0:
        with state.bearer_lock:
            if not state.closed:
                now = time.monotonic()
                for key, cached in tuple(state.bearer_tokens.items()):
                    if cached[1] <= now:
                        state.bearer_tokens.pop(key, None)
                if cache_key not in state.bearer_tokens and len(state.bearer_tokens) >= _REGISTRY_TOKEN_CACHE_ENTRIES:
                    state.bearer_tokens.pop(next(iter(state.bearer_tokens)))
                state.bearer_tokens[cache_key] = (token, now + lifetime)
    return token, None


def _http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    response_size_cap: int | None = None,
) -> tuple[int, bytes, dict[str, str], str | None]:
    return run_sync(
        _http_request_steps(
            host, port, method, path, timeout, headers=headers, body=body, response_size_cap=response_size_cap
        )
    )


def _http_request_steps(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    response_size_cap: int | None = None,
) -> Any:
    req_headers = {"User-Agent": "RedPosture/1.0"}
    if headers:
        req_headers.update(headers)
    state = _current_registry_transport()
    cap = _DETECT_RESPONSE_CAP if _normalize_path(path).partition("?")[0] == "/v2/" else 10 * 1024 * 1024
    if response_size_cap is not None:
        cap = max(1, int(response_size_cap))
    if isinstance(state, RegistryLifecycleState) and state.http is not None:
        request_host = state.host or str(host)
        request_port = state.port or int(port)
        schemes = (
            (str(state.scheme or ("https" if request_port in {443, 5001} else "http")),)
            if method.upper() not in {"GET", "HEAD"}
            else http_scheme_candidates(state.scheme, request_port, tls_ports=frozenset({443, 5001}))
        )
        response = None
        for scheme in schemes:
            parsed_endpoint = urllib.parse.urlsplit(_normalize_path(path))
            endpoint_path = parsed_endpoint.path or "/"
            request_path = state.base_path + endpoint_path if state.base_path else endpoint_path
            url = urllib.parse.urlunsplit(
                (
                    str(scheme),
                    format_http_authority(request_host, request_port),
                    request_path,
                    parsed_endpoint.query,
                    "",
                )
            )
            response = yield HttpRead(
                state.http,
                method,
                url,
                {"headers": req_headers, "body": body, "timeout": timeout, "response_size_cap": cap},
            )
            if response.error is None and not (
                scheme == "http"
                and http_response_requires_https(
                    response.status, getattr(response, "body", getattr(response, "text", ""))
                )
            ):
                state.scheme, state.host, state.port = http_response_origin(
                    response,
                    fallback_scheme=str(scheme),
                    fallback_host=request_host,
                    fallback_port=request_port,
                )
                final_path = urllib.parse.urlsplit(str(response.final_url or "")).path
                if response.redirected and final_path.endswith(endpoint_path):
                    state.base_path = final_path[: -len(endpoint_path)].rstrip("/")
                state.origin_resolved = True
                break
        assert response is not None
    else:
        scheme = yield DetectCall(resolve_http_scheme, (host, port, timeout), {"probe_path": "/v2/"})
        url = build_http_target_url(host, port, _normalize_path(path), default_scheme=scheme)
        response = yield DetectCall(
            HttpApiClient(HttpClientConfig(timeout=timeout, response_size_cap=cap, insecure=True)).request,
            (method, url),
            {"headers": req_headers, "body": body, "timeout": timeout},
        )
    if response.error:
        return 0, b"", {}, _friendly_error_text(response.error)
    response_headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
    if int(response.status) == 401:
        challenge = response_headers.get("www-authenticate", "")
        challenge_scheme, _challenge_params = _parse_www_authenticate(challenge)
        if challenge_scheme == "bearer":
            bearer_token, bearer_error = yield DetectCall(
                _fetch_registry_bearer_token, (challenge, timeout), {"request_headers": req_headers}
            )
            if bearer_token:
                retry_headers = dict(req_headers)
                retry_headers["Authorization"] = f"Bearer {bearer_token}"
                retry_response = (
                    (
                        yield HttpRead(
                            state.http,
                            method,
                            url,
                            {"headers": retry_headers, "body": body, "timeout": timeout, "response_size_cap": cap},
                        )
                    )
                    if isinstance(state, RegistryLifecycleState) and state.http is not None
                    else (
                        yield DetectCall(
                            HttpApiClient(
                                HttpClientConfig(timeout=timeout, response_size_cap=cap, insecure=True)
                            ).request,
                            (method, url),
                            {"headers": retry_headers, "body": body, "timeout": timeout},
                        )
                    )
                )
                if retry_response.error:
                    return 0, b"", {}, _friendly_error_text(retry_response.error)
                if retry_response.status == 401:
                    _discard_registry_bearer_token(bearer_token, req_headers)
                retry_response_headers = {str(key).lower(): str(value) for key, value in retry_response.headers.items()}
                if getattr(retry_response, "truncated", False):
                    retry_response_headers["x-redposture-truncated"] = "true"
                retry_response_headers["x-redposture-bearer-exchanged"] = "true"
                retry_response_headers.setdefault("www-authenticate", challenge)
                return int(retry_response.status), retry_response.body, retry_response_headers, None
            if bearer_error:
                response_headers["x-redposture-bearer-error"] = bearer_error
    if getattr(response, "truncated", False):
        response_headers["x-redposture-truncated"] = "true"
    return int(response.status), response.body, response_headers, None


def _http_request_url(
    url: str,
    method: str,
    timeout: float,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, bytes, dict[str, str], str | None]:
    req_headers = {"User-Agent": "RedPosture/1.0"}
    if headers:
        req_headers.update(headers)
    state = _current_registry_transport()
    response = (
        state.http.request(
            method,
            url,
            headers=req_headers,
            body=body,
            timeout=timeout,
            response_size_cap=10 * 1024 * 1024,
        )
        if isinstance(state, RegistryLifecycleState) and state.http is not None
        else HttpApiClient(HttpClientConfig(timeout=timeout, response_size_cap=10 * 1024 * 1024)).request(
            method,
            url,
            headers=req_headers,
            body=body,
            timeout=timeout,
        )
    )
    if response.error:
        return 0, b"", {}, _friendly_error_text(response.error)
    return int(response.status), response.body, {str(k).lower(): str(v) for k, v in response.headers.items()}, None


def _registry_transfer_url(host: str, port: int, path: str, timeout: float, *, resolve: bool = True) -> str:
    state = _current_registry_transport()
    endpoint = urllib.parse.urlsplit(_normalize_path(path))
    if isinstance(state, RegistryLifecycleState):
        request_port = state.port or port
        scheme = state.scheme or ("https" if request_port in {443, 5001} else "http")
        return urllib.parse.urlunsplit(
            (
                scheme,
                format_http_authority(state.host or host, request_port),
                state.base_path + (endpoint.path or "/"),
                endpoint.query,
                "",
            )
        )
    scheme = (
        resolve_http_scheme(host, port, timeout, probe_path="/v2/")
        if resolve
        else ("https" if port in {443, 5001} else "http")
    )
    return build_http_target_url(host, port, _normalize_path(path), default_scheme=scheme)


def _http_download(
    host: str,
    port: int,
    path: str,
    timeout: float,
    out_path: str,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, int, str | None]:
    state = _current_registry_transport()
    url = _registry_transfer_url(host, port, path, timeout)
    scheme = urllib.parse.urlsplit(url).scheme
    req_headers = {"User-Agent": "RedPosture/1.0"}
    if headers:
        req_headers.update(headers)
    if isinstance(state, RegistryLifecycleState):
        if state.download_client is None:
            state.download_client = HttpApiClient(
                HttpClientConfig(
                    timeout=timeout,
                    insecure=bool(getattr(state.http, "insecure", scheme == "https")),
                    proxy=getattr(state.http, "proxy", None),
                    ca_file=getattr(state.http, "ca_file", None),
                    client_cert=getattr(state.http, "client_cert", None),
                    client_key=getattr(state.http, "client_key", None),
                )
            )
        client = state.download_client
    else:
        client = HttpApiClient(HttpClientConfig(timeout=timeout, insecure=scheme == "https"))
    try:
        descriptor, temporary_path = tempfile.mkstemp(
            prefix=".redposture-download-", dir=os.path.dirname(out_path) or "."
        )
        os.close(descriptor)
    except OSError as exc:
        return 0, 0, _friendly_error_text(str(exc))
    try:
        response_headers: dict[str, str] = {}
        status, size, error = client.download_to_file(
            url, temporary_path, headers=req_headers, response_headers=response_headers, timeout=timeout
        )
        if status == 401 and not error:
            challenge = next(
                (value for key, value in response_headers.items() if key.lower() == "www-authenticate"), ""
            )
            challenge_scheme, _challenge_params = _parse_www_authenticate(challenge)
            if challenge_scheme == "bearer":
                token, token_error = _fetch_registry_bearer_token(challenge, timeout, request_headers=req_headers)
                if token_error:
                    return status, 0, token_error
                if token:
                    retry_headers = {**req_headers, "Authorization": f"Bearer {token}"}
                    status, size, error = client.download_to_file(
                        url, temporary_path, headers=retry_headers, timeout=timeout
                    )
                    if status == 401 and not error:
                        _discard_registry_bearer_token(token, req_headers)
        if error:
            return status, size, _friendly_error_text(error)
        if status == 200:
            os.replace(temporary_path, out_path)
        return status, size, None
    except OSError as exc:
        return 0, 0, _friendly_error_text(str(exc))
    finally:
        try:
            os.unlink(temporary_path)
        except OSError:
            # Cleanup errors must not hide the download result.
            pass


def _parse_link_next(link_header: str | None) -> str | None:
    raw = (link_header or "").strip()
    if not raw:
        return None
    match = re.search(r"<([^>]+)>;\s*rel=\"?next\"?", raw, flags=re.IGNORECASE)
    if not match:
        return None
    target = match.group(1).strip()
    parsed = urllib.parse.urlsplit(target)
    if parsed.scheme or parsed.netloc:
        return urllib.parse.urlunsplit(("", "", parsed.path, parsed.query, ""))
    return target


def _fetch_registry_catalog(
    host: str, port: int, timeout: float, *, headers: dict[str, str]
) -> tuple[list[str] | None, str | None]:
    return run_sync(_fetch_registry_catalog_steps(host, port, timeout, headers=headers))


def _fetch_registry_catalog_steps(host: str, port: int, timeout: float, *, headers: dict[str, str]) -> Any:
    repositories: list[str] = []
    seen: set[str] = set()
    next_path = "/v2/_catalog?n=1000"
    pages = 0
    visited_paths: set[str] = set()

    while next_path:
        if next_path in visited_paths:
            repositories.sort()
            return repositories, "partial: registry catalog pagination loop detected"
        visited_paths.add(next_path)
        pages += 1
        if pages > 30:
            repositories.sort()
            return repositories, "partial: registry catalog pagination limit exceeded"
        status, body, resp_headers, error = yield DetectCall(
            _http_request, (host, port, "GET", next_path, timeout), {"headers": headers}
        )
        if error:
            return (repositories if repositories else None), f"partial: {error}" if repositories else error
        if status in (401, 403):
            error_text = "authentication required"
            return (repositories if repositories else None), f"partial: {error_text}" if repositories else error_text
        if status != 200:
            error_text = f"{next_path} returned status {status}"
            return (repositories if repositories else None), f"partial: {error_text}" if repositories else error_text

        try:
            payload = _json_loads_bytes(body)
        except json.JSONDecodeError:
            error_text = f"{next_path} returned invalid JSON"
            return (repositories if repositories else None), f"partial: {error_text}" if repositories else error_text
        items = payload.get("repositories") if isinstance(payload, dict) else None
        if not isinstance(items, list) or any(not isinstance(item, str) or not item.strip() for item in items):
            message = f"{next_path} returned invalid repositories list"
            return (repositories if repositories else None), f"partial: {message}" if repositories else message
        if isinstance(items, list):
            for item in items:
                repo = str(item or "").strip()
                if not repo or repo in seen:
                    continue
                seen.add(repo)
                repositories.append(repo)
        next_path = _parse_link_next(resp_headers.get("link")) or ""

    repositories.sort()
    return repositories, None


def _fetch_repository_tags(
    host: str,
    port: int,
    repository: str,
    timeout: float,
    *,
    headers: dict[str, str],
) -> tuple[list[str] | None, str | None]:
    next_path = f"/v2/{_quote_repo(repository)}/tags/list?n=1000"
    tags: set[str] = set()
    visited_paths: set[str] = set()
    for _page in range(30):
        if next_path in visited_paths:
            return sorted(tags), "partial: registry tag pagination loop detected"
        visited_paths.add(next_path)
        status, body, response_headers, error = _http_request(host, port, "GET", next_path, timeout, headers=headers)
        if error:
            return (sorted(tags) if tags else None), f"partial: {error}" if tags else error
        if status in (401, 403):
            error_text = "authentication required"
            return (sorted(tags) if tags else None), f"partial: {error_text}" if tags else error_text
        if status == 404:
            return sorted(tags), None
        if status != 200:
            error_text = f"{next_path} returned status {status}"
            return (sorted(tags) if tags else None), f"partial: {error_text}" if tags else error_text
        try:
            payload = _json_loads_bytes(body)
        except json.JSONDecodeError:
            error_text = f"{next_path} returned invalid JSON"
            return (sorted(tags) if tags else None), f"partial: {error_text}" if tags else error_text

        tags_raw = payload.get("tags") if isinstance(payload, dict) else None
        if (
            not isinstance(payload, dict)
            or "tags" not in payload
            or (
                tags_raw is not None
                and (
                    not isinstance(tags_raw, list)
                    or any(not isinstance(item, str) or not item.strip() for item in tags_raw)
                )
            )
        ):
            message = f"{next_path} returned invalid tags list"
            return (sorted(tags) if tags else None), f"partial: {message}" if tags else message
        if isinstance(tags_raw, list):
            tags.update(str(item or "").strip() for item in tags_raw if str(item or "").strip())
        parsed_next = _parse_link_next(response_headers.get("link"))
        if not parsed_next:
            return sorted(tags), None
        next_path = parsed_next
    return sorted(tags), "partial: registry tag pagination limit exceeded"


def _split_image_reference(value: str) -> tuple[str, str]:
    raw = str(value or "").strip()
    if not raw:
        return "", ""
    if "@" in raw:
        repo, digest = raw.rsplit("@", 1)
        return repo.strip(), digest.strip()

    slash_pos = raw.rfind("/")
    colon_pos = raw.rfind(":")
    if colon_pos > slash_pos:
        return raw[:colon_pos].strip(), raw[colon_pos + 1 :].strip()
    return raw, "latest"


def _display_image(repository: str, reference: str) -> str:
    if reference.startswith("sha256:"):
        return f"{repository}@{reference}"
    return f"{repository}:{reference}"


def _pick_latest_tag(tags: list[str]) -> str | None:
    clean = [str(item).strip() for item in tags if str(item).strip()]
    if not clean:
        return None
    if "latest" in clean:
        return "latest"
    return sorted(set(clean))[-1]


def _build_gitlab_repository_summaries(
    repositories: list[str],
    repo_tags: dict[str, list[str]],
    last_pushed_by_repo: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    last_pushed_map = last_pushed_by_repo or {}
    summaries: list[dict[str, Any]] = []
    for repo in sorted(set(repositories)):
        tags = sorted(set(repo_tags.get(repo) or []))
        summaries.append(
            {
                "repository": repo,
                "tags": tags,
                "tags_count": len(tags),
                "latest_tag": _pick_latest_tag(tags),
                # Best-effort from image config.created when available.
                "last_pushed": last_pushed_map.get(repo),
            }
        )
    return summaries


def _fetch_manifest_payload(
    host: str,
    port: int,
    repository: str,
    reference: str,
    timeout: float,
    *,
    headers: dict[str, str],
    depth: int = 0,
    api_prefix: str = "",
) -> tuple[dict[str, Any] | None, str | None]:
    if depth > 4:
        return None, "manifest recursion depth exceeded"

    req_headers = dict(headers)
    req_headers["Accept"] = _REGISTRY_MANIFEST_ACCEPT
    path = f"{api_prefix}/v2/{_quote_repo(repository)}/manifests/{_quote_ref(reference)}"
    status, body, resp_headers, error = _http_request(host, port, "GET", path, timeout, headers=req_headers)
    if error:
        return None, error
    if status in (401, 403):
        return None, "authentication required"
    if status == 404:
        return None, "image/tag not found"
    if status != 200:
        return None, f"{path} returned status {status}"

    try:
        manifest_payload = _json_loads_bytes(body)
    except json.JSONDecodeError:
        return None, "manifest is not valid JSON"
    if not isinstance(manifest_payload, dict):
        return None, "manifest payload is invalid"

    manifests_raw = manifest_payload.get("manifests")
    if isinstance(manifests_raw, list) and manifests_raw:
        chosen_digest: str | None = None
        for item in manifests_raw:
            if not isinstance(item, dict):
                continue
            digest = str(item.get("digest") or "").strip()
            if not digest:
                continue
            platform = item.get("platform")
            if isinstance(platform, dict):
                os_name = str(platform.get("os") or "").lower()
                arch = str(platform.get("architecture") or "").lower()
                if os_name == "linux" and arch in {"amd64", "x86_64"}:
                    chosen_digest = digest
                    break
            if chosen_digest is None:
                chosen_digest = digest
        if chosen_digest:
            return _fetch_manifest_payload(
                host,
                port,
                repository,
                chosen_digest,
                timeout,
                headers=headers,
                depth=depth + 1,
                api_prefix=api_prefix,
            )

    return (
        {
            "manifest": manifest_payload,
            "manifest_raw": body.decode("utf-8", errors="replace"),
            "content_type": resp_headers.get("content-type"),
            "resolved_reference": reference,
        },
        None,
    )


def _fetch_blob_json(
    host: str,
    port: int,
    repository: str,
    digest: str,
    timeout: float,
    *,
    headers: dict[str, str],
    api_prefix: str = "",
) -> tuple[dict[str, Any] | None, str | None]:
    path = f"{api_prefix}/v2/{_quote_repo(repository)}/blobs/{_quote_ref(digest)}"
    status, body, _resp_headers, error = _http_request(host, port, "GET", path, timeout, headers=headers)
    if error:
        return None, error
    if status in (401, 403):
        return None, "authentication required"
    if status != 200:
        return None, f"{path} returned status {status}"
    try:
        payload = _json_loads_bytes(body)
    except json.JSONDecodeError:
        return None, "blob JSON payload is invalid"
    if not isinstance(payload, dict):
        return None, "blob payload is invalid"
    return payload, None


def _extract_image_metadata(repository: str, reference: str, manifest_data: dict[str, Any]) -> dict[str, Any]:
    manifest = manifest_data.get("manifest")
    if not isinstance(manifest, dict):
        return {
            "image": _display_image(repository, reference),
            "error": "manifest payload is invalid",
        }

    config_descriptor = manifest.get("config")
    layers_raw = manifest.get("layers")
    config_digest: str | None = None
    config_size = 0
    if isinstance(config_descriptor, dict):
        digest = str(config_descriptor.get("digest") or "").strip()
        if digest:
            config_digest = digest
        size_raw = config_descriptor.get("size")
        if isinstance(size_raw, int) and size_raw >= 0:
            config_size = size_raw

    layers: list[dict[str, Any]] = []
    total_layer_size = 0
    if isinstance(layers_raw, list):
        for item in layers_raw:
            if not isinstance(item, dict):
                continue
            digest = str(item.get("digest") or "").strip()
            media_type = str(item.get("mediaType") or "").strip()
            size_raw = item.get("size")
            size = int(size_raw) if isinstance(size_raw, int) and size_raw >= 0 else 0
            if digest:
                layers.append({"digest": digest, "media_type": media_type, "size": size})
                total_layer_size += size

    return {
        "image": _display_image(repository, reference),
        "repository": repository,
        "reference": reference,
        "resolved_reference": str(manifest_data.get("resolved_reference") or reference),
        "manifest_raw": str(manifest_data.get("manifest_raw") or ""),
        "content_type": str(manifest_data.get("content_type") or ""),
        "config_digest": config_digest,
        "config_size": config_size,
        "layers": layers,
        "layer_count": len(layers),
        "total_size": total_layer_size + config_size,
    }


def _inspect_image(
    host: str,
    port: int,
    repository: str,
    reference: str,
    timeout: float,
    *,
    headers: dict[str, str],
    api_prefix: str = "",
    display_repository: str | None = None,
) -> dict[str, Any]:
    manifest_payload, manifest_error = _fetch_manifest_payload(
        host, port, repository, reference, timeout, headers=headers, api_prefix=api_prefix
    )
    if manifest_error:
        return {
            "image": _display_image(display_repository or repository, reference),
            "repository": display_repository or repository,
            "reference": reference,
            "error": manifest_error,
        }

    metadata = _extract_image_metadata(repository, reference, manifest_payload or {})
    if display_repository:
        metadata["image"] = _display_image(display_repository, reference)
        metadata["repository"] = display_repository
    config_digest = metadata.get("config_digest")
    env_values: list[str] = []
    exposed_ports: list[str] = []
    label_items: list[str] = []
    cmd_items: list[str] = []
    history_items: list[str] = []
    config_blob: dict[str, Any] | None = None
    config_error: str | None = None
    suspicious: list[str] = []
    config_created: str | None = None

    if isinstance(config_digest, str) and config_digest:
        config_blob, config_error = _fetch_blob_json(
            host, port, repository, config_digest, timeout, headers=headers, api_prefix=api_prefix
        )
        if config_blob is not None:
            config_created_raw = config_blob.get("created")
            if isinstance(config_created_raw, str) and config_created_raw.strip():
                config_created = config_created_raw.strip()
            config_section = config_blob.get("config")
            if isinstance(config_section, dict):
                env_raw = config_section.get("Env")
                if isinstance(env_raw, list):
                    env_values = [str(item) for item in env_raw if str(item).strip()]
                cmd_raw = config_section.get("Cmd")
                if isinstance(cmd_raw, list):
                    cmd_items = [str(item) for item in cmd_raw if str(item).strip()]
                labels_raw = config_section.get("Labels")
                if isinstance(labels_raw, dict):
                    label_items = [f"{key}={value}" for key, value in labels_raw.items()]
                exposed_raw = config_section.get("ExposedPorts")
                if isinstance(exposed_raw, dict):
                    exposed_ports = sorted(str(key) for key in exposed_raw.keys())

            history_raw = config_blob.get("history")
            if isinstance(history_raw, list):
                for item in history_raw[:_REGISTRY_MAX_HISTORY_LINES]:
                    if not isinstance(item, dict):
                        continue
                    created_by = str(item.get("created_by") or "").strip()
                    comment = str(item.get("comment") or "").strip()
                    line = created_by
                    if comment:
                        line = f"{line} | comment={comment}" if line else f"comment={comment}"
                    if line:
                        history_items.append(line)

            for item in env_values + label_items + cmd_items + history_items:
                if _SUSPICIOUS_TEXT_RE.search(item):
                    suspicious.append(item)

    metadata["config_fetch_error"] = config_error
    metadata["created"] = config_created
    metadata["env"] = env_values
    metadata["cmd"] = cmd_items
    metadata["exposed_ports"] = exposed_ports
    metadata["labels"] = sorted(label_items)
    metadata["history"] = history_items
    metadata["suspicious"] = suspicious
    metadata["config_blob"] = config_blob
    return metadata


def _inspect_nexus_rest_image(
    host: str,
    port: int,
    repository: str,
    reference: str,
    timeout: float,
    *,
    headers: dict[str, str],
) -> dict[str, Any]:
    """Read a Docker component through Nexus's REST repository proxy.

    Nexus REST and Docker connector ports expose the same manifest/blob API at
    different paths.  The first segment is a Nexus *storage* repository, not
    part of the OCI image name.
    """
    storage, separator, image_repository = repository.partition("/")
    if (
        not separator
        or not storage
        or not image_repository
        or storage in {".", ".."}
        or any(part in {"", ".", ".."} for part in image_repository.split("/"))
    ):
        return {
            "image": _display_image(repository, reference),
            "repository": repository,
            "reference": reference,
            "error": "Nexus image must be <storage>/<image>:<tag>",
        }
    return _inspect_image(
        host,
        port,
        image_repository,
        reference,
        timeout,
        headers=headers,
        api_prefix=f"/repository/{urllib.parse.quote(storage, safe='')}",
        display_repository=repository,
    )


def _should_download_large(total_size: int, image_name: str, console: Console) -> bool:
    if total_size <= _REGISTRY_DOWNLOAD_LIMIT_BYTES:
        return True

    size_text = _human_bytes(total_size)
    limit_text = _human_bytes(_REGISTRY_DOWNLOAD_LIMIT_BYTES)
    prompt = f"image {image_name} size={size_text} exceeds {limit_text}. Continue download? [y/N]: "
    if not sys.stdin.isatty():
        console.warn(
            f"download skipped for {image_name}: size={size_text} exceeds {limit_text} (non-interactive shell)"
        )
        return False

    try:
        answer = input(prompt).strip().lower()
    except EOFError:
        return False
    return answer in {"y", "yes"}


def _download_image(
    host: str,
    port: int,
    timeout: float,
    *,
    headers: dict[str, str],
    inspect_data: dict[str, Any],
    download_dir: str,
    console: Console,
) -> dict[str, Any]:
    image_name = str(inspect_data.get("image") or "-")
    repository = str(inspect_data.get("repository") or "").strip()
    if not repository:
        return {"status": "fail", "error": "missing repository for download"}

    total_size = int(inspect_data.get("total_size") or 0)
    if not _should_download_large(total_size, image_name, console):
        return {"status": "skipped", "size": total_size, "error": "download not confirmed"}

    from ...download_paths import identity_component, unique_directory

    endpoint = _registry_transfer_url(host, port, "/", timeout, resolve=False)
    target_dir = unique_directory(
        os.path.join(download_dir, identity_component(endpoint), identity_component(image_name))
    )

    manifest_raw = str(inspect_data.get("manifest_raw") or "")
    if manifest_raw:
        with open(os.path.join(target_dir, "manifest.json"), "w", encoding="utf-8") as fh:
            fh.write(manifest_raw)

    config_blob = inspect_data.get("config_blob")
    if isinstance(config_blob, dict):
        with open(os.path.join(target_dir, "config.json"), "w", encoding="utf-8") as fh:
            json.dump(config_blob, fh, ensure_ascii=False, indent=2)
            fh.write("\n")

    downloaded_bytes = 0
    config_digest = str(inspect_data.get("config_digest") or "").strip()
    if config_digest:
        config_name = _safe_slug(config_digest) + ".blob"
        config_path = os.path.join(target_dir, config_name)
        status, size, error = _http_download(
            host,
            port,
            f"/v2/{_quote_repo(repository)}/blobs/{_quote_ref(config_digest)}",
            timeout,
            config_path,
            headers=headers,
        )
        if error:
            return {"status": "fail", "size": downloaded_bytes, "error": error}
        if status != 200:
            return {"status": "fail", "size": downloaded_bytes, "error": f"config blob returned status {status}"}
        downloaded_bytes += size

    layers = inspect_data.get("layers")
    if isinstance(layers, list):
        for layer in layers:
            if not isinstance(layer, dict):
                continue
            digest = str(layer.get("digest") or "").strip()
            if not digest:
                continue
            layer_name = _safe_slug(digest) + ".layer"
            layer_path = os.path.join(target_dir, layer_name)
            status, size, error = _http_download(
                host,
                port,
                f"/v2/{_quote_repo(repository)}/blobs/{_quote_ref(digest)}",
                timeout,
                layer_path,
                headers=headers,
            )
            if error:
                return {"status": "fail", "path": target_dir, "size": downloaded_bytes, "error": error}
            if status != 200:
                return {
                    "status": "fail",
                    "path": target_dir,
                    "size": downloaded_bytes,
                    "error": f"layer {digest} returned status {status}",
                }
            downloaded_bytes += size

    return {
        "status": "ok",
        "path": target_dir,
        "size": downloaded_bytes,
        "declared_size": total_size,
        "files": len(os.listdir(target_dir)),
    }


def _fetch_harbor_info(
    host: str, port: int, timeout: float, *, headers: dict[str, str]
) -> tuple[dict[str, Any] | None, str | None]:
    return run_sync(_fetch_harbor_info_steps(host, port, timeout, headers=headers))


def _fetch_harbor_info_steps(host: str, port: int, timeout: float, *, headers: dict[str, str]) -> Any:
    status, body, _resp_headers, error = yield DetectCall(
        _http_request, (host, port, "GET", "/api/v2.0/systeminfo", timeout), {"headers": headers}
    )
    legacy = status == 404 and not error
    if legacy:
        status, body, _resp_headers, error = yield DetectCall(
            _http_request, (host, port, "GET", "/api/systeminfo", timeout), {"headers": headers}
        )
    if error:
        return None, error
    if status in (401, 403):
        return None, "authentication required"
    if status == 404:
        return None, "not harbor"
    if status != 200:
        return None, f"/api/v2.0/systeminfo returned status {status}"
    try:
        payload = _json_loads_bytes(body)
    except json.JSONDecodeError:
        return None, "harbor systeminfo payload is invalid JSON"
    if not isinstance(payload, dict):
        return None, "harbor systeminfo payload is invalid"
    version = str(payload.get("harbor_version") or "")
    if not re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?", version):
        return None, "harbor systeminfo payload is invalid"
    if legacy and (
        not re.match(r"v?1\.", version)
        or not isinstance(payload.get("auth_mode"), str)
        or payload.get("auth_mode") not in {"db_auth", "ldap_auth", "oidc_auth"}
        or not isinstance(payload.get("registry_url"), str)
        or not payload["registry_url"].strip()
    ):
        return None, "not harbor"
    return payload, None


def _fetch_harbor_pages(
    host: str, port: int, base_path: str, timeout: float, *, headers: dict[str, str], page_size: int
) -> tuple[list[Any] | None, str | None]:
    return run_sync(_fetch_harbor_pages_steps(host, port, base_path, timeout, headers=headers, page_size=page_size))


def _fetch_harbor_pages_steps(
    host: str, port: int, base_path: str, timeout: float, *, headers: dict[str, str], page_size: int
) -> Any:
    items: list[Any] = []
    parsed_base = urllib.parse.urlsplit(base_path)
    existing_query = urllib.parse.parse_qsl(parsed_base.query, keep_blank_values=True)
    for page in range(1, 31):
        query = urllib.parse.urlencode([("page", str(page)), ("page_size", str(page_size)), *existing_query])
        path = urllib.parse.urlunsplit(("", "", parsed_base.path, query, ""))
        status, body, response_headers, error = yield DetectCall(
            _http_request, (host, port, "GET", path, timeout), {"headers": headers}
        )
        if error:
            return (items if items else None), f"partial: {error}" if items else error
        if status in {401, 403}:
            message = "authentication required"
            return (items if items else None), f"partial: {message}" if items else message
        if status != 200:
            message = f"{path} returned status {status}"
            return (items if items else None), f"partial: {message}" if items else message
        try:
            payload = _json_loads_bytes(body)
        except json.JSONDecodeError:
            message = f"{path} returned invalid JSON"
            return (items if items else None), f"partial: {message}" if items else message
        if not isinstance(payload, list):
            message = f"{path} payload is invalid"
            return (items if items else None), f"partial: {message}" if items else message
        items.extend(payload)
        total_raw = str(response_headers.get("x-total-count") or "").strip()
        total = int(total_raw) if total_raw.isdigit() else None
        if len(payload) < page_size or (total is not None and len(items) >= total):
            return items, None
    return items, "partial: harbor pagination limit exceeded"


def _fetch_harbor_projects(
    host: str, port: int, timeout: float, *, headers: dict[str, str], legacy: bool = False
) -> tuple[list[str] | None, str | None]:
    return run_sync(_fetch_harbor_projects_steps(host, port, timeout, headers=headers, legacy=legacy))


def _fetch_harbor_projects_steps(
    host: str, port: int, timeout: float, *, headers: dict[str, str], legacy: bool = False
) -> Any:
    payload, page_error = yield DetectCall(
        _fetch_harbor_pages,
        (host, port, "/api/projects" if legacy else "/api/v2.0/projects", timeout),
        {"headers": headers, "page_size": 100},
    )
    if payload is None:
        if page_error and "payload is invalid" in page_error:
            return None, "harbor projects payload is invalid"
        return None, page_error
    projects: list[str] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if name:
            projects.append(name)
    return sorted(set(projects)), page_error


def _fetch_harbor_repositories(
    host: str,
    port: int,
    project: str,
    timeout: float,
    *,
    headers: dict[str, str],
    legacy: bool = False,
) -> tuple[list[str] | None, str | None]:
    quoted_project = urllib.parse.quote(project, safe="")
    path = f"/api/v2.0/projects/{quoted_project}/repositories"
    if legacy:
        projects, error = _fetch_harbor_pages(
            host,
            port,
            "/api/projects?" + urllib.parse.urlencode({"name": project}),
            timeout,
            headers=headers,
            page_size=100,
        )
        if projects is None:
            return None, error
        identifiers = [
            item.get("project_id")
            for item in projects
            if isinstance(item, dict)
            and item.get("name") == project
            and type(item.get("project_id")) is int
            and item["project_id"] > 0
        ]
        if len(identifiers) != 1:
            return None, "harbor project identifier is unavailable"
        path = "/api/repositories?" + urllib.parse.urlencode({"project_id": identifiers[0]})
    payload, page_error = _fetch_harbor_pages(host, port, path, timeout, headers=headers, page_size=100)
    if payload is None:
        return None, page_error
    repositories: list[str] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if name:
            repositories.append(name)
    return sorted(set(repositories)), page_error


def _fetch_harbor_artifacts(
    host: str,
    port: int,
    project: str,
    repository: str,
    timeout: float,
    *,
    headers: dict[str, str],
    legacy: bool = False,
) -> tuple[list[str] | None, str | None]:
    quoted_project = urllib.parse.quote(project, safe="")
    relative = repository.removeprefix(project + "/")
    quoted_repo = urllib.parse.quote(urllib.parse.quote(relative, safe=""), safe="")
    path = f"/api/v2.0/projects/{quoted_project}/repositories/{quoted_repo}/artifacts?with_tag=true"
    if legacy:
        path = f"/api/repositories/{urllib.parse.quote(repository, safe='')}/tags"
    payload, page_error = _fetch_harbor_pages(host, port, path, timeout, headers=headers, page_size=20)
    if payload is None:
        return None, page_error

    artifacts: list[str] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        digest = str(item.get("digest") or "").strip()
        tags_raw = [{"name": item.get("name")}] if legacy else item.get("tags")
        tags: list[str] = []
        if isinstance(tags_raw, list):
            for tag_item in tags_raw:
                if isinstance(tag_item, dict):
                    tag_name = str(tag_item.get("name") or "").strip()
                    if tag_name:
                        tags.append(tag_name)
        if tags:
            for tag in tags:
                artifacts.append(f"{repository}:{tag}@{digest}")
        elif digest:
            artifacts.append(f"{repository}@{digest}")
    return sorted(set(artifacts)), page_error


def _parse_www_authenticate(header_value: str) -> tuple[str, dict[str, str]]:
    raw = str(header_value or "").strip()
    if not raw:
        return "", {}

    if " " not in raw:
        return raw.lower(), {}

    scheme, params_raw = raw.split(" ", 1)
    params: dict[str, str] = {}
    # A key cannot begin inside another key. Without this boundary, an
    # unmatched long token is rescanned at every character (quadratic time).
    for match in re.finditer(r'(?<![A-Za-z0-9_-])([A-Za-z][A-Za-z0-9_-]*)="([^"]*)"', params_raw):
        key = match.group(1).strip().lower()
        value = match.group(2).strip()
        if key:
            params[key] = value
    return scheme.strip().lower(), params


def _fetch_gitlab_info(
    host: str,
    port: int,
    www_authenticate: str,
    timeout: float,
    *,
    headers: dict[str, str],
    deep: bool,
) -> tuple[dict[str, Any] | None, str | None]:
    info = _gitlab_registry_challenge_info({"www-authenticate": www_authenticate})
    if info is None:
        # Fallback for flows where /v2/ returns 200 and omits WWW-Authenticate.
        probe_path = "/jwt/auth?service=container_registry&scope=registry:catalog:*"
        status, body, _probe_headers, error = _http_request(host, port, "GET", probe_path, timeout, headers=headers)
        if error:
            return None, error
        if status != 200:
            return None, "not gitlab"
        try:
            payload = _json_loads_bytes(body)
        except json.JSONDecodeError:
            return None, "not gitlab"
        if not isinstance(payload, dict):
            return None, "not gitlab"
        token = str(payload.get("token") or payload.get("access_token") or "").strip()
        if not token:
            return None, "not gitlab"
        fallback_info: dict[str, Any] = {
            "scheme": "bearer",
            "realm": f"http://{host}:{port}/jwt/auth",
            "service": "container_registry",
            "scope": "registry:catalog:*",
            "detected_by": "jwt_auth_probe",
        }
        if deep:
            fallback_info.update(
                {"token_probe_http_status": status, "token_probe_status": "ok", "token_received": True}
            )
            if "expires_in" in payload:
                fallback_info["token_expires_in"] = payload.get("expires_in")
            if "issued_at" in payload:
                fallback_info["token_issued_at"] = payload.get("issued_at")
            if "scope" in payload and payload.get("scope"):
                fallback_info["token_scope"] = payload.get("scope")
        return fallback_info, None

    realm = str(info.get("realm") or "")
    service = str(info.get("service") or "")
    scope = str(info.get("scope") or "")

    if not deep or not realm:
        return info, None

    parsed = urllib.parse.urlsplit(realm)
    if parsed.scheme not in {"http", "https"}:
        info["token_probe_status"] = "skipped"
        info["token_probe_error"] = "unsupported realm URL scheme"
        return info, None

    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    if service and "service" not in query:
        query["service"] = [service]
    if scope and "scope" not in query:
        query["scope"] = [scope]
    if "scope" not in query:
        query["scope"] = ["registry:catalog:*"]
    token_url = urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(query, doseq=True), parsed.fragment)
    )
    status, body, _headers, error = _http_request_url(token_url, "GET", timeout, headers=headers)
    if error:
        info["token_probe_status"] = "failed"
        info["token_probe_error"] = error
        return info, None

    info["token_probe_http_status"] = status
    if status in {401, 403}:
        info["token_probe_status"] = "authentication required"
        return info, None
    if status != 200:
        info["token_probe_status"] = "failed"
        info["token_probe_error"] = f"realm returned status {status}"
        return info, None

    try:
        payload = _json_loads_bytes(body)
    except json.JSONDecodeError:
        info["token_probe_status"] = "failed"
        info["token_probe_error"] = "realm returned invalid JSON"
        return info, None

    if isinstance(payload, dict):
        info["token_probe_status"] = "ok"
        token = str(payload.get("token") or payload.get("access_token") or "").strip()
        info["token_received"] = bool(token)
        if "expires_in" in payload:
            info["token_expires_in"] = payload.get("expires_in")
        if "issued_at" in payload:
            info["token_issued_at"] = payload.get("issued_at")
        if "scope" in payload and payload.get("scope"):
            info["token_scope"] = payload.get("scope")
        return info, None

    info["token_probe_status"] = "failed"
    info["token_probe_error"] = "realm JSON payload is invalid"
    return info, None


def _enrich_registry_gitlab_version(info: dict[str, Any], timeout: float, api_token: str | None) -> None:
    """Read the actual GitLab API release at its confirmed JWT issuer origin."""
    if not api_token:
        return
    parsed = urllib.parse.urlsplit(str(info.get("realm") or ""))
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.path.endswith("/jwt/auth"):
        return
    path = parsed.path.removesuffix("/jwt/auth") + "/api/v4/version"
    url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))
    status, body, _headers, error = _http_request_url(url, "GET", timeout, headers={"PRIVATE-TOKEN": api_token})
    if error or status != 200:
        return
    try:
        payload = _json_loads_bytes(body)
    except json.JSONDecodeError:
        return
    from ..gitlab.actions import _detect_version_payload

    version = _detect_version_payload(payload)
    if version is not None:
        info["version"] = version


def _nexus_release_version(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    match = re.fullmatch(r"(\d{1,6}\.\d{1,6}\.\d{1,6})(?:-\d{1,6})?", value.strip(), re.ASCII)
    return match.group(1) if match else None


def _nexus_status_info(response_headers: Mapping[str, str], payload: Mapping[str, Any]) -> dict[str, Any] | None:
    normalized_headers = {str(key).lower(): value for key, value in response_headers.items()}
    server = str(normalized_headers.get("server") or "").strip()
    server_match = re.fullmatch(
        r"(?:Sonatype\s+)?Nexus(?:\s+Repository(?:\s+Manager)?)?"
        r"(?:/(?P<version>[\w.+-]+))?(?:\s+\((?:OSS|PRO|Professional|Community)\))?",
        server,
        re.IGNORECASE | re.ASCII,
    )
    scheme, challenge = _parse_www_authenticate(str(normalized_headers.get("www-authenticate") or ""))
    realm = str(challenge.get("realm") or "").strip().lower()
    product_names = {
        "nexus repository",
        "nexus repository manager",
        "sonatype nexus repository",
        "sonatype nexus repository manager",
    }
    challenge_matches = scheme == "basic" and realm in product_names
    body_versions = [value for key in ("version", "release") if _nexus_release_version(value := payload.get(key))]
    body_matches = bool(body_versions) and any(
        isinstance(payload.get(key), str) and payload[key].strip().lower() in product_names
        for key in ("product", "productName", "applicationName")
    )
    if server_match is None and not challenge_matches and not body_matches:
        return None
    info = dict(payload)
    header_version = server_match.group("version") if server_match else None
    candidates = [value for value in (header_version, *body_versions) if _nexus_release_version(value)]
    releases = {_nexus_release_version(value) for value in candidates}
    if len(releases) == 1:
        info["version"] = releases.pop()
        info["raw_version"] = candidates[0]
        info["version_source"] = "server_header" if header_version in candidates else "status_body"
    else:
        # A missing, malformed or conflicting release is never guessed from a banner.
        info.pop("version", None)
        info.pop("release", None)
        if len(releases) > 1:
            info["version_error"] = "conflicting Nexus version evidence"
    return info


def _nexus_application_info(body: bytes) -> dict[str, Any] | None:
    """Corroborate the actual Rapture app, never a title or embedded example."""
    if len(body) > _DETECT_RESPONSE_CAP:
        return None
    # HTMLParser also recognizes tags inside a JSON string containing an
    # example page. Only inspect an HTML document, not a quoted/JSON carrier.
    if not body.lstrip().removeprefix(b"\xef\xbb\xbf").lstrip().startswith(b"<"):
        return None
    page = markup_evidence(body.decode("utf-8", errors="replace"))
    if page is None or re.fullmatch(r"(?:Sonatype\s+)?Nexus\s+Repository(?:\s+Manager)?", page.title, re.I) is None:
        return None
    assets: dict[str, list[str]] = {"css": [], "js": []}
    versions: list[str] = []
    for tag, attribute, kind, pattern in (
        (
            "link",
            "href",
            "css",
            r"(?:^|/)static/(?:rapture/resources/nexus-rapture(?:-prod)?|nexus-rapture-bundle)\.css$",
        ),
        ("script", "src", "js", r"(?:^|/)static/(?:rapture/nexus-rapture(?:-prod)?|nexus-rapture-bundle)\.js$"),
    ):
        for attrs in page.attributes.get(tag, ()):
            if tag == "link" and "stylesheet" not in attrs.get("rel", "").lower().split():
                continue
            try:
                url = urllib.parse.urlsplit(attrs.get(attribute, ""))
                if url.scheme not in {"", "http", "https"} or re.search(pattern, url.path, re.I) is None:
                    continue
                assets[kind].append(url.path)
                versions.extend(urllib.parse.parse_qs(url.query).get("_v", []))
            except ValueError:
                continue
    if not all(assets.values()):
        return None
    info: dict[str, Any] = {"detected_by": "application_markup"}
    releases = {_nexus_release_version(value) for value in versions}
    if versions and None not in releases and len(releases) == 1:
        info.update(version=releases.pop(), raw_version=versions[0], version_source="application_assets")
    elif len(releases) > 1:
        info["version_error"] = "conflicting Nexus version evidence"
    return info


def _fetch_nexus_info(
    host: str, port: int, timeout: float, *, headers: dict[str, str]
) -> tuple[dict[str, Any] | None, str | None]:
    return run_sync(_fetch_nexus_info_steps(host, port, timeout, headers=headers))


def _fetch_nexus_info_steps(host: str, port: int, timeout: float, *, headers: dict[str, str]) -> Any:
    status, body, resp_headers, error = yield DetectCall(
        _http_request, (host, port, "GET", "/service/rest/v1/status", timeout), {"headers": headers}
    )
    if error:
        return None, error
    if status == 404:
        # Nexus Repository 2 uses a different, read-only status API.  Keep
        # its fingerprint separate from the Nexus 3 REST response: a lone
        # version field (or generic 200) must not confirm another service.
        for legacy_path in ("/service/local/status", "/nexus/service/local/status"):
            legacy_status, legacy_body, _legacy_headers, legacy_error = yield DetectCall(
                _http_request, (host, port, "GET", legacy_path, timeout), {"headers": headers}
            )
            if legacy_error or legacy_status != 200:
                continue
            legacy_info = _nexus_2_status_info(legacy_body)
            if legacy_info is not None:
                return legacy_info, None
        return None, "not nexus"
    if status not in (200, 401, 403):
        return None, f"/service/rest/v1/status returned status {status}"
    payload: dict[str, Any] = {}
    if body.strip() and status == 200:
        try:
            decoded = _json_loads_bytes(body)
        except json.JSONDecodeError:
            return None, "nexus status payload is invalid JSON"
        if not isinstance(decoded, dict):
            return None, "nexus status payload is invalid"
        payload = decoded
    info = _nexus_status_info(resp_headers, payload)
    if info is None:
        return None, "not nexus"
    return info, "authentication required" if status in (401, 403) else None


def _nexus_2_status_info(body: bytes | str) -> dict[str, Any] | None:
    try:
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        if len(raw) > _DETECT_RESPONSE_CAP:
            return None
        if raw.lstrip().startswith(b"{"):
            decoded = json.loads(raw)
            data = decoded.get("data") if isinstance(decoded, dict) else None
            if not isinstance(data, dict):
                return None
            app_name = data.get("appName")
            version = data.get("version")
        else:
            root = ET.fromstring(raw)
            if root.tag != "status":
                return None
            data_node = root.find("data")
            if data_node is None:
                return None
            app_name = data_node.findtext("appName")
            version = data_node.findtext("version")
    except (UnicodeError, ValueError, ET.ParseError, TypeError):
        return None
    if not isinstance(app_name, str) or not re.fullmatch(
        r"Sonatype Nexus(?: (?:Professional|Open Source))?", app_name.strip()
    ):
        return None
    release = _nexus_release_version(version)
    if release is None or not release.startswith("2."):
        return None
    return {"product": "Sonatype Nexus Repository", "version": release, "major_version": 2}


def _fetch_nexus_repositories(
    host: str,
    port: int,
    timeout: float,
    *,
    headers: dict[str, str],
) -> tuple[list[str] | None, str | None]:
    status, body, _resp_headers, error = _http_request(
        host,
        port,
        "GET",
        "/service/rest/v1/repositories",
        timeout,
        headers=headers,
    )
    if error:
        return None, error
    if status in (401, 403):
        return None, "authentication required"
    if status == 404:
        return None, "not nexus"
    if status != 200:
        return None, f"/service/rest/v1/repositories returned status {status}"
    try:
        payload = _json_loads_bytes(body)
    except json.JSONDecodeError:
        return None, "nexus repositories payload is invalid JSON"
    if not isinstance(payload, list):
        return None, "nexus repositories payload is invalid"

    repositories: list[str] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        fmt = str(item.get("format") or "").strip()
        repo_type = str(item.get("type") or "").strip()
        url = str(item.get("url") or "").strip()
        if not name:
            continue
        extra: list[str] = []
        if fmt:
            extra.append(f"format={fmt}")
        if repo_type:
            extra.append(f"type={repo_type}")
        if url:
            extra.append(f"url={url}")
        if extra:
            repositories.append(f"{name} ({', '.join(extra)})")
        else:
            repositories.append(name)
    return sorted(set(repositories)), None


def _fetch_nexus_repository_records(
    host: str, port: int, timeout: float, *, headers: dict[str, str]
) -> tuple[list[dict[str, Any]] | None, str | None]:
    return run_sync(_fetch_nexus_repository_records_steps(host, port, timeout, headers=headers))


def _fetch_nexus_repository_records_steps(host: str, port: int, timeout: float, *, headers: dict[str, str]) -> Any:
    status, body, _resp_headers, error = yield DetectCall(
        _http_request, (host, port, "GET", "/service/rest/v1/repositories", timeout), {"headers": headers}
    )
    if error:
        return None, error
    if status in (401, 403):
        return None, "authentication required"
    if status == 404:
        return None, "not nexus"
    if status != 200:
        return None, f"/service/rest/v1/repositories returned status {status}"
    try:
        payload = _json_loads_bytes(body)
    except json.JSONDecodeError:
        return None, "nexus repositories payload is invalid JSON"
    if not isinstance(payload, list):
        return None, "nexus repositories payload is invalid"

    records: list[dict[str, Any]] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        record: dict[str, Any] = {
            "name": name,
            "format": str(item.get("format") or "").strip() or None,
            "type": str(item.get("type") or "").strip() or None,
            "url": str(item.get("url") or "").strip() or None,
            "online": item.get("online") if isinstance(item.get("online"), bool) else None,
        }
        records.append(record)
    records.sort(key=lambda item: str(item.get("name") or ""))
    return records, None


def _fetch_nexus_components(
    host: str,
    port: int,
    repository: str,
    timeout: float,
    *,
    headers: dict[str, str],
) -> tuple[list[dict[str, Any]] | None, str | None]:
    components: list[dict[str, Any]] = []
    continuation: str | None = None
    seen_tokens: set[str] = set()
    pages = 0

    while True:
        pages += 1
        if pages > 30:
            return components, "partial: nexus component pagination limit exceeded"
        query = {"repository": repository}
        if continuation:
            query["continuationToken"] = continuation
        path = "/service/rest/v1/components?" + urllib.parse.urlencode(query)
        status, body, _resp_headers, error = _http_request(host, port, "GET", path, timeout, headers=headers)
        if error:
            return (components if components else None), f"partial: {error}" if components else error
        if status in (401, 403):
            message = "authentication required"
            return (components if components else None), f"partial: {message}" if components else message
        if status == 404:
            message = "nexus components API unavailable"
            return (components if components else None), f"partial: {message}" if components else message
        if status != 200:
            message = f"{path} returned status {status}"
            return (components if components else None), f"partial: {message}" if components else message
        try:
            payload = _json_loads_bytes(body)
        except json.JSONDecodeError:
            message = f"{path} returned invalid JSON"
            return (components if components else None), f"partial: {message}" if components else message
        if not isinstance(payload, dict):
            message = f"{path} payload is invalid"
            return (components if components else None), f"partial: {message}" if components else message

        items = payload.get("items")
        if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
            message = f"{path} returned invalid items list"
            return (components if components else None), f"partial: {message}" if components else message
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    components.append(item)

        token_raw = payload.get("continuationToken")
        continuation = str(token_raw).strip() if token_raw not in (None, "") else None
        if not continuation:
            break
        if continuation in seen_tokens:
            return components, "partial: nexus component pagination loop detected"
        seen_tokens.add(continuation)

    return components, None


def _extract_nexus_assets(components: list[dict[str, Any]]) -> list[dict[str, Any]]:
    assets: list[dict[str, Any]] = []
    for component in components:
        comp_name = str(component.get("name") or "").strip() or None
        comp_version = str(component.get("version") or "").strip() or None
        assets_raw = component.get("assets")
        if not isinstance(assets_raw, list):
            continue
        for asset in assets_raw:
            if not isinstance(asset, dict):
                continue
            checksum_raw = asset.get("checksum")
            checksums: dict[str, str] = {}
            if isinstance(checksum_raw, dict):
                for key, value in checksum_raw.items():
                    key_s = str(key).strip().lower()
                    val_s = str(value).strip()
                    if key_s and val_s:
                        checksums[key_s] = val_s
            assets.append(
                {
                    "component_name": comp_name,
                    "component_version": comp_version,
                    "path": str(asset.get("path") or "").strip() or None,
                    "download_url": str(asset.get("downloadUrl") or "").strip() or None,
                    "checksums": checksums,
                }
            )
    return assets


def _registry_lifecycle_payload(
    ctx: Any,
    options: Mapping[str, Any],
    *,
    status: str,
    is_registry: bool,
    is_nexus: bool | None,
    auth_required: bool | None,
    probe_status: int | None,
    error: str | None,
) -> dict[str, Any]:
    credential = ctx.credential
    provided_credentials = credential.username is not None and credential.password is not None
    return {
        "timestamp": utc_now_iso(),
        "host": str(ctx.host),
        "port": int(ctx.port),
        "is_registry": bool(is_registry),
        "is_harbor": None,
        "is_gitlab": None,
        "is_nexus": is_nexus,
        "status": status,
        "auth_required": auth_required,
        "provided_credentials": provided_credentials,
        "provided_username": credential.username,
        "provided_password": credential.password if provided_credentials else None,
        "token_provided": bool(credential.token),
        "debug": bool(getattr(ctx.args, "debug", False)),
        "show_images": bool(options["show_images"]),
        "show_repositories": bool(options.get("show_repositories")),
        "docker": bool(options["docker"]),
        "show_tags": bool(options["show_tags"]),
        "repository": options["repository"],
        "tag": options["tag"],
        "metadata": bool(options["metadata"]),
        "harbor": bool(options["harbor"]),
        "gitlab": bool(options["gitlab"]),
        "nexus": bool(options["nexus"]),
        "assets": bool(options["assets"]),
        "asset": options.get("asset"),
        "asset_error": None,
        "inspect": bool(options["inspect"]),
        "image": options["image"],
        "download": bool(options["download"]),
        "image_count": None,
        "images": None,
        "images_error": None,
        "harbor_info": None,
        "harbor_project_count": None,
        "harbor_projects": None,
        "harbor_repositories": None,
        "harbor_artifacts": None,
        "harbor_error": None,
        "gitlab_info": None,
        "gitlab_repository_count": None,
        "gitlab_error": None,
        "gitlab_repositories": None,
        "gitlab_repository_details": None,
        "selected_repository_tags": None,
        "repository_tags": None,
        "repository_tag_errors": None,
        "metadata_result": None,
        "nexus_info": None,
        "nexus_repository_count": None,
        "nexus_repositories": None,
        "nexus_repository_details": None,
        "nexus_assets": None,
        "nexus_error": None,
        "inspections": None,
        "inspection_error": None,
        "download_result": None,
        "elapsed_ms": None,
        "probe_status": probe_status,
        "error": error,
    }


def _registry_append_lifecycle_stage(
    payload: Mapping[str, Any],
    *,
    stage_name: str,
    attempt: int,
    duration_ms: int,
    result: str,
    error: str | None,
    max_attempts: int,
) -> dict[str, Any]:
    record = dict(payload)
    raw_stages = record.get("stages")
    stages = [dict(item) for item in raw_stages if isinstance(item, dict)] if isinstance(raw_stages, list) else []
    stage_attempt = max(1, int(attempt))
    stage_duration = max(0, int(duration_ms))
    stage_result = str(result or "ok")
    stage_error = str(error or "").strip() or None
    stages.append(
        {
            "stage_name": stage_name,
            "attempt": stage_attempt,
            "duration_ms": stage_duration,
            "result": stage_result,
            "error": stage_error,
        }
    )

    raw_durations = record.get("stage_durations_ms")
    stage_durations_ms = dict(raw_durations) if isinstance(raw_durations, dict) else {}
    stage_durations_ms[stage_name] = max(0, int(stage_durations_ms.get(stage_name, 0) or 0)) + stage_duration

    raw_attempts = record.get("stage_attempts")
    stage_attempts = dict(raw_attempts) if isinstance(raw_attempts, dict) else {}
    stage_attempts[stage_name] = max(int(stage_attempts.get(stage_name, 0) or 0), stage_attempt)

    stage_failed_at = str(record.get("stage_failed_at") or "").strip() or None
    if stage_failed_at is None and stage_result in {"fail", "timeout"}:
        stage_failed_at = stage_name

    raw_debug_events = record.get("debug_events")
    debug_events = list(raw_debug_events) if isinstance(raw_debug_events, list) else []
    if record.get("debug"):
        inventory = record.get("inventory_evidence")
        for field, evidence in inventory.items() if isinstance(inventory, dict) else ():
            event = (
                f"registry inventory field={field} complete={evidence.get('complete')} "
                f"observed={evidence.get('observed')} reason={evidence.get('error')}"
            )
            if event not in debug_events:
                debug_events.append(event)
    record.update(
        {
            "attempts": max(int(record.get("attempts", 0) or 0), stage_attempt),
            "max_attempts": max(int(record.get("max_attempts", 0) or 0), max(1, int(max_attempts))),
            "stages": stages,
            "stage_failed_at": stage_failed_at,
            "stage_durations_ms": stage_durations_ms,
            "stage_attempts": stage_attempts,
            "debug_events": debug_events,
            "debug_events_streamed": bool(record.get("debug_events_streamed", False)),
        }
    )
    return record


def _registry_has_lifecycle_stage(payload: Mapping[str, Any], stage_name: str) -> bool:
    stages = payload.get("stages")
    return isinstance(stages, list) and any(
        isinstance(item, dict) and str(item.get("stage_name") or "") == stage_name for item in stages
    )


def _registry_probe_has_fingerprint(status: int, body: bytes, headers: Mapping[str, str]) -> bool:
    docker_header = str(headers.get("docker-distribution-api-version") or "").strip().lower()
    if "registry/2.0" in docker_header:
        return True
    if str(headers.get("x-redposture-bearer-exchanged") or "").lower() == "true":
        return True
    challenge = str(headers.get("www-authenticate") or "")
    challenge_scheme, challenge_params = _parse_www_authenticate(challenge)
    challenge_scope = str(challenge_params.get("scope") or "").lower()
    challenge_service = str(challenge_params.get("service") or "").lower()
    if challenge_scheme == "bearer" and (
        challenge_scope.startswith(("registry:", "repository:"))
        or "registry" in challenge_service
        or "registry" in str(challenge_params.get("realm") or "").lower()
    ):
        return True
    try:
        payload = _json_loads_bytes(body)
    except json.JSONDecodeError:
        return False
    if not isinstance(payload, dict):
        return False
    errors = payload.get("errors")
    if isinstance(errors, list):
        for item in errors:
            if not isinstance(item, dict):
                continue
            code = str(item.get("code") or "").upper()
            if code in {"NAME_UNKNOWN", "MANIFEST_UNKNOWN"}:
                return True
    # Status alone is deliberately insufficient: generic reverse proxies and
    # login portals commonly return 200/401/403 at /v2/.
    return False


def _registry_probe_state(probe: _RegistryProbe) -> tuple[bool, str, bool | None]:
    status, body, headers, error = probe
    if error:
        return False, "fail", None
    body_text = body.decode("utf-8", errors="replace").strip().lower()
    unauthorized = "unauthorized" in body_text or "authentication required" in body_text
    is_registry = _registry_probe_has_fingerprint(status, body, headers)
    if not is_registry:
        return False, "not_registry", None
    if status == 200:
        return True, "open_no_auth", False
    if status == 401 or (status == 403 and unauthorized):
        return True, "auth_required", True
    return True, "unknown_auth", None


def _registry_challenge_url(realm: str) -> urllib.parse.SplitResult | None:
    """Optional vendor metadata cannot invalidate the proven OCI response."""
    if any(character.isspace() or ord(character) < 33 or ord(character) == 127 for character in realm):
        return None
    try:
        parsed = urllib.parse.urlsplit(realm)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
            or parsed.port == 0
        ):
            return None
    except ValueError:
        # urlsplit rejects malformed IPv6/NFKC; .port also rejects invalid
        # numeric ranges and nonnumeric ports. No network request is needed.
        return None
    return parsed


def _gitlab_registry_challenge_info(headers: Mapping[str, str]) -> dict[str, Any] | None:
    """Recognize GitLab's auth challenge without requiring registry access."""
    scheme, params = _parse_www_authenticate(str(headers.get("www-authenticate") or ""))
    realm = str(params.get("realm") or "").strip()
    service = str(params.get("service") or "").strip()
    parsed = _registry_challenge_url(realm)
    if (
        scheme != "bearer"
        or service.lower() != "container_registry"
        or parsed is None
        or not parsed.path.rstrip("/").endswith("/jwt/auth")
    ):
        return None
    return {
        "scheme": scheme,
        "realm": realm,
        "service": service,
        "scope": str(params.get("scope") or "").strip() or None,
        "detected_by": "www_authenticate",
    }


def _has_harbor_registry_challenge(headers: Mapping[str, str]) -> bool:
    scheme, params = _parse_www_authenticate(str(headers.get("www-authenticate") or ""))
    realm = _registry_challenge_url(str(params.get("realm") or ""))
    return (
        scheme == "bearer"
        and str(params.get("service") or "").strip().lower() == "harbor-registry"
        and realm is not None
        and realm.path.rstrip("/").endswith("/service/token")
    )


def _registry_error_is_retryable(value: Any) -> bool:
    text = str(value or "").strip().lower()
    return bool(text) and any(
        marker in text
        for marker in (
            "connection timeout",
            "connection refused",
            "connection reset",
            "connection closed",
            "temporarily unavailable",
            "timed out",
            "unexpected eof",
            "status 408",
            "status 429",
            "status 500",
            "status 502",
            "status 503",
            "status 504",
        )
    )


def _registry_probe_is_retryable(probe: _RegistryProbe) -> bool:
    status, _body, _headers, error = probe
    return bool(error and _registry_error_is_retryable(error)) or status in {408, 429, 500, 502, 503, 504}


def detect_registry(ctx: Any, options: Mapping[str, Any]) -> dict[str, Any]:
    return run_sync(_detect_registry_steps(ctx, options))


def _detect_registry_steps(ctx: Any, options: Mapping[str, Any]) -> Any:
    state = ctx.lifecycle_state
    if not isinstance(state, RegistryLifecycleState):
        raise TypeError("registry lifecycle state is unavailable")
    _activate_registry_transport(state)

    started_at = time.monotonic()
    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    attempts_used = 0
    probe: _RegistryProbe = (0, b"", {}, "connection failed")
    for attempt in range(attempts):
        attempts_used += 1
        probe = yield DetectCall(
            _http_request,
            (str(ctx.host), int(ctx.port), "GET", "/v2/", float(getattr(ctx.args, "timeout", 5.0))),
            {"headers": None},
        )
        if probe[3] is None or attempt >= attempts - 1:
            break
        (yield DetectDelay(_retry_delay(attempt)))
    state.anonymous_probe = probe
    is_registry, status, auth_required = _registry_probe_state(probe)
    # A Nexus Docker connector can expose /v2/ while its management API is
    # hidden by a proxy or served on another port. Its own exact product
    # banner is independent evidence; a failed management probe cannot turn
    # that connector into a plain Distribution registry.
    nexus_probe_info = _nexus_status_info(probe[2], {}) if probe[3] is None else None
    is_nexus: bool | None = True if nexus_probe_info is not None else None
    nexus_info: dict[str, Any] | None = None
    nexus_error: str | None = None
    product = str(options.get("product") or "registry")
    selected_vendors = (
        {product}
        if product in {"nexus", "harbor", "gitlab"}
        else {vendor for vendor in ("nexus", "harbor", "gitlab") if bool(getattr(ctx.args, vendor, False))}
    )
    if (bool(options["nexus"]) or product == "docker-registry") and (
        not is_registry or "nexus" in selected_vendors or product == "docker-registry"
    ):
        nexus_info, nexus_error = yield DetectCall(
            _fetch_nexus_info, (str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0))), {"headers": {}}
        )
        state.anonymous_nexus = (nexus_info, nexus_error)
        if nexus_error == "authentication required":
            is_registry = True
            is_nexus = True
            status = "auth_required"
            auth_required = True
        elif nexus_info is not None:
            is_registry = True
            is_nexus = True
            status = "open_no_auth"
            auth_required = False
        elif nexus_error == "not nexus":
            is_nexus = False if nexus_probe_info is None else True
    if nexus_probe_info is not None:
        if nexus_info is None:
            nexus_info = nexus_probe_info
        elif nexus_probe_info.get("version"):
            if nexus_info.get("version") and nexus_info["version"] != nexus_probe_info["version"]:
                nexus_info = {key: value for key, value in nexus_info.items() if key not in {"version", "release"}}
                nexus_info["version_error"] = "conflicting Nexus version evidence"
            elif not nexus_info.get("version_error"):
                nexus_info = {**nexus_probe_info, **nexus_info}
        if not is_registry:
            is_registry = True
            status, auth_required = "unknown_auth", None
    if nexus_info is None and product in {"nexus", "docker-registry"} and probe[3] is None:
        # A reverse proxy may expose only the UI while denying management
        # paths and replacing Server headers. Corroborate real DOM assets;
        # public application metadata says nothing about anonymous API access.
        root_status, root_body, _root_headers, root_error = yield DetectCall(
            _http_request,
            (str(ctx.host), int(ctx.port), "GET", "/", float(getattr(ctx.args, "timeout", 5.0))),
            {"headers": {}, "response_size_cap": _DETECT_RESPONSE_CAP},
        )
        if root_error is None and root_status == 200:
            application_info = _nexus_application_info(root_body)
            if application_info is not None:
                nexus_info, is_nexus = application_info, True
                if not is_registry:
                    is_registry, status, auth_required = True, "unknown_auth", None
    payload = _registry_lifecycle_payload(
        ctx,
        options,
        status=status,
        is_registry=is_registry,
        is_nexus=is_nexus,
        auth_required=auth_required,
        probe_status=probe[0] or None,
        error=probe[3] if status == "fail" else nexus_error if status == "not_registry" else None,
    )
    if is_registry:
        gitlab_info = _gitlab_registry_challenge_info(probe[2])
        if gitlab_info is not None:
            payload["is_gitlab"] = True
            payload["gitlab_info"] = gitlab_info
        if _has_harbor_registry_challenge(probe[2]) or product in {"harbor", "docker-registry"}:
            harbor_info, harbor_error = yield DetectCall(
                _fetch_harbor_info,
                (str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0))),
                {"headers": {}},
            )
            version = str((harbor_info or {}).get("harbor_version") or "").strip()
            if re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?", version):
                payload["is_harbor"] = True
                payload["harbor_info"] = harbor_info
            elif harbor_error:
                payload["harbor_error"] = harbor_error
    if product == "docker-registry" and any(
        payload.get(f"is_{vendor}") is True for vendor in ("nexus", "harbor", "gitlab")
    ):
        payload["is_registry"] = False
        payload["status"] = "not_registry"
        payload["auth_required"] = None
        payload["error"] = "vendor registry endpoint is not a plain Docker Registry"
    elif (
        selected_vendors
        and payload["status"] != "fail"
        and not any(payload.get(f"is_{vendor}") is True for vendor in selected_vendors)
    ):
        # An explicit vendor flag is a product selector. --enum-cve also probes
        # vendors, but does not narrow a generic Registry scan. A failed
        # transport never proves a clean negative vendor result.
        payload["is_registry"] = False
        payload["status"] = "not_registry"
        payload["auth_required"] = None
        payload["error"] = f"requested {'/'.join(sorted(selected_vendors))} fingerprint not confirmed"
    payload["nexus_info"] = nexus_info
    if payload.get("is_harbor") is True and payload.get("auth_required") is False:
        harbor_projects, _projects_error = yield DetectCall(
            _fetch_harbor_projects,
            (str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0))),
            {
                "headers": {},
                "legacy": bool(re.match(r"v?1\.", str((payload.get("harbor_info") or {}).get("harbor_version") or ""))),
            },
        )
        inventory: dict[str, Any] = {}
        _registry_inventory_issue(inventory, "harbor_projects", harbor_projects, _projects_error)
        payload["harbor_project_count"] = _registry_inventory_count(harbor_projects, incomplete=bool(inventory))
        if inventory:
            payload.setdefault("inventory_evidence", {}).update(inventory)
    if payload.get("is_gitlab") is True and payload.get("auth_required") is False:
        registry_repositories, _catalog_error = yield DetectCall(
            _fetch_registry_catalog,
            (str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0))),
            {"headers": {}},
        )
        inventory = {}
        _registry_inventory_issue(inventory, "gitlab_repositories", registry_repositories, _catalog_error)
        payload["gitlab_repository_count"] = _registry_inventory_count(
            registry_repositories, incomplete=bool(inventory)
        )
        if inventory:
            payload.setdefault("inventory_evidence", {}).update(inventory)
    if payload.get("is_nexus") is True and payload.get("auth_required") is False:
        repository_records, _repository_error = yield DetectCall(
            _fetch_nexus_repository_records,
            (str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0))),
            {"headers": {}},
        )
        if repository_records is not None:
            state.anonymous_nexus_repositories = repository_records
            state.anonymous_nexus_repository_error = _repository_error
        inventory = {}
        _registry_inventory_issue(inventory, "nexus_repository_details", repository_records, _repository_error)
        payload["nexus_repository_count"] = _registry_inventory_count(repository_records, incomplete=bool(inventory))
        if inventory:
            payload.setdefault("inventory_evidence", {}).update(inventory)
    if product != "registry":
        payload["credential_verification_status"] = (
            "available"
            if product in {"harbor", "nexus"}
            or (product == "gitlab" and payload.get("is_gitlab") is True)
            or (product == "docker-registry" and status == "auth_required")
            else "unavailable"
        )
    stage_result = str(payload["status"]) if payload["status"] in {"fail", "not_registry"} else "ok"
    return _registry_append_lifecycle_stage(
        payload,
        stage_name=_STAGE_DETECT_PROTOCOL,
        attempt=attempts_used,
        duration_ms=int((time.monotonic() - started_at) * 1000),
        result=stage_result,
        error=str(payload.get("error") or "").strip() or None,
        max_attempts=attempts,
    )


def _registry_jwt_subject(token: str) -> str | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        payload = json.loads(raw)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    raw_subject = payload.get("sub")
    if not isinstance(raw_subject, str):
        return None
    subject = raw_subject.strip()
    return subject or None


def _registry_bearer_verification_unavailable(
    response_headers: Mapping[str, str], *, direct_bearer: bool = False
) -> str | None:
    reason = str(response_headers.get("x-redposture-bearer-error") or "").strip()
    if direct_bearer or not reason or reason == "registry bearer realm returned status 401":
        return None
    # The registry's initial 401 was an exchange challenge, not a verdict on
    # the Basic password. Only an explicit issuer 401 can reject that pair.
    return reason


def _registry_rejected_secret_control(
    product: str,
    host: str,
    port: int,
    timeout: float,
    path: str,
    username: str | None,
    password: str | None,
    token: str | None,
) -> tuple[bool | None, str | None]:
    """Require a separate wrong secret to fail before accepting an identity."""
    invalid_secret = "rp-verification-" + os.urandom(16).hex()
    if token is not None:
        headers = _auth_headers(None, None, invalid_secret)
    elif username is not None and password is not None:
        headers = _auth_headers(username, invalid_secret, None)
    else:
        return None, f"{product} identity secret control unavailable"
    status, body, response_headers, error = _http_request(host, port, "GET", path, timeout, headers=headers)
    error = error or _registry_bearer_verification_unavailable(response_headers, direct_bearer=token is not None)
    if error:
        return None, f"{product} identity secret control unavailable: {error}"
    if status == 401:
        if product not in {"registry", "docker-registry"} or _registry_probe_has_fingerprint(
            status, body, response_headers
        ):
            return True, None
    return None, f"{product} identity secret control inconclusive status={status}"


def _verify_registry_credential(
    product: str,
    host: str,
    port: int,
    timeout: float,
    username: str | None,
    password: str | None,
    token: str | None,
    *,
    anonymous_probe: _RegistryProbe | None,
    on_verified_probe: Callable[[_RegistryProbe], None] | None = None,
) -> tuple[bool | None, str | None]:
    """Check identity, never treating an anonymously available endpoint as proof."""
    headers = _auth_headers(username, password, token)
    if product == "harbor":
        identity_path = "/api/v2.0/users/current"
        status, body, response_headers, error = _http_request(
            host, port, "GET", identity_path, timeout, headers=headers
        )
        if error:
            return None, error
        if status == 404:
            # Harbor 1.x exposes the same authenticated identity under the
            # legacy API path. Only a confirmed Harbor product reaches here.
            identity_path = "/api/users/current"
            status, body, response_headers, error = _http_request(
                host, port, "GET", identity_path, timeout, headers=headers
            )
            if error:
                return None, error
        exchange_error = _registry_bearer_verification_unavailable(response_headers, direct_bearer=token is not None)
        if exchange_error:
            return None, exchange_error
        if status == 401:
            return False, "authentication rejected"
        if status != 200:
            return None, f"identity verification unavailable status={status}"
        try:
            payload = _json_loads_bytes(body)
        except json.JSONDecodeError:
            return None, "invalid Harbor identity response"
        actual = payload.get("username") if isinstance(payload, dict) else None
        user_id = payload.get("user_id") if isinstance(payload, dict) else None
        if (
            not isinstance(actual, str)
            or not actual
            or not isinstance(user_id, int)
            or isinstance(user_id, bool)
            or user_id <= 0
        ):
            return None, "invalid Harbor identity response"
        if username is not None and actual != username:
            return None, "Harbor identity mismatch"
        anonymous_status, _body, anonymous_headers, anonymous_error = _http_request(
            host, port, "GET", identity_path, timeout, headers={}
        )
        anonymous_error = anonymous_error or _registry_bearer_verification_unavailable(anonymous_headers)
        if anonymous_error:
            return None, f"anonymous Harbor identity comparison unavailable: {anonymous_error}"
        if anonymous_status in {401, 403}:
            return _registry_rejected_secret_control(
                product, host, port, timeout, identity_path, username, password, token
            )
        if anonymous_status == 200:
            return None, "Harbor identity endpoint is anonymously accessible"
        return None, f"anonymous Harbor identity comparison unavailable status={anonymous_status}"
    if product == "nexus":
        status, body, response_headers, error = _http_request(
            host, port, "GET", "/service/rest/v1/security/users", timeout, headers=headers
        )
        if error:
            return None, error
        exchange_error = _registry_bearer_verification_unavailable(response_headers, direct_bearer=token is not None)
        if exchange_error:
            return None, exchange_error
        if status == 401:
            return False, "authentication rejected"
        if status == 403 and username is not None and password is not None and token is None:
            # The user listing requires an administrative privilege. A valid
            # browse-only account also receives 403, so compare a public API
            # with an explicitly invalid Basic identity. Nexus rejects bad
            # Basic credentials even when the API itself is public.
            probe_status, _probe_body, _probe_headers, probe_error = _http_request(
                host, port, "GET", "/service/rest/v1/status", timeout, headers=headers
            )
            if probe_error:
                return None, probe_error
            exchange_error = _registry_bearer_verification_unavailable(_probe_headers)
            if exchange_error:
                return None, exchange_error
            if probe_status == 401:
                return False, "authentication rejected"
            if probe_status != 200:
                return None, f"Nexus restricted identity verification unavailable status={probe_status}"
            invalid_headers = _auth_headers(username, "rp-verification-" + os.urandom(16).hex(), None)
            control_status, _control_body, _control_headers, control_error = _http_request(
                host, port, "GET", "/service/rest/v1/status", timeout, headers=invalid_headers
            )
            if control_error:
                return None, control_error
            exchange_error = _registry_bearer_verification_unavailable(_control_headers)
            if exchange_error:
                return None, exchange_error
            if control_status == 401:
                return True, None
            return None, f"Nexus restricted identity control inconclusive status={control_status}"
        if status != 200:
            return None, f"identity verification unavailable status={status}"
        try:
            payload = _json_loads_bytes(body)
        except json.JSONDecodeError:
            return None, "invalid Nexus identity response"
        if (
            not isinstance(username, str)
            or not username
            or not isinstance(payload, list)
            or not any(
                isinstance(item, dict) and isinstance(item.get("userId"), str) and item["userId"] == username
                for item in payload
            )
        ):
            return None, "Nexus identity not confirmed"
        anonymous_status, _anonymous_body, _anonymous_headers, anonymous_error = _http_request(
            host, port, "GET", "/service/rest/v1/security/users", timeout
        )
        anonymous_error = anonymous_error or _registry_bearer_verification_unavailable(_anonymous_headers)
        if anonymous_error:
            return None, f"anonymous Nexus identity comparison unavailable: {anonymous_error}"
        if anonymous_status == 200:
            return None, "Nexus user listing is anonymously accessible"
        if anonymous_status not in {401, 403}:
            return None, f"anonymous Nexus identity comparison unavailable status={anonymous_status}"
        return _registry_rejected_secret_control(
            product, host, port, timeout, "/service/rest/v1/security/users", username, password, token
        )
    if product == "gitlab":
        info = _gitlab_registry_challenge_info(anonymous_probe[2]) if anonymous_probe is not None else None
        if info is None:
            return None, "GitLab registry token realm unavailable"
        if token is not None:
            if anonymous_probe is None or anonymous_probe[0] != 401:
                return None, "protected GitLab Registry access was not established"
            probe = _http_request(host, port, "GET", "/v2/", timeout, headers=headers)
            status, body, response_headers, error = probe
            if error:
                return None, error
            if status == 200 and _registry_probe_has_fingerprint(status, body, response_headers):
                if on_verified_probe is not None:
                    on_verified_probe(probe)
                return True, None
            if status == 401 and _registry_probe_has_fingerprint(status, body, response_headers):
                return False, "GitLab Registry token rejected"
            return None, f"GitLab Registry token verification unavailable status={status}"
        realm = str(info["realm"])
        parsed = urllib.parse.urlsplit(realm)
        query = urllib.parse.parse_qs(parsed.query)
        query["service"] = ["container_registry"]
        url = urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, urllib.parse.urlencode(query, doseq=True), "")
        )
        status, body, _headers, error = _http_request_url(url, "GET", timeout, headers=headers)
        if error:
            return None, error
        if status == 401:
            return False, "authentication rejected"
        if status != 200:
            return None, f"GitLab registry identity unavailable status={status}"
        try:
            payload = _json_loads_bytes(body)
        except json.JSONDecodeError:
            return None, "invalid GitLab token response"
        issued = str(payload.get("token") or payload.get("access_token") or "") if isinstance(payload, dict) else ""
        subject = _registry_jwt_subject(issued)
        if not subject:
            return None, "GitLab registry token does not identify a user"
        return True, None
    if anonymous_probe is None or _registry_probe_state(anonymous_probe)[1] == "open_no_auth":
        return None, "anonymous registry access cannot verify a Basic pair"
    probe = _http_request(host, port, "GET", "/v2/", timeout, headers=headers)
    status, body, response_headers, error = probe
    if error:
        return None, error
    exchange_error = _registry_bearer_verification_unavailable(response_headers, direct_bearer=token is not None)
    if exchange_error:
        return None, exchange_error
    if status == 200 and _registry_probe_has_fingerprint(status, body, response_headers):
        verified, reason = _registry_rejected_secret_control(
            product, host, port, timeout, "/v2/", username, password, token
        )
        if verified is not True:
            return verified, reason
        if on_verified_probe is not None:
            on_verified_probe(probe)
        return True, None
    if status == 401 and _registry_probe_has_fingerprint(status, body, response_headers):
        return False, "authentication rejected"
    return None, f"registry identity unavailable status={status}"


def authenticate_registry(ctx: Any, detect_record: Any, options: Mapping[str, Any]) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, RegistryLifecycleState):
        raise TypeError("registry lifecycle state is unavailable")
    _activate_registry_transport(state)
    payload = dict(detect_record.to_dict() if hasattr(detect_record, "to_dict") else detect_record)
    credential = ctx.credential
    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    started_at = time.monotonic()
    if credential.username is None and credential.password is None and credential.token is None:
        return _registry_append_lifecycle_stage(
            payload,
            stage_name=_STAGE_AUTH_INFERENCE,
            attempt=1,
            duration_ms=int((time.monotonic() - started_at) * 1000),
            result=str(payload.get("status") or "unknown_auth"),
            error=str(payload.get("error") or "").strip() or None,
            max_attempts=attempts,
        )

    product = str(options.get("product") or "registry")
    authorization = _auth_headers(credential.username, credential.password, credential.token).get("Authorization", "")
    with state.bearer_lock:
        # Cached data tokens may survive password revocation. Each explicit
        # identity check must prove this attempt, rather than an old session.
        for cached_key in tuple(state.bearer_tokens):
            if cached_key[3] == authorization:
                state.bearer_tokens.pop(cached_key, None)
    if product != "registry":
        # Detection catalogues belong to the anonymous context. Once a pair
        # or token is checked, only its own data reader may populate these
        # fields, including when authentication is rejected or unavailable.
        for field in (
            "image_count",
            "images",
            "images_error",
            "harbor_project_count",
            "harbor_projects",
            "harbor_repositories",
            "harbor_artifacts",
            "gitlab_repository_count",
            "gitlab_repositories",
            "gitlab_repository_details",
            "nexus_repository_count",
            "nexus_repositories",
            "nexus_repository_details",
            "nexus_assets",
            "selected_repository_tags",
            "repository_tags",
            "repository_tag_errors",
            "metadata_result",
            "inspections",
            "inspection_error",
            "download_result",
            "asset_error",
        ):
            if field in payload:
                payload[field] = None
        payload.pop("inventory_evidence", None)
        payload.pop("inventory_partial", None)
        # Invocation-local handoff: only the protected V2 response that
        # verified this exact identity may seed its subsequent data phase.
        # Harbor/Nexus identities and GitLab Basic token exchange use other
        # endpoints, so they still require their separate registry probe.
        verified_probes: list[_RegistryProbe] = []
        key = (credential.username, credential.password, credential.token, str(credential.source))
        # A new check can revoke an earlier acceptance for this same run.
        # Data must never consume its old successful response after rejection
        # or an unavailable verifier; other credential entries stay separate.
        state.credential_probes.pop(key, None)
        state.credential_nexus.pop(key, None)
        verified, reason = _verify_registry_credential(
            product,
            str(ctx.host),
            int(ctx.port),
            float(getattr(ctx.args, "timeout", 5.0)),
            credential.username,
            credential.password,
            credential.token,
            anonymous_probe=state.anonymous_probe,
            on_verified_probe=verified_probes.append,
        )
        headers = _auth_headers(credential.username, credential.password, credential.token)
        if verified is True:
            state.credential_probes[key] = (
                verified_probes[0]
                if len(verified_probes) == 1
                else _http_request(
                    str(ctx.host),
                    int(ctx.port),
                    "GET",
                    "/v2/",
                    float(getattr(ctx.args, "timeout", 5.0)),
                    headers=headers,
                )
            )
            if product == "nexus":
                state.credential_nexus[key] = _fetch_nexus_info(
                    str(ctx.host),
                    int(ctx.port),
                    float(getattr(ctx.args, "timeout", 5.0)),
                    headers=headers,
                )
                authenticated_info, _authenticated_error = state.credential_nexus[key]
                if authenticated_info is not None:
                    payload["nexus_info"] = authenticated_info
        status = "valid_credentials" if verified is True else "auth_required" if verified is False else "unknown_auth"
        payload.update(
            {
                "timestamp": utc_now_iso(),
                "status": status,
                "provided_credentials": credential.username is not None and credential.password is not None,
                "provided_username": credential.username,
                "provided_password": credential.password,
                "token_provided": bool(credential.token),
                "credentials_source": str(credential.source),
                "provided_credentials_ok": verified,
                "credential_verification_status": "available" if verified is not None else "unavailable",
                "credential_verification_reason": reason,
                "auth_transport_attempts": 1,
                "error": reason,
            }
        )
        return _registry_append_lifecycle_stage(
            payload,
            stage_name=_STAGE_AUTH_INFERENCE,
            attempt=1,
            duration_ms=int((time.monotonic() - started_at) * 1000),
            result=status,
            error=reason,
            max_attempts=attempts,
        )

    key = (credential.username, credential.password, credential.token, str(credential.source))
    headers = _auth_headers(credential.username, credential.password, credential.token)
    transport_attempts = 0
    transient_exhausted = False
    definitive_rejection = False
    is_nexus_only = bool(payload.get("is_nexus")) and (
        state.anonymous_probe is None or not _registry_probe_state(state.anonymous_probe)[0]
    )
    if is_nexus_only:
        nexus_result: tuple[dict[str, Any] | None, str | None] = (None, "connection failed")
        for attempt in range(attempts):
            transport_attempts += 1
            nexus_result = _fetch_nexus_info(
                str(ctx.host),
                int(ctx.port),
                float(getattr(ctx.args, "timeout", 5.0)),
                headers=headers,
            )
            if nexus_result[0] is not None and nexus_result[1] is None:
                break
            if not _registry_error_is_retryable(nexus_result[1]) or attempt >= attempts - 1:
                transient_exhausted = _registry_error_is_retryable(nexus_result[1])
                break
            time.sleep(_retry_delay(attempt))
        state.credential_nexus[key] = nexus_result
        ok = nexus_result[0] is not None and nexus_result[1] is None
        anonymous_ok = (
            state.anonymous_nexus is not None
            and state.anonymous_nexus[0] is not None
            and (state.anonymous_nexus[1] is None)
        )
        error = nexus_result[1]
        definitive_rejection = error == "authentication required"
        probe_status = payload.get("probe_status")
    else:
        probe: _RegistryProbe = (0, b"", {}, "connection failed")
        for attempt in range(attempts):
            transport_attempts += 1
            probe = _http_request(
                str(ctx.host),
                int(ctx.port),
                "GET",
                "/v2/",
                float(getattr(ctx.args, "timeout", 5.0)),
                headers=headers,
            )
            if not _registry_probe_is_retryable(probe) or attempt >= attempts - 1:
                transient_exhausted = _registry_probe_is_retryable(probe)
                break
            time.sleep(_retry_delay(attempt))
        state.credential_probes[key] = probe
        _detected, probe_state, _auth_required = _registry_probe_state(probe)
        ok = probe_state == "open_no_auth"
        definitive_rejection = probe_state == "auth_required"
        anonymous_ok = state.anonymous_probe is not None and _registry_probe_state(state.anonymous_probe)[1] == (
            "open_no_auth"
        )
        error = probe[3]
        probe_status = probe[0] or None

    if transient_exhausted and not ok:
        status = "fail"
    elif ok and anonymous_ok:
        status = "invalid_credentials_anonymous"
    elif ok:
        status = "valid_credentials"
    elif definitive_rejection:
        status = "auth_required"
    else:
        status = "fail"
    payload.update(
        {
            "timestamp": utc_now_iso(),
            "status": status,
            "auth_required": False if anonymous_ok else True,
            "provided_credentials": credential.username is not None and credential.password is not None,
            "provided_username": credential.username,
            "provided_password": credential.password,
            "token_provided": bool(credential.token),
            "credentials_source": str(credential.source),
            "provided_credentials_ok": (
                None if transient_exhausted or not definitive_rejection and not ok else bool(ok and not anonymous_ok)
            ),
            "auth_transport_attempts": transport_attempts,
            "probe_status": probe_status,
            "error": None if ok else error or "authentication required",
        }
    )
    return _registry_append_lifecycle_stage(
        payload,
        stage_name=_STAGE_AUTH_INFERENCE,
        attempt=transport_attempts,
        duration_ms=int((time.monotonic() - started_at) * 1000),
        result=status,
        error=str(payload.get("error") or "").strip() or None,
        max_attempts=attempts,
    )


def collect_registry_data(ctx: Any, record: Any, options: Mapping[str, Any]) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, RegistryLifecycleState):
        raise TypeError("registry lifecycle state is unavailable")
    _activate_registry_transport(state)
    prior = dict(record.to_dict() if hasattr(record, "to_dict") else record)
    credential = ctx.credential
    key = (credential.username, credential.password, credential.token, str(credential.source))
    status = str(prior.get("status") or "")
    use_anonymous = status in {"open_no_auth", "invalid_credentials_anonymous"}
    username = None if use_anonymous else credential.username
    password = None if use_anonymous else credential.password
    token = None if use_anonymous else credential.token
    probe = state.anonymous_probe if use_anonymous else state.credential_probes.get(key)
    nexus_result = state.anonymous_nexus if use_anonymous else state.credential_nexus.get(key)
    if probe is None:
        probe = state.anonymous_probe

    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    if not _registry_has_lifecycle_stage(prior, _STAGE_AUTH_INFERENCE):
        prior = _registry_append_lifecycle_stage(
            prior,
            stage_name=_STAGE_AUTH_INFERENCE,
            attempt=1,
            duration_ms=0,
            result=str(prior.get("status") or "unknown_auth"),
            error=str(prior.get("error") or "").strip() or None,
            max_attempts=attempts,
        )
    prior = _registry_append_lifecycle_stage(
        prior,
        stage_name=_STAGE_ACCESS_CAPABILITIES,
        attempt=1,
        duration_ms=0,
        result="ok",
        error=None,
        max_attempts=attempts,
    )
    data_started_at = time.monotonic()
    result: dict[str, Any] = {}
    data_attempts = 0
    for attempt in range(attempts):
        data_attempts += 1
        result = _audit_registry_host_core(
            str(ctx.host),
            int(ctx.port),
            float(getattr(ctx.args, "timeout", 5.0)),
            0,
            username=username,
            password=password,
            token=token,
            docker=bool(options["docker"]),
            show_images=bool(options["show_images"]),
            show_repositories=bool(options.get("show_repositories")),
            show_tags=bool(options["show_tags"]),
            repository=options["repository"],
            tag=options["tag"],
            metadata=bool(options["metadata"]),
            harbor=bool(options["harbor"]),
            gitlab=bool(options["gitlab"]),
            nexus=bool(options["nexus"]),
            assets=bool(options["assets"]),
            inspect=bool(options["inspect"]),
            image=options["image"],
            download=bool(options["download"]),
            download_dir=str(options["download_dir"]),
            console=options["console"],
            debug=bool(getattr(ctx.args, "debug", False)),
            detect_nexus=bool(options["nexus"]),
            initial_probe=probe,
            initial_nexus=nexus_result,
            initial_nexus_repositories=state.anonymous_nexus_repositories if use_anonymous else None,
            initial_nexus_repository_error=state.anonymous_nexus_repository_error if use_anonymous else None,
            anonymous_probe_status=state.anonymous_probe[0] if state.anonymous_probe is not None else None,
            anonymous_probe_headers=state.anonymous_probe[2] if state.anonymous_probe is not None else None,
        )
        retry_errors = (
            result.get("error"),
            result.get("images_error"),
            result.get("harbor_error"),
            result.get("gitlab_error"),
            result.get("nexus_error"),
            result.get("inspection_error"),
        )
        retryable = any(_registry_error_is_retryable(value) for value in retry_errors)
        if not retryable or attempt >= attempts - 1:
            break
        time.sleep(_retry_delay(attempt))
    deep_status = str(result.get("status") or "fail")
    deep_error = str(result.get("error") or "").strip() or None
    preserved_vendor_errors: list[str] = []
    for vendor in ("harbor", "gitlab", "nexus"):
        flag = f"is_{vendor}"
        if prior.get(flag) is True and result.get(flag) is not True:
            # The same lifecycle already obtained a positive fingerprint.
            # Failure of a later data API cannot undo that completed proof;
            # it also cannot grant catalogue access or new capabilities.
            result[flag] = True
            result["detection_preserved"] = True
            result["detected_status"] = str(prior.get("status") or "")
            info = prior.get(f"{vendor}_info")
            if result.get(f"{vendor}_info") is None and isinstance(info, dict):
                result[f"{vendor}_info"] = dict(info)
            reason = str(result.get(f"{vendor}_error") or deep_error or "").strip()
            if not reason:
                reason = f"{vendor} data API did not reconfirm the completed product fingerprint"
                result[f"{vendor}_error"] = reason
            preserved_vendor_errors.append(reason)
    if (
        bool(getattr(ctx.args, "enum_cve", False))
        and result.get("is_gitlab") is True
        and prior.get("provided_credentials_ok") is True
        and isinstance(result.get("gitlab_info"), dict)
    ):
        _enrich_registry_gitlab_version(
            result["gitlab_info"], float(getattr(ctx.args, "timeout", 5.0)), password or token
        )
    asset_selector = str(options.get("asset") or "").strip()
    result["asset"] = asset_selector or None
    result["asset_error"] = None
    if asset_selector and isinstance(result.get("nexus_assets"), list):
        selected_assets = [
            item
            for item in result["nexus_assets"]
            if isinstance(item, dict)
            and asset_selector in {str(item.get("path") or "").strip(), str(item.get("download_url") or "").strip()}
        ]
        result["nexus_assets"] = selected_assets
        if not selected_assets and not result.get("nexus_error"):
            result["asset_error"] = f"asset not found: {asset_selector}"
    result["data_transport_attempts"] = data_attempts
    if deep_status == "fail" and bool(prior.get("is_registry")):
        result["is_registry"] = True
        result["detection_preserved"] = True
        result["detected_status"] = str(prior.get("status") or "")
    for name in (
        "status",
        "auth_required",
        "provided_credentials",
        "provided_username",
        "provided_password",
        "token_provided",
        "credentials_source",
        "provided_credentials_ok",
        "auth_transport_attempts",
    ):
        if name in prior:
            result[name] = prior[name]
    for name, rows_name in (
        ("nexus_repository_count", "nexus_repository_details"),
        ("harbor_project_count", "harbor_projects"),
        ("gitlab_repository_count", "gitlab_repositories"),
    ):
        items = result.get(rows_name)
        if isinstance(items, list):
            result[name] = _registry_inventory_count(items, incomplete=_registry_inventory_partial(result, rows_name))
        elif use_anonymous and result.get(name) is None and not _registry_inventory_partial(result, rows_name):
            if prior.get(name) is not None:
                result[name] = prior[name]
            if _registry_inventory_partial(prior, rows_name):
                result.setdefault("inventory_evidence", {})[rows_name] = dict(prior["inventory_evidence"][rows_name])
    for name in (
        "attempts",
        "max_attempts",
        "stages",
        "stage_failed_at",
        "stage_durations_ms",
        "stage_attempts",
        "debug_events",
        "debug_events_streamed",
    ):
        if name in prior:
            result[name] = prior[name]
    incomplete = result.get("inventory_evidence")
    reasons = (
        [str(item.get("error") or "incomplete inventory") for item in incomplete.values()]
        if isinstance(incomplete, dict)
        else []
    )
    reasons.extend(preserved_vendor_errors)
    if reasons:
        if incomplete:
            result["inventory_partial"] = True
        deep_error = deep_error or "; ".join(dict.fromkeys(reasons))
    return _registry_append_lifecycle_stage(
        result,
        stage_name=_STAGE_DATA,
        attempt=data_attempts,
        duration_ms=int((time.monotonic() - data_started_at) * 1000),
        result="fail" if deep_status == "fail" else "partial" if reasons else "ok",
        error=deep_error if deep_status == "fail" or reasons else None,
        max_attempts=attempts,
    )


def _audit_registry_host_core(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    username: str | None,
    password: str | None,
    token: str | None,
    docker: bool,
    show_images: bool,
    show_tags: bool,
    repository: str | None,
    tag: str | None,
    metadata: bool,
    harbor: bool,
    gitlab: bool,
    nexus: bool,
    assets: bool,
    inspect: bool,
    image: str | None,
    download: bool,
    download_dir: str,
    console: Console,
    debug: bool,
    detect_nexus: bool = False,
    initial_probe: _RegistryProbe | None = None,
    initial_nexus: tuple[dict[str, Any] | None, str | None] | None = None,
    initial_nexus_repositories: list[dict[str, Any]] | None = None,
    initial_nexus_repository_error: str | None = None,
    anonymous_probe_status: int | None = None,
    anonymous_probe_headers: Mapping[str, str] | None = None,
    show_repositories: bool = False,
) -> dict[str, Any]:
    attempts = max(1, retries + 1)
    last_error: str | None = None
    auth_headers = _auth_headers(username, password, token)
    provided_credentials = username is not None and password is not None
    token_provided = bool(token)
    image_raw = str(image or "").strip() or None
    repository_raw = str(repository or "").strip() or None
    tag_raw = str(tag or "").strip() or None

    for attempt in range(attempts):
        started = time.monotonic()
        inventory_evidence: dict[str, Any] = {}
        try:
            if attempt == 0 and initial_probe is not None:
                status, body, resp_headers, error = initial_probe
            else:
                status, body, resp_headers, error = _http_request(
                    host,
                    port,
                    "GET",
                    "/v2/",
                    timeout,
                    headers=auth_headers,
                )
            if error:
                raise OSError(error)

            body_text = body.decode("utf-8", errors="replace").strip().lower()
            unauthorized_body = "unauthorized" in body_text or "authentication required" in body_text
            is_registry = _registry_probe_has_fingerprint(status, body, resp_headers)
            www_authenticate = str(resp_headers.get("www-authenticate") or "")
            if not www_authenticate and anonymous_probe_headers:
                # Successful Registry authentication removes the challenge. Its
                # confirmed vendor evidence still belongs to this lifecycle.
                if _gitlab_registry_challenge_info(anonymous_probe_headers) is not None:
                    www_authenticate = str(anonymous_probe_headers.get("www-authenticate") or "")

            gitlab_info, gitlab_error = _fetch_gitlab_info(
                host,
                port,
                www_authenticate,
                timeout,
                headers=auth_headers,
                deep=gitlab,
            )
            if gitlab_info is not None:
                is_gitlab: bool | None = True
            elif gitlab_error == "not gitlab":
                is_gitlab = False
                gitlab_error = None
            else:
                is_gitlab = None
            gitlab_repositories: list[str] | None = None

            harbor_info, harbor_error = _fetch_harbor_info(host, port, timeout, headers=auth_headers)
            if harbor_info is not None:
                is_harbor: bool | None = True
            elif harbor_error == "not harbor":
                is_harbor = False
                harbor_error = None
            else:
                is_harbor = None
            harbor_projects: list[str] | None = None
            harbor_repositories: list[str] | None = None
            harbor_artifacts: list[str] | None = None

            if attempt == 0 and initial_nexus is not None:
                nexus_info, nexus_error = initial_nexus
            else:
                nexus_info, nexus_error = _fetch_nexus_info(host, port, timeout, headers=auth_headers)
            if nexus_info is not None:
                is_nexus: bool | None = True
            elif nexus_error == "not nexus":
                is_nexus = False
                nexus_error = None
            else:
                is_nexus = None
            nexus_detected_service = bool((nexus or detect_nexus) and is_nexus is True)
            nexus_repositories: list[str] | None = None
            nexus_repository_details: list[dict[str, Any]] | None = None
            nexus_assets_list: list[dict[str, Any]] | None = None
            nexus_image_refs: list[str] = []
            if (
                nexus
                and (
                    show_images
                    or show_repositories
                    or assets
                    or (show_tags and not repository_raw)
                    or (inspect and not image_raw)
                )
                and is_nexus is True
                and nexus_error != "authentication required"
            ):
                if attempt == 0 and initial_nexus_repositories is not None:
                    nexus_repository_details = [dict(item) for item in initial_nexus_repositories]
                    nexus_error_repositories = initial_nexus_repository_error
                else:
                    nexus_repository_details, nexus_error_repositories = _fetch_nexus_repository_records(
                        host,
                        port,
                        timeout,
                        headers=auth_headers,
                    )
                if nexus_error_repositories and nexus_error is None:
                    nexus_error = nexus_error_repositories
                _registry_inventory_issue(
                    inventory_evidence, "nexus_repository_details", nexus_repository_details, nexus_error_repositories
                )
                nexus_repositories = [] if nexus_repository_details is not None else None
                for item in nexus_repository_details or []:
                    name = str(item.get("name") or "").strip()
                    if not name:
                        continue
                    extra: list[str] = []
                    fmt = str(item.get("format") or "").strip()
                    repo_type = str(item.get("type") or "").strip()
                    url = str(item.get("url") or "").strip()
                    if fmt:
                        extra.append(f"format={fmt}")
                    if repo_type:
                        extra.append(f"type={repo_type}")
                    if url:
                        extra.append(f"url={url}")
                    assert nexus_repositories is not None
                    nexus_repositories.append(f"{name} ({', '.join(extra)})" if extra else name)
                _registry_inventory_issue(
                    inventory_evidence, "nexus_repositories", nexus_repositories, nexus_error_repositories
                )

            gitlab_repository_details: list[dict[str, Any]] | None = None
            selected_repository_tags: list[str] | None = None
            repository_tags: dict[str, list[str]] | None = {} if show_tags and not repository_raw else None
            repository_tag_errors: dict[str, str] | None = {} if repository_tags is not None else None
            metadata_result: dict[str, Any] | None = None

            if (
                nexus
                and (show_images or assets or repository_tags is not None or (inspect and not image_raw))
                and is_nexus is True
                and nexus_repository_details
            ):
                component_counts: dict[str, int | None] = {}
                component_errors: dict[str, str] = {}
                assets_accum: list[dict[str, Any]] = []
                repo_names = [str(item.get("name") or "").strip() for item in nexus_repository_details]
                repo_names = [name for name in repo_names if name]
                if (repository_tags is not None or show_images or (inspect and not image_raw)) and not assets:
                    repo_names = [
                        str(item.get("name") or "").strip()
                        for item in nexus_repository_details
                        if str(item.get("format") or "").lower() == "docker" and str(item.get("name") or "").strip()
                    ]
                if repository_raw:
                    repo_names = [repository_raw]
                for repo_name in repo_names:
                    components, components_error = _fetch_nexus_components(
                        host,
                        port,
                        repo_name,
                        timeout,
                        headers=auth_headers,
                    )
                    if components_error and nexus_error is None:
                        nexus_error = components_error
                    if components_error:
                        component_errors[repo_name] = components_error
                    if components_error and repository_tag_errors is not None:
                        repository_tag_errors[repo_name] = components_error
                    if components is None:
                        continue
                    component_counts[repo_name] = _registry_inventory_count(
                        components, incomplete=bool(components_error)
                    )
                    if show_images or repository_tags is not None or (inspect and not image_raw):
                        repo_format = next(
                            (
                                str(item.get("format") or "").lower()
                                for item in nexus_repository_details
                                if item.get("name") == repo_name
                            ),
                            "",
                        )
                        if repo_format == "docker":
                            for component in components:
                                component_name = str(component.get("name") or "").strip()
                                component_tag = str(component.get("version") or "").strip()
                                if not component_name:
                                    continue
                                if show_images or (inspect and not image_raw):
                                    nexus_image_refs.append(
                                        f"{repo_name}/{_display_image(component_name, component_tag or '<untagged>')}"
                                    )
                                if repository_tags is not None and component_tag:
                                    key = f"{repo_name}/{component_name}"
                                    repository_tags.setdefault(key, []).append(component_tag)
                    if assets:
                        assets_accum.extend(_extract_nexus_assets(components))
                for repo_item in nexus_repository_details:
                    repo_name = str(repo_item.get("name") or "").strip()
                    if repo_name:
                        repo_item["components"] = component_counts.get(repo_name)
                        if repo_name in component_errors:
                            repo_item["components_partial"] = True
                            repo_item["components_error"] = component_errors[repo_name]
                if assets:
                    nexus_assets_list = assets_accum
                    _registry_inventory_issue(inventory_evidence, "nexus_assets", nexus_assets_list, nexus_error)
                if repository_tags is not None:
                    repository_tags = {name: sorted(set(tags)) for name, tags in sorted(repository_tags.items())}

            if not is_registry and not nexus_detected_service:
                return {
                    "timestamp": utc_now_iso(),
                    "host": host,
                    "port": port,
                    "is_registry": False,
                    "is_harbor": is_harbor,
                    "is_gitlab": is_gitlab,
                    "is_nexus": is_nexus,
                    "status": "not_registry",
                    "auth_required": None,
                    "provided_credentials": provided_credentials,
                    "provided_username": username,
                    "provided_password": password if provided_credentials else None,
                    "token_provided": token_provided,
                    "debug": debug,
                    "show_images": show_images,
                    "show_repositories": show_repositories,
                    "docker": docker,
                    "show_tags": show_tags,
                    "repository": repository_raw,
                    "tag": tag_raw,
                    "metadata": metadata,
                    "harbor": harbor,
                    "gitlab": gitlab,
                    "nexus": nexus,
                    "assets": assets,
                    "inspect": inspect,
                    "image": image_raw,
                    "download": download,
                    "image_count": None,
                    "images": None,
                    "images_error": None,
                    "harbor_info": harbor_info,
                    "harbor_projects": harbor_projects,
                    "harbor_repositories": harbor_repositories,
                    "harbor_artifacts": harbor_artifacts,
                    "harbor_error": harbor_error,
                    "gitlab_info": gitlab_info,
                    "gitlab_error": gitlab_error,
                    "gitlab_repositories": gitlab_repositories,
                    "gitlab_repository_details": gitlab_repository_details,
                    "selected_repository_tags": selected_repository_tags,
                    "repository_tags": repository_tags,
                    "repository_tag_errors": repository_tag_errors,
                    "metadata_result": metadata_result,
                    "nexus_info": nexus_info,
                    "nexus_repositories": nexus_repositories,
                    "nexus_repository_details": nexus_repository_details,
                    "nexus_assets": nexus_assets_list,
                    "nexus_error": nexus_error,
                    "inspections": None,
                    "inspection_error": None,
                    "download_result": None,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "probe_status": status,
                    "error": None,
                }

            if nexus_detected_service and not is_registry:
                auth_required = False
                nexus_anonymous = not (provided_credentials or token_provided) and nexus_error is None
                if not nexus_anonymous:
                    anonymous_info, anonymous_error = _fetch_nexus_info(host, port, timeout, headers={})
                    nexus_anonymous = anonymous_info is not None and anonymous_error is None
                auth_required = not nexus_anonymous
                state = (
                    "auth_required"
                    if nexus_error == "authentication required"
                    else ("open_no_auth" if nexus_anonymous else "valid_credentials")
                )
            else:
                auth_required = status == 401 or (status == 403 and unauthorized_body)
                anon_probe_status: int | None = None
                if status == 200 and (provided_credentials or token_provided):
                    # Re-probe /v2/ without credentials to distinguish "valid creds" from
                    # "server is anonymous and never checked what we sent". Without this
                    # distinction any bogus --username/--password against Docker Hub would
                    # be misreported as valid_credentials.
                    if anonymous_probe_status is not None:
                        anon_probe_status = int(anonymous_probe_status)
                    else:
                        anon_status, _anon_body, _anon_headers, anon_error = _http_request(
                            host, port, "GET", "/v2/", timeout, headers=None
                        )
                        if anon_error is None:
                            anon_probe_status = anon_status
                if status == 200 and not (provided_credentials or token_provided):
                    state = "open_no_auth"
                elif status == 200 and anon_probe_status == 200:
                    state = "open_no_auth"
                elif status == 200:
                    state = "valid_credentials"
                elif auth_required:
                    state = "auth_required"
                else:
                    state = "unknown_auth"

            repos: list[str] | None = None
            repo_tags_map: dict[str, list[str]] = {}
            image_refs: list[str] | None = None
            images_error: str | None = None
            can_access_registry_data = bool(is_registry and status == 200)

            if (
                (show_images or repository_tags is not None)
                and not can_access_registry_data
                and not nexus_detected_service
            ):
                images_error = "authentication required"

            # Catalog and per-repository tag enumeration can be very expensive
            # on production registries. Only perform it for actions that
            # explicitly need whole-registry inventory.
            need_catalog = can_access_registry_data and bool(
                show_images
                or repository_tags is not None
                or (inspect and image_raw is None)
                or (download and image_raw is None)
            )
            if need_catalog:
                repos, images_error = _fetch_registry_catalog(host, port, timeout, headers=auth_headers)
                repos = sorted(set(repos)) if repos is not None else None
                _registry_inventory_issue(inventory_evidence, "registry_repositories", repos, images_error)

            if can_access_registry_data:
                image_refs = None if need_catalog and repos is None else []
                if repos:
                    assert image_refs is not None
                    for repo in repos:
                        tags_list, tag_error = _fetch_repository_tags(host, port, repo, timeout, headers=auth_headers)
                        _registry_inventory_issue(inventory_evidence, f"tags:{repo}", tags_list, tag_error)
                        if tags_list is None:
                            if images_error is None and tag_error:
                                images_error = f"{repo}: {tag_error}"
                            if repository_tag_errors is not None and tag_error:
                                repository_tag_errors[repo] = tag_error
                            continue
                        if tag_error and images_error is None:
                            images_error = f"{repo}: {tag_error}"
                        if repository_tag_errors is not None and tag_error:
                            repository_tag_errors[repo] = tag_error
                        repo_tags_map[repo] = list(tags_list)
                        if repository_tags is not None:
                            repository_tags[repo] = sorted(set(tags_list))
                        if not tags_list:
                            if not tag_error:
                                image_refs.append(f"{repo}:<untagged>")
                            continue
                        for repo_tag in tags_list:
                            image_refs.append(_display_image(repo, repo_tag))
                image_refs = sorted(set(image_refs)) if image_refs is not None else None
                if is_gitlab is True and need_catalog:
                    gitlab_repositories = list(repos) if repos is not None else None
                    if "registry_repositories" in inventory_evidence:
                        inventory_evidence["gitlab_repositories"] = dict(inventory_evidence["registry_repositories"])
                    last_pushed_by_repo: dict[str, str] = {}
                    if gitlab:
                        for repo_name in gitlab_repositories or []:
                            latest_tag = _pick_latest_tag(repo_tags_map.get(repo_name) or [])
                            if not latest_tag:
                                continue
                            inspected_latest = _inspect_image(
                                host, port, repo_name, latest_tag, timeout, headers=auth_headers
                            )
                            created_raw = str(inspected_latest.get("created") or "").strip()
                            if created_raw:
                                last_pushed_by_repo[repo_name] = created_raw
                    gitlab_repository_details = (
                        _build_gitlab_repository_summaries(
                            gitlab_repositories,
                            repo_tags_map,
                            last_pushed_by_repo,
                        )
                        if gitlab_repositories is not None
                        else None
                    )

                if repository_raw:
                    if repository_raw in repo_tags_map:
                        selected_repository_tags = sorted(set(repo_tags_map.get(repository_raw) or []))
                        if f"tags:{repository_raw}" in inventory_evidence:
                            inventory_evidence["selected_repository_tags"] = dict(
                                inventory_evidence[f"tags:{repository_raw}"]
                            )
                    else:
                        tags_list, tag_error = _fetch_repository_tags(
                            host, port, repository_raw, timeout, headers=auth_headers
                        )
                        _registry_inventory_issue(inventory_evidence, "selected_repository_tags", tags_list, tag_error)
                        if tags_list is None:
                            if images_error is None and tag_error:
                                images_error = f"{repository_raw}: {tag_error}"
                        else:
                            selected_repository_tags = sorted(set(tags_list))
                            if tag_error and images_error is None:
                                images_error = f"{repository_raw}: {tag_error}"

                if metadata and repository_raw and tag_raw:
                    metadata_result = _inspect_image(host, port, repository_raw, tag_raw, timeout, headers=auth_headers)
            elif show_tags and repository_raw:
                selected_repository_tags = None
            if nexus_detected_service and not can_access_registry_data and show_images:
                image_refs = sorted(set(nexus_image_refs)) if nexus_repository_details is not None else None
                images_error = nexus_error
            if metadata and repository_raw and tag_raw and not can_access_registry_data:
                if nexus_detected_service:
                    metadata_result = _inspect_nexus_rest_image(
                        host, port, repository_raw, tag_raw, timeout, headers=auth_headers
                    )
                else:
                    metadata_result = {
                        "image": _display_image(repository_raw, tag_raw),
                        "repository": repository_raw,
                        "reference": tag_raw,
                        "error": "cannot fetch metadata without registry access",
                    }

            # Deep Harbor parsing is enabled only with --harbor.
            if harbor and (show_images or repository_tags is not None) and is_harbor is True:
                legacy_options = (
                    {"legacy": True} if re.match(r"v?1\.", str((harbor_info or {}).get("harbor_version") or "")) else {}
                )
                harbor_projects, harbor_error_projects = _fetch_harbor_projects(
                    host, port, timeout, headers=auth_headers, **legacy_options
                )
                if harbor_error_projects and harbor_error is None:
                    harbor_error = harbor_error_projects
                _registry_inventory_issue(inventory_evidence, "harbor_projects", harbor_projects, harbor_error_projects)

                repos_accum: list[str] = []
                artifacts_accum: list[str] = []
                repository_errors: list[str] = []
                artifact_errors: list[str] = []
                for project_name in harbor_projects or []:
                    project_repos, project_error = _fetch_harbor_repositories(
                        host,
                        port,
                        project_name,
                        timeout,
                        headers=auth_headers,
                        **legacy_options,
                    )
                    if project_error and harbor_error is None:
                        harbor_error = project_error
                    if project_error:
                        repository_errors.append(f"{project_name}: {project_error}")
                    for repo_name in project_repos or []:
                        repos_accum.append(repo_name)
                        artifacts, artifacts_error = _fetch_harbor_artifacts(
                            host,
                            port,
                            project_name,
                            repo_name,
                            timeout,
                            headers=auth_headers,
                            **legacy_options,
                        )
                        if artifacts_error and harbor_error is None:
                            harbor_error = artifacts_error
                        if artifacts_error:
                            artifact_errors.append(f"{project_name}/{repo_name}: {artifacts_error}")
                        artifacts_accum.extend(artifacts or [])
                        if repository_tags is not None:
                            tags = [
                                artifact.split("@", 1)[0][len(repo_name) + 1 :]
                                for artifact in artifacts or []
                                if artifact.startswith(f"{repo_name}:")
                            ]
                            repository_tags[repo_name] = sorted(set(repository_tags.get(repo_name, []) + tags))
                            if artifacts_error and repository_tag_errors is not None:
                                repository_tag_errors[repo_name] = artifacts_error
                harbor_repositories = sorted(set(repos_accum)) if harbor_projects is not None else None
                harbor_artifacts = sorted(set(artifacts_accum)) if harbor_projects is not None else None
                upstream_errors = ([harbor_error_projects] if harbor_error_projects else []) + repository_errors
                _registry_inventory_issue(
                    inventory_evidence, "harbor_repositories", harbor_repositories, "; ".join(upstream_errors) or None
                )
                _registry_inventory_issue(
                    inventory_evidence,
                    "harbor_artifacts",
                    harbor_artifacts,
                    "; ".join(upstream_errors + artifact_errors) or None,
                )
                if repository_tags is not None and repository_tags and harbor_error is None:
                    images_error = None

            inspections: list[dict[str, Any]] | None = None
            inspection_error: str | None = None
            inspect_needed = inspect or bool(download)
            if inspect_needed:
                nexus_rest_inspect = bool(nexus_detected_service and inspect)
                if not can_access_registry_data and not nexus_rest_inspect:
                    inspection_error = "cannot inspect images without registry access"
                else:
                    inspect_targets: list[tuple[str, str]] = []
                    if image_raw:
                        repo, ref = _split_image_reference(image_raw)
                        if not repo or not ref:
                            inspection_error = f"invalid --image value: {image_raw}"
                        else:
                            inspect_targets.append((repo, ref))
                    else:
                        available_refs = image_refs if can_access_registry_data else sorted(set(nexus_image_refs))
                        if not available_refs:
                            inspection_error = "no images discovered for inspection"
                        else:
                            for image_ref in available_refs[:_REGISTRY_MAX_INSPECT_IMAGES]:
                                repo, ref = _split_image_reference(image_ref)
                                if repo and ref:
                                    inspect_targets.append((repo, ref))
                            if len(available_refs) > _REGISTRY_MAX_INSPECT_IMAGES and inspection_error is None:
                                inspection_error = (
                                    f"inspect list truncated to first {_REGISTRY_MAX_INSPECT_IMAGES} images "
                                    f"(found {len(available_refs)})"
                                )

                    inspections = []
                    for repo, ref in inspect_targets:
                        if nexus_rest_inspect and not can_access_registry_data:
                            inspected = _inspect_nexus_rest_image(host, port, repo, ref, timeout, headers=auth_headers)
                        else:
                            inspected = _inspect_image(host, port, repo, ref, timeout, headers=auth_headers)
                        inspections.append(inspected)

            download_result: dict[str, Any] | None = None
            if download:
                if not image_raw:
                    download_result = {"status": "fail", "error": "--download requires --image"}
                elif not can_access_registry_data:
                    download_result = {"status": "fail", "error": "registry access denied"}
                else:
                    selected_inspect: dict[str, Any] | None = None
                    if inspections:
                        selected_inspect = inspections[0]
                    elif image_raw:
                        repo, ref = _split_image_reference(image_raw)
                        if repo and ref:
                            selected_inspect = _inspect_image(host, port, repo, ref, timeout, headers=auth_headers)
                    if selected_inspect is None:
                        download_result = {"status": "fail", "error": "failed to prepare image metadata"}
                    elif selected_inspect.get("error"):
                        download_result = {"status": "fail", "error": str(selected_inspect.get("error"))}
                    else:
                        download_result = _download_image(
                            host,
                            port,
                            timeout,
                            headers=auth_headers,
                            inspect_data=selected_inspect,
                            download_dir=download_dir,
                            console=console,
                        )

            if need_catalog or nexus_detected_service and show_images:
                _registry_inventory_issue(inventory_evidence, "images", image_refs, images_error)
            if nexus and assets and is_nexus is True and nexus_assets_list is None:
                if nexus_repository_details == [] and "nexus_repository_details" not in inventory_evidence:
                    nexus_assets_list = []
                else:
                    _registry_inventory_issue(
                        inventory_evidence, "nexus_assets", None, nexus_error or "asset catalogue not reached"
                    )
            return {
                "timestamp": utc_now_iso(),
                "host": host,
                "port": port,
                "is_registry": bool(is_registry or nexus_detected_service),
                "is_harbor": is_harbor,
                "is_gitlab": is_gitlab,
                "is_nexus": is_nexus,
                "status": state,
                "auth_required": auth_required if state != "unknown_auth" else None,
                "provided_credentials": provided_credentials,
                "provided_username": username,
                "provided_password": password if provided_credentials else None,
                "token_provided": token_provided,
                "debug": debug,
                "show_images": show_images,
                "show_repositories": show_repositories,
                "docker": docker,
                "show_tags": show_tags,
                "repository": repository_raw,
                "tag": tag_raw,
                "metadata": metadata,
                "harbor": harbor,
                "gitlab": gitlab,
                "nexus": nexus,
                "assets": assets,
                "inspect": inspect,
                "image": image_raw,
                "download": download,
                "image_count": _registry_inventory_count(image_refs, incomplete="images" in inventory_evidence)
                if (need_catalog or nexus_detected_service and show_images)
                else None,
                # Keep full list only when it may be rendered/used directly.
                "images": image_refs if (show_images or inspect or (download and image_raw is None)) else None,
                "images_error": images_error,
                "harbor_info": harbor_info,
                "harbor_project_count": _registry_inventory_count(
                    harbor_projects, incomplete="harbor_projects" in inventory_evidence
                ),
                "harbor_projects": harbor_projects,
                "harbor_repositories": harbor_repositories,
                "harbor_artifacts": harbor_artifacts,
                "harbor_error": harbor_error,
                "gitlab_info": gitlab_info,
                "gitlab_repository_count": _registry_inventory_count(
                    gitlab_repositories, incomplete="gitlab_repositories" in inventory_evidence
                ),
                "gitlab_error": gitlab_error,
                "gitlab_repositories": gitlab_repositories,
                "gitlab_repository_details": gitlab_repository_details,
                "selected_repository_tags": selected_repository_tags,
                "repository_tags": repository_tags,
                "repository_tag_errors": repository_tag_errors,
                "metadata_result": metadata_result,
                "nexus_info": nexus_info,
                "nexus_repository_count": _registry_inventory_count(
                    nexus_repository_details, incomplete="nexus_repository_details" in inventory_evidence
                ),
                "nexus_repositories": nexus_repositories if show_repositories else None,
                "nexus_repository_details": nexus_repository_details if show_repositories else None,
                "nexus_assets": nexus_assets_list,
                "nexus_error": nexus_error,
                "inspections": inspections,
                "inspection_error": inspection_error,
                "download_result": download_result,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "probe_status": status,
                "error": None
                if state in {"open_no_auth", "valid_credentials"}
                else ("authentication required" if state == "auth_required" else None),
                **({"inventory_evidence": inventory_evidence} if inventory_evidence else {}),
            }
        except (OSError, TimeoutError, ValueError) as exc:
            last_error = _friendly_error_from_exception(exc)
            if attempt >= attempts - 1:
                break
            time.sleep(_retry_delay(attempt))

    return {
        "timestamp": utc_now_iso(),
        "host": host,
        "port": port,
        "is_registry": False,
        "is_harbor": None,
        "is_gitlab": None,
        "is_nexus": None,
        "status": "fail",
        "auth_required": None,
        "provided_credentials": provided_credentials,
        "provided_username": username,
        "provided_password": password if provided_credentials else None,
        "token_provided": token_provided,
        "debug": debug,
        "show_images": show_images,
        "show_repositories": show_repositories,
        "docker": docker,
        "show_tags": show_tags,
        "repository": repository_raw,
        "tag": tag_raw,
        "metadata": metadata,
        "harbor": harbor,
        "gitlab": gitlab,
        "nexus": nexus,
        "assets": assets,
        "inspect": inspect,
        "image": image_raw,
        "download": download,
        "image_count": None,
        "images": None,
        "images_error": None,
        "harbor_info": None,
        "harbor_projects": None,
        "harbor_repositories": None,
        "harbor_artifacts": None,
        "harbor_error": None,
        "gitlab_info": None,
        "gitlab_error": None,
        "gitlab_repositories": None,
        "gitlab_repository_details": None,
        "selected_repository_tags": None,
        "repository_tags": None,
        "repository_tag_errors": None,
        "metadata_result": None,
        "nexus_info": None,
        "nexus_repositories": None,
        "nexus_repository_details": None,
        "nexus_assets": None,
        "nexus_error": None,
        "inspections": None,
        "inspection_error": None,
        "download_result": None,
        "elapsed_ms": None,
        "probe_status": None,
        "error": last_error or "connection failed",
    }


def _call_audit_registry_host_with_thread_debug(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    username: str | None,
    password: str | None,
    token: str | None,
    docker: bool,
    show_images: bool,
    show_tags: bool,
    repository: str | None,
    tag: str | None,
    metadata: bool,
    harbor: bool,
    gitlab: bool,
    nexus: bool,
    assets: bool,
    inspect: bool,
    image: str | None,
    download: bool,
    download_dir: str,
    console: Console,
    debug: bool,
    run_deep_checks: bool,
    debug_emit: Callable[[str], None] | None,
    show_repositories: bool = False,
) -> dict[str, Any]:
    def _invoke() -> dict[str, Any]:
        try:
            return _audit_registry_host(
                host,
                port,
                timeout,
                retries,
                username=username,
                password=password,
                token=token,
                docker=docker,
                show_images=show_images,
                show_repositories=show_repositories,
                show_tags=show_tags,
                repository=repository,
                tag=tag,
                metadata=metadata,
                harbor=harbor,
                gitlab=gitlab,
                nexus=nexus,
                assets=assets,
                inspect=inspect,
                image=image,
                download=download,
                download_dir=download_dir,
                console=console,
                debug=debug,
                run_deep_checks=run_deep_checks,
            )
        except TypeError as exc:
            if not is_signature_compat_typeerror(exc, expected_keywords={"debug", "run_deep_checks"}):
                raise
            return _audit_registry_host(
                host,
                port,
                timeout,
                retries,
                username=username,
                password=password,
                token=token,
                docker=docker,
                show_images=show_images,
                show_repositories=show_repositories,
                show_tags=show_tags,
                repository=repository,
                tag=tag,
                metadata=metadata,
                harbor=harbor,
                gitlab=gitlab,
                nexus=nexus,
                assets=assets,
                inspect=inspect,
                image=image,
                download=download,
                download_dir=download_dir,
                console=console,
                debug=debug,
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


def _audit_registry_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    username: str | None,
    password: str | None,
    token: str | None,
    docker: bool,
    show_images: bool,
    show_tags: bool,
    repository: str | None,
    tag: str | None,
    metadata: bool,
    harbor: bool,
    gitlab: bool,
    nexus: bool,
    assets: bool,
    inspect: bool,
    image: str | None,
    download: bool,
    download_dir: str,
    console: Console,
    debug: bool,
    run_deep_checks: bool = True,
    show_repositories: bool = False,
) -> dict[str, Any]:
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
        emitter = _get_thread_debug_emitter()
        if emitter is not None:
            emitter(debug_line)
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
        _debug(f"attempt={attempt + 1}/{attempts} start timeout={timeout}s")
        stage1_started = time.monotonic()
        detect_record = _audit_registry_host_core(
            host,
            port,
            timeout,
            0,
            username=username,
            password=password,
            token=token,
            docker=False,
            show_images=False,
            show_tags=False,
            repository=repository,
            tag=tag,
            metadata=False,
            harbor=False,
            gitlab=False,
            nexus=False,
            assets=False,
            inspect=False,
            image=image,
            download=False,
            download_dir=download_dir,
            console=console,
            debug=debug,
            detect_nexus=nexus,
        )
        status = str(detect_record.get("status") or "fail")
        if status in {"fail", "not_registry"}:
            _stage_trace(
                _STAGE_DETECT_PROTOCOL,
                attempt=attempt + 1,
                started_at=stage1_started,
                result=status,
                error=str(detect_record.get("error") or "").strip() or None,
            )
            if status == "fail":
                last_error = str(detect_record.get("error") or "connection failed")
                if attempt < attempts - 1:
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
            return _record(detect_record, attempts_done=attempt + 1, max_attempts=attempts)
        _stage_trace(
            _STAGE_DETECT_PROTOCOL,
            attempt=attempt + 1,
            started_at=stage1_started,
            result="ok",
            error=None,
        )

        stage2_started = time.monotonic()
        _stage_trace(
            _STAGE_AUTH_INFERENCE,
            attempt=attempt + 1,
            started_at=stage2_started,
            result=status,
            error=str(detect_record.get("error") or "").strip() or None,
        )

        if not run_deep_checks:
            _debug(f"attempt={attempt + 1}/{attempts} detect-only result={status}")
            return _record(detect_record, attempts_done=attempt + 1, max_attempts=attempts)

        if status not in {"open_no_auth", "valid_credentials"}:
            return _record(detect_record, attempts_done=attempt + 1, max_attempts=attempts)

        stage3_started = time.monotonic()
        _stage_trace(
            _STAGE_ACCESS_CAPABILITIES,
            attempt=attempt + 1,
            started_at=stage3_started,
            result="ok",
            error=None,
        )

        stage4_started = time.monotonic()
        deep_record = _audit_registry_host_core(
            host,
            port,
            timeout,
            0,
            username=username,
            password=password,
            token=token,
            docker=docker,
            show_images=show_images,
            show_repositories=show_repositories,
            show_tags=show_tags,
            repository=repository,
            tag=tag,
            metadata=metadata,
            harbor=harbor,
            gitlab=gitlab,
            nexus=nexus,
            assets=assets,
            inspect=inspect,
            image=image,
            download=download,
            download_dir=download_dir,
            console=console,
            debug=debug,
        )
        deep_status = str(deep_record.get("status") or "fail")
        deep_error = str(deep_record.get("error") or "").strip() or None
        if deep_status == "fail":
            _stage_trace(
                _STAGE_DATA,
                attempt=attempt + 1,
                started_at=stage4_started,
                result="fail",
                error=deep_error,
            )
            last_error = deep_error or "deep stage failed"
            if attempt < attempts - 1:
                delay = _retry_delay(attempt)
                _debug_retry_decision(
                    _STAGE_DATA,
                    attempt=attempt + 1,
                    max_attempts=attempts,
                    delay_s=delay,
                    reason=last_error,
                )
                time.sleep(delay)
                continue
            return _record(deep_record, attempts_done=attempt + 1, max_attempts=attempts)

        _stage_trace(
            _STAGE_DATA,
            attempt=attempt + 1,
            started_at=stage4_started,
            result="ok",
            error=None,
        )
        return _record(deep_record, attempts_done=attempt + 1, max_attempts=attempts)

    return _record(
        {
            "timestamp": utc_now_iso(),
            "host": host,
            "port": port,
            "is_registry": False,
            "is_harbor": None,
            "is_gitlab": None,
            "is_nexus": None,
            "status": "fail",
            "auth_required": None,
            "provided_credentials": username is not None and password is not None,
            "provided_username": username,
            "provided_password": password if username is not None and password is not None else None,
            "token_provided": bool(token),
            "debug": debug,
            "show_images": show_images,
            "show_repositories": show_repositories,
            "docker": docker,
            "show_tags": show_tags,
            "repository": str(repository or "").strip() or None,
            "tag": str(tag or "").strip() or None,
            "metadata": metadata,
            "harbor": harbor,
            "gitlab": gitlab,
            "nexus": nexus,
            "assets": assets,
            "inspect": inspect,
            "image": str(image or "").strip() or None,
            "download": download,
            "image_count": None,
            "images": None,
            "images_error": None,
            "harbor_info": None,
            "harbor_projects": None,
            "harbor_repositories": None,
            "harbor_artifacts": None,
            "harbor_error": None,
            "gitlab_info": None,
            "gitlab_error": None,
            "gitlab_repositories": None,
            "gitlab_repository_details": None,
            "selected_repository_tags": None,
            "repository_tags": None,
            "repository_tag_errors": None,
            "metadata_result": None,
            "nexus_info": None,
            "nexus_repositories": None,
            "nexus_repository_details": None,
            "nexus_assets": None,
            "nexus_error": None,
            "inspections": None,
            "inspection_error": None,
            "download_result": None,
            "elapsed_ms": None,
            "probe_status": None,
            "error": _friendly_error_text(last_error or "connection failed"),
        },
        attempts_done=attempts,
        max_attempts=attempts,
    )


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
        "auth_required",
        "image_count",
        "show_repositories",
        "images",
        "images_error",
        "harbor_info",
        "harbor_projects",
        "harbor_repositories",
        "harbor_artifacts",
        "harbor_error",
        "gitlab_info",
        "gitlab_error",
        "gitlab_repositories",
        "gitlab_repository_details",
        "selected_repository_tags",
        "repository_tags",
        "repository_tag_errors",
        "metadata_result",
        "nexus_info",
        "nexus_repositories",
        "nexus_repository_details",
        "nexus_assets",
        "nexus_error",
        "inspections",
        "inspection_error",
        "download_result",
        "elapsed_ms",
        "probe_status",
        "error",
        "attempts",
        "max_attempts",
        "stages",
        "stage_failed_at",
        "stage_durations_ms",
        "stage_attempts",
    )
    for field in deep_fields:
        merged[field] = deep_record.get(field)
    return merged


def _nxc_prefix(record: dict[str, Any]) -> str:
    host = _clip(str(record.get("host") or "-"), 64)
    port = str(record.get("port") or "-")
    tag = str(record.get("module") or record.get("service") or "registry").upper()
    return f"{tag:<16}\t{host}\t{port}\t"


def _with_optional_images(record: dict[str, Any], message: str) -> str:
    return f"{message} (images:{format_count_value(record.get('image_count'))})"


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
                "service": record.get("service") or "registry",
                "detected": bool(record.get("is_registry")),
                "auth_required": auth_required_value,
            },
            ensure_ascii=False,
        )
    service_label = "Docker Registry Service"
    if record.get("is_gitlab") is True:
        service_label = "GitLab Container Registry (Docker Registry v2)"
    elif record.get("is_harbor") is True:
        service_label = "Harbor Registry (Docker Registry v2)"
    elif record.get("is_nexus") is True:
        service_label = "Nexus Repository"
    return f"{_nxc_prefix(record)} [*] {service_label} (auth required:{auth_required_text})"


def _format_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        return json.dumps(record, ensure_ascii=False)

    prefix = _nxc_prefix(record)
    status = str(record.get("status") or "fail")
    err = _clip(str(record.get("error") or "-"), 96)

    if status == "open_no_auth":
        return ""

    if status == "valid_credentials":
        if record.get("token_provided"):
            return _with_optional_images(record, f"{prefix} [+] token auth")
        username = str(record.get("provided_username") or "user").strip() or "user"
        provided_password = record.get("provided_password")
        password_text = "<empty>" if provided_password == "" else str(provided_password or "")
        return _with_optional_images(record, f"{prefix} [+] {username}:{password_text}")

    if status == "auth_required":
        if record.get("token_provided"):
            line = f"{prefix} [-] token auth"
        elif record.get("provided_credentials"):
            username = str(record.get("provided_username") or "user").strip() or "user"
            provided_password = record.get("provided_password")
            password_text = "<empty>" if provided_password == "" else str(provided_password or "")
            line = f"{prefix} [-] {username}:{password_text}"
        else:
            return ""  # The service line already says auth required:True.
        return line

    if status == "not_registry":
        line = f"{prefix} [-] not a Docker Registry v2 endpoint"
        probe_status = record.get("probe_status")
        if isinstance(probe_status, int) and probe_status > 0:
            return f"{line} (status:{probe_status})"
        return line

    if status == "unknown_auth":
        if record.get("provided_credentials") or record.get("token_provided"):
            return ""  # Inconclusive attempts stay in debug and JSON, not in ordinary TXT.
        line = f"{prefix} [!] auth status unknown"
        if err != "-":
            return f"{line} err={err}"
        return line

    line = f"{prefix} [!] connection failed"
    if err != "-":
        return f"{line} err={err}"
    return line


def _format_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    debug = bool(record.get("debug"))
    is_registry = bool(record.get("is_registry"))
    show_images = bool(record.get("show_images")) and is_registry
    show_repositories = bool(record.get("show_repositories")) and is_registry
    show_tags = bool(record.get("show_tags")) and is_registry
    repository_raw = str(record.get("repository") or "").strip()
    tag_raw = str(record.get("tag") or "").strip()
    metadata_enabled = bool(record.get("metadata")) and is_registry
    harbor = bool(record.get("harbor"))
    gitlab = bool(record.get("gitlab"))
    nexus = bool(record.get("nexus"))
    assets_enabled = bool(record.get("assets")) and bool(record.get("nexus"))
    inspect = bool(record.get("inspect"))
    download = bool(record.get("download"))
    image_raw = str(record.get("image") or "").strip()
    targeted_repo_lookup = bool(repository_raw and (show_tags or metadata_enabled))
    targeted_image_lookup = bool(image_raw and (inspect or download))
    # Explicit list flags still render their inventory when combined with a
    # selector for a deeper action.
    suppress_vendor_inventory = (targeted_repo_lookup or targeted_image_lookup) and not (
        show_repositories or show_images
    )

    images_raw = record.get("images")
    images = [str(item) for item in images_raw] if isinstance(images_raw, list) else []
    images_error = str(record.get("images_error") or "").strip()

    harbor_info = record.get("harbor_info")
    harbor_projects_raw = record.get("harbor_projects")
    harbor_repositories_raw = record.get("harbor_repositories")
    harbor_artifacts_raw = record.get("harbor_artifacts")
    harbor_projects = [str(item) for item in harbor_projects_raw] if isinstance(harbor_projects_raw, list) else []
    harbor_repositories = (
        [str(item) for item in harbor_repositories_raw] if isinstance(harbor_repositories_raw, list) else []
    )
    harbor_artifacts = [str(item) for item in harbor_artifacts_raw] if isinstance(harbor_artifacts_raw, list) else []
    harbor_error = str(record.get("harbor_error") or "").strip()
    is_harbor = record.get("is_harbor")
    gitlab_info = record.get("gitlab_info")
    gitlab_error = str(record.get("gitlab_error") or "").strip()
    gitlab_repositories_raw = record.get("gitlab_repositories")
    gitlab_repositories = (
        [str(item) for item in gitlab_repositories_raw] if isinstance(gitlab_repositories_raw, list) else []
    )
    gitlab_repository_details_raw = record.get("gitlab_repository_details")
    gitlab_repository_details = (
        [item for item in gitlab_repository_details_raw if isinstance(item, dict)]
        if isinstance(gitlab_repository_details_raw, list)
        else []
    )
    selected_repository_tags_raw = record.get("selected_repository_tags")
    selected_repository_tags = (
        [str(item) for item in selected_repository_tags_raw] if isinstance(selected_repository_tags_raw, list) else []
    )
    repository_tags_raw = record.get("repository_tags")
    repository_tags = (
        {str(name): [str(tag) for tag in tags] for name, tags in repository_tags_raw.items() if isinstance(tags, list)}
        if isinstance(repository_tags_raw, dict)
        else None
    )
    repository_tag_errors_raw = record.get("repository_tag_errors")
    repository_tag_errors = (
        {str(name): str(error) for name, error in repository_tag_errors_raw.items()}
        if isinstance(repository_tag_errors_raw, dict)
        else {}
    )
    metadata_result = record.get("metadata_result") if isinstance(record.get("metadata_result"), dict) else None
    is_gitlab = record.get("is_gitlab")
    nexus_info = record.get("nexus_info")
    nexus_repositories_raw = record.get("nexus_repositories")
    nexus_repositories = (
        [str(item) for item in nexus_repositories_raw] if isinstance(nexus_repositories_raw, list) else []
    )
    nexus_repository_details_raw = record.get("nexus_repository_details")
    nexus_repository_details = (
        [item for item in nexus_repository_details_raw if isinstance(item, dict)]
        if isinstance(nexus_repository_details_raw, list)
        else []
    )
    nexus_assets_raw = record.get("nexus_assets")
    nexus_assets = (
        [item for item in nexus_assets_raw if isinstance(item, dict)] if isinstance(nexus_assets_raw, list) else []
    )
    asset_selector = str(record.get("asset") or "").strip()
    asset_error = str(record.get("asset_error") or "").strip()
    nexus_error = str(record.get("nexus_error") or "").strip()
    is_nexus = record.get("is_nexus")

    inspections_raw = record.get("inspections")
    inspections = (
        [item for item in inspections_raw if isinstance(item, dict)] if isinstance(inspections_raw, list) else []
    )
    inspection_error = str(record.get("inspection_error") or "").strip()

    download_result = record.get("download_result") if isinstance(record.get("download_result"), dict) else None

    if output_format == "json":
        payloads: list[str] = []
        if show_images:
            payloads.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "images",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "images": images,
                        "error": images_error or None,
                    },
                    ensure_ascii=False,
                )
            )
        if show_tags and not repository_raw:
            payloads.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "tags",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "repositories": repository_tags,
                        "repository_errors": repository_tag_errors,
                        "error": images_error or nexus_error or harbor_error or None,
                    },
                    ensure_ascii=False,
                )
            )
        payloads.append(
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "harbor",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "is_harbor": is_harbor,
                    "deep": harbor,
                    "info": harbor_info,
                    "projects": harbor_projects,
                    "repositories": harbor_repositories,
                    "artifacts": harbor_artifacts,
                    "error": harbor_error or None,
                },
                ensure_ascii=False,
            )
        )
        payloads.append(
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "gitlab",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "is_gitlab": is_gitlab,
                    "deep": gitlab,
                    "info": gitlab_info,
                    "repositories": gitlab_repositories,
                    "repository_details": gitlab_repository_details,
                    "selected_repository_tags": selected_repository_tags if show_tags else None,
                    "metadata": metadata_result if metadata_enabled else None,
                    "error": gitlab_error or None,
                },
                ensure_ascii=False,
            )
        )
        payloads.append(
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "nexus",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "is_nexus": is_nexus,
                    "deep": nexus,
                    "info": nexus_info,
                    "repositories": nexus_repositories,
                    "repository_details": nexus_repository_details,
                    "assets": nexus_assets if assets_enabled else None,
                    "asset": asset_selector or None,
                    "asset_error": asset_error or None,
                    "error": nexus_error or None,
                },
                ensure_ascii=False,
            )
        )
        if inspect:
            payloads.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "inspect",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "image": image_raw or None,
                        "inspections": inspections,
                        "error": inspection_error or None,
                    },
                    ensure_ascii=False,
                )
            )
        if download and download_result is not None:
            payloads.append(
                json.dumps(
                    {
                        "timestamp": record.get("timestamp"),
                        "type": "download",
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "result": download_result,
                    },
                    ensure_ascii=False,
                )
            )
        return payloads

    prefix = _nxc_prefix(record)
    lines: list[str] = []

    # Auth can gate the deep stage before it populates images_error. In that
    # case an empty inventory is not evidence that the registry has no images.
    images_blocked_by_auth = not images and (
        record.get("status") == "auth_required" or images_error == "authentication required"
    )
    if show_images and not images_blocked_by_auth:
        lines.append(f"{prefix} [*] Images Enumeration")
        if images:
            for item in images:
                lines.append(f"{prefix} {item}")
            if images_error:
                lines.append(f"{prefix} [-] {images_error}")
        elif images_error:
            lines.append(f"{prefix} [-] {images_error}")
        elif _registry_inventory_partial(record, "images"):
            lines.append(f"{prefix} [-] {_registry_inventory_error(record, 'images')}")
        else:
            lines.append(f"{prefix} <no images>")

    show_harbor_presence = bool(harbor or (debug and (is_registry or is_harbor is True or harbor_error)))
    if show_harbor_presence and is_harbor is True:
        version = ""
        if isinstance(harbor_info, dict):
            version = str(harbor_info.get("harbor_version") or harbor_info.get("version") or "").strip()
        if version:
            lines.append(f"{prefix} [*] Harbor detected version={version}")
        else:
            lines.append(f"{prefix} [*] Harbor detected")
        if harbor and show_images and not suppress_vendor_inventory:
            if harbor_projects:
                lines.append(f"{prefix} [*] Harbor Projects Enumeration")
                for item in harbor_projects:
                    lines.append(f"{prefix} {item}")
            if harbor_repositories:
                lines.append(f"{prefix} [*] Harbor Repositories Enumeration")
                for item in harbor_repositories:
                    lines.append(f"{prefix} {item}")
            if harbor_artifacts:
                lines.append(f"{prefix} [*] Harbor Artifacts Enumeration")
                for item in harbor_artifacts:
                    lines.append(f"{prefix} {item}")
        if harbor and harbor_error:
            lines.append(f"{prefix} [-] {harbor_error}")
    elif show_harbor_presence and is_harbor is False:
        if debug:
            lines.append(f"{prefix} [*] Harbor API not detected")
    elif show_harbor_presence and harbor_error:
        lines.append(f"{prefix} [!] Harbor presence unknown: {harbor_error}")

    show_gitlab_presence = bool(gitlab or (debug and (is_registry or is_gitlab is True or gitlab_error)))
    if show_gitlab_presence and is_gitlab is True:
        challenge_parts: list[str] = []
        if isinstance(gitlab_info, dict):
            service = str(gitlab_info.get("service") or "").strip()
            realm = str(gitlab_info.get("realm") or "").strip()
            if service:
                challenge_parts.append(f"service={service}")
            if realm:
                challenge_parts.append(f"realm={realm}")
        if challenge_parts:
            lines.append(f"{prefix} [*] GitLab Container Registry detected ({', '.join(challenge_parts)})")
        else:
            lines.append(f"{prefix} [*] GitLab Container Registry detected")
        if gitlab and isinstance(gitlab_info, dict):
            probe_status = str(gitlab_info.get("token_probe_status") or "").strip()
            if probe_status:
                extra = ""
                probe_http_status = gitlab_info.get("token_probe_http_status")
                if isinstance(probe_http_status, int):
                    extra = f" http={probe_http_status}"
                lines.append(f"{prefix} [*] GitLab token probe status={probe_status}{extra}")
            probe_error = str(gitlab_info.get("token_probe_error") or "").strip()
            if probe_error:
                lines.append(f"{prefix} [-] {probe_error}")
            if show_images and not suppress_vendor_inventory and gitlab_repository_details:
                lines.append(f"{prefix} [*] GitLab Repositories Enumeration")
                for gitlab_repo in gitlab_repository_details:
                    repo_name = str(gitlab_repo.get("repository") or "").strip() or "-"
                    tags_count = gitlab_repo.get("tags_count")
                    latest_tag = str(gitlab_repo.get("latest_tag") or "").strip() or "-"
                    last_pushed = str(gitlab_repo.get("last_pushed") or "").strip() or "-"
                    tags_count_text = format_count_value(tags_count)
                    lines.append(
                        f"{prefix} {repo_name} (tags:{tags_count_text}) (latest:{latest_tag}) (last pushed:{last_pushed})"
                    )
            elif show_images and not suppress_vendor_inventory and gitlab_repositories:
                lines.append(f"{prefix} [*] GitLab Repositories Enumeration")
                for item in gitlab_repositories:
                    lines.append(f"{prefix} {item}")
            elif show_images and not suppress_vendor_inventory and images_error:
                lines.append(f"{prefix} [-] GitLab repositories unavailable: {images_error}")
            elif show_images and not suppress_vendor_inventory and record.get("status") != "auth_required":
                lines.append(f"{prefix} [*] GitLab Repositories Enumeration")
                lines.append(f"{prefix} <no repositories>")
    elif show_gitlab_presence and is_gitlab is False:
        if debug:
            lines.append(f"{prefix} [*] GitLab Container Registry not detected")
    elif show_gitlab_presence and gitlab_error:
        lines.append(f"{prefix} [!] GitLab presence unknown: {gitlab_error}")

    if show_tags and repository_raw:
        lines.append(f"{prefix} [*] Tags Enumeration {repository_raw}")
        if selected_repository_tags:
            for item in selected_repository_tags:
                lines.append(f"{prefix} {item}")
        elif images_error:
            lines.append(f"{prefix} [-] {repository_raw}: {images_error}")
        else:
            lines.append(f"{prefix} <no tags>")
    elif show_tags:
        names = sorted(set(repository_tags or {}) | set(repository_tag_errors))
        if names:
            for name in names:
                tags = (repository_tags or {}).get(name, [])
                lines.append(f"{prefix} [*] Tags Enumeration {name}")
                for item in tags:
                    lines.append(f"{prefix} {item}")
                if name in repository_tag_errors:
                    lines.append(f"{prefix} [-] {name}: {repository_tag_errors[name]}")
                elif not tags:
                    lines.append(f"{prefix} <no tags>")
        if (images_error or nexus_error or harbor_error) and not repository_tag_errors:
            lines.append(f"{prefix} [-] Tags enumeration partial: {images_error or nexus_error or harbor_error}")
        elif not names:
            lines.append(f"{prefix} [*] Tags Enumeration (repositories:0)")

    if metadata_enabled and repository_raw and tag_raw:
        image_display = _display_image(repository_raw, tag_raw)
        if metadata_result is None:
            lines.append(f"{prefix} [-] Metadata unavailable for {image_display}")
        else:
            metadata_error = str(metadata_result.get("error") or "").strip()
            if metadata_error:
                lines.append(f"{prefix} [-] Metadata {image_display} err={metadata_error}")
            else:
                lines.append(f"{prefix} [*] Metadata {image_display}")
                env_values = metadata_result.get("env")
                if isinstance(env_values, list):
                    lines.append(f"{prefix} [*] ENV")
                    for env_item in env_values:
                        lines.append(f"{prefix} {env_item}")
                labels = metadata_result.get("labels")
                if isinstance(labels, list):
                    lines.append(f"{prefix} [*] Labels")
                    for label_item in labels:
                        lines.append(f"{prefix} {label_item}")
                cmd_items = metadata_result.get("cmd")
                if isinstance(cmd_items, list):
                    lines.append(f"{prefix} [*] CMD")
                    if cmd_items:
                        lines.append(f"{prefix} {' '.join(str(item) for item in cmd_items)}")
                    else:
                        lines.append(f"{prefix} <empty>")
                suspicious = metadata_result.get("suspicious")
                if isinstance(suspicious, list) and suspicious:
                    lines.append(f"{prefix} [!] Possible Secret Indicators")
                    for suspicious_item in suspicious:
                        lines.append(f"{prefix} {suspicious_item}")

    show_nexus_presence = bool(nexus or (debug and (is_registry or is_nexus is True or nexus_error)))
    if show_nexus_presence and is_nexus is True:
        nexus_version = ""
        if isinstance(nexus_info, dict):
            nexus_version = str(
                nexus_info.get("version") or nexus_info.get("release") or nexus_info.get("editionLong") or ""
            ).strip()
        if nexus_version:
            lines.append(f"{prefix} [*] Nexus Repository detected version={nexus_version}")
        else:
            lines.append(f"{prefix} [*] Nexus Repository detected")
        if nexus:
            if show_repositories and not suppress_vendor_inventory and nexus_repository_details:
                lines.append(f"{prefix} [*] Nexus Repositories Enumeration")
                for nexus_repo in nexus_repository_details:
                    repo_name = str(nexus_repo.get("name") or "").strip() or "-"
                    repo_format = str(nexus_repo.get("format") or "").strip() or "-"
                    repo_type = str(nexus_repo.get("type") or "").strip() or "-"
                    online_raw = nexus_repo.get("online")
                    online_text = "True" if online_raw is True else "False" if online_raw is False else "unknown"
                    components_raw = nexus_repo.get("components")
                    detail = f"{repo_name} (format:{repo_format}) (type:{repo_type}) (online:{online_text})"
                    if (
                        isinstance(components_raw, int)
                        and not isinstance(components_raw, bool)
                        or nexus_repo.get("components_partial") is True
                    ):
                        detail += f" (components:{format_count_value(components_raw, state='partial' if nexus_repo.get('components_partial') is True else None)})"
                    lines.append(f"{prefix} {detail}")
            elif show_repositories and not suppress_vendor_inventory and nexus_repositories:
                lines.append(f"{prefix} [*] Nexus Repositories Enumeration")
                for item in nexus_repositories:
                    lines.append(f"{prefix} {item}")
            if assets_enabled and not (record.get("status") == "auth_required" and not nexus_assets):
                lines.append(f"{prefix} [*] Nexus Assets Enumeration")
                if nexus_assets:
                    for asset in nexus_assets:
                        url = str(asset.get("download_url") or "").strip() or "-"
                        checksums = asset.get("checksums")
                        checksum_text = "-"
                        if isinstance(checksums, dict) and checksums:
                            for algo in ("sha256", "sha1", "md5"):
                                value = str(checksums.get(algo) or "").strip()
                                if value:
                                    checksum_text = f"{algo}:{value}"
                                    break
                            if checksum_text == "-":
                                first_key = sorted(checksums.keys())[0]
                                checksum_text = f"{first_key}:{checksums[first_key]}"
                        lines.append(f"{prefix} downloadUrl={url} checksum={checksum_text}")
                elif asset_error:
                    lines.append(f"{prefix} [-] {asset_error}")
                elif _registry_inventory_partial(record, "nexus_assets"):
                    lines.append(f"{prefix} [-] {_registry_inventory_error(record, 'nexus_assets')}")
                else:
                    lines.append(f"{prefix} <no assets>")
            if nexus_error:
                lines.append(f"{prefix} [-] {nexus_error}")
    elif show_nexus_presence and is_nexus is False:
        if debug:
            lines.append(f"{prefix} [*] Nexus Repository not detected")
    elif show_nexus_presence and nexus_error:
        lines.append(f"{prefix} [!] Nexus presence unknown: {nexus_error}")

    if inspect and is_registry:
        if inspection_error:
            lines.append(f"{prefix} [-] {inspection_error}")
        if inspections:
            for inspection in inspections:
                image_name = str(inspection.get("image") or image_raw or "-")
                error = str(inspection.get("error") or "").strip()
                if error:
                    lines.append(f"{prefix} [-] Inspect {image_name} err={error}")
                    continue

                layer_count = int(inspection.get("layer_count") or 0)
                total_size = _human_bytes(int(inspection.get("total_size") or 0))
                lines.append(f"{prefix} [*] Inspect {image_name} (layers:{layer_count}) (size:{total_size})")

                env_values = inspection.get("env")
                if isinstance(env_values, list):
                    lines.append(f"{prefix} [*] ENV")
                    for env_item in env_values:
                        lines.append(f"{prefix} {env_item}")

                exposed_ports = inspection.get("exposed_ports")
                if isinstance(exposed_ports, list):
                    lines.append(f"{prefix} [*] Exposed Ports")
                    for port_item in exposed_ports:
                        lines.append(f"{prefix} {port_item}")

                labels = inspection.get("labels")
                if isinstance(labels, list):
                    lines.append(f"{prefix} [*] Labels")
                    for label_item in labels:
                        lines.append(f"{prefix} {label_item}")

                cmd_items = inspection.get("cmd")
                if isinstance(cmd_items, list):
                    lines.append(f"{prefix} [*] CMD")
                    if cmd_items:
                        lines.append(f"{prefix} {' '.join(str(part) for part in cmd_items)}")
                    else:
                        lines.append(f"{prefix} <empty>")

                history = inspection.get("history")
                if isinstance(history, list):
                    lines.append(f"{prefix} [*] History")
                    for history_item in history:
                        lines.append(f"{prefix} {history_item}")

                suspicious = inspection.get("suspicious")
                if isinstance(suspicious, list) and suspicious:
                    lines.append(f"{prefix} [!] Possible Secret Indicators")
                    for suspicious_item in suspicious:
                        lines.append(f"{prefix} {suspicious_item}")

    if download and is_registry and download_result is not None:
        status = str(download_result.get("status") or "").strip()
        if status == "ok":
            path = str(download_result.get("path") or "-")
            size = _human_bytes(int(download_result.get("size") or 0))
            lines.append(f"{prefix} [+] Download complete path={path} size={size}")
        elif status == "skipped":
            err = str(download_result.get("error") or "download skipped")
            size = _human_bytes(int(download_result.get("size") or 0))
            lines.append(f"{prefix} [-] Download skipped size={size} reason={err}")
        else:
            err = str(download_result.get("error") or "download failed")
            lines.append(f"{prefix} [!] Download failed err={err}")

    return lines


def _render_colored_registry_line(console: Console, line: str) -> bool:
    tag = line.split(None, 1)[0].strip() if line.strip() else ""
    if tag not in {"REGISTRY", "DOCKER-REGISTRY", "HARBOR", "NEXUS"}:
        return False
    if render_colored_marker_line(
        console,
        line,
        tag=tag,
        counts=(
            CountColorRule("images", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("layers", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("components", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("tags", "true_red", unknown_color="orange", zero_color="bright_green"),
        ),
    ):
        return True
    if line.startswith(tag) and "\t" in line:
        return render_tagged_detail_line(
            console, line, tag=tag, default_color="orange", resource_counts=("components", "tags", "layers")
        )
    return False


def _render_plain_registry_line(console: Console, line: str, *, suspicious: bool = False) -> bool:
    color = "orange" if suspicious else "white"
    return console.render_tagged_payload_line(line, "REGISTRY", payload_color=color)


def _looks_like_registry_image_ref(line: str) -> bool:
    parts = line.split("\t", 3)
    if len(parts) < 4:
        return False
    value = parts[3].strip()
    if not value or " " in value or "/" not in value:
        return False
    if value.endswith(":<untagged>"):
        return True
    if "@sha256:" in value:
        return True
    return ":" in value


def _looks_like_registry_data_row(line: str) -> bool:
    parts = line.split("\t", 3)
    if len(parts) < 4:
        return False
    value = parts[3].strip()
    if not value or value.startswith("<"):
        return False
    if value.startswith(("downloadUrl=", "checksum=")):
        return True
    if value.startswith(("COPY ", "RUN ", "CMD ", "ENTRYPOINT ", "WORKDIR ", "EXPOSE ")):
        return True
    if value.startswith("/") and " " in value:
        return True
    if "=" in value and not value.startswith("["):
        return True
    if "(tags:" in value and "(latest:" in value:
        return True
    if "(type:" in value and "(online:" in value:
        return True
    # Plain repository names (e.g. gitlab/project-api) should also be highlighted.
    if "/" in value and " " not in value and "(" not in value and not value.startswith("["):
        return True
    # Plain tags (e.g. 1.0.0, latest, v16.11.0) are data rows too.
    if " " not in value and not value.startswith("[") and re.fullmatch(r"[A-Za-z0-9._:@+-]+", value):
        return True
    return False


# Typed runner boundary -----------------------------------------------------
host_stage = _call_audit_registry_host_with_thread_debug


_ASYNC_DETECT_STEPS = {
    _fetch_harbor_info: _fetch_harbor_info_steps,
    _fetch_harbor_pages: _fetch_harbor_pages_steps,
    _fetch_harbor_projects: _fetch_harbor_projects_steps,
    _fetch_nexus_info: _fetch_nexus_info_steps,
    _fetch_nexus_repository_records: _fetch_nexus_repository_records_steps,
    _fetch_registry_bearer_token: _fetch_registry_bearer_token_steps,
    _fetch_registry_catalog: _fetch_registry_catalog_steps,
    _http_request: _http_request_steps,
    detect_registry: _detect_registry_steps,
}
