"""grafana audit actions and compatibility helpers."""

from __future__ import annotations

import base64
import ipaddress
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from http.cookies import CookieError, SimpleCookie
from typing import Any

from ...auth_detection import SsoDetection, auth_required_text, detect_browser_sso
from ...clients.http_api import (
    HttpApiClient,
    HttpClientConfig,
    build_http_target_url,
    current_http_target_binding,
    http_response_origin,
    http_response_requires_https,
    http_scheme_candidates,
    resolve_http_scheme,
)
from ...clients.http_session import HttpSessionPool
from ...console import Console
from ...credential_evidence import attempt_capabilities
from ...detection_io import DetectCall, DetectDelay, HttpRead, run_sync
from ...html_fingerprint import set_cookie_names
from ...http_headers import http_auth_header_context, merge_custom_http_headers
from ...rendering import CountColorRule, format_count_value, render_colored_marker_line, render_tagged_detail_line
from ...stage_runtime import (
    StageTelemetryBuilder,
    format_retry_decision,
    merge_stage_records,
)
from ...utils import (
    DEFAULT_MAX_NETWORK_HOSTS,
    is_signature_compat_typeerror,
    utc_now_iso,
)

_CONNECTION_TIMEOUT_PREFIX = "connection timeout"
_CONNECTION_REFUSED_PREFIX = "connection refused"
_STAGE_DETECT_PROTOCOL = "detect_protocol"
_STAGE_AUTH_INFERENCE = "auth_inference_credentials"
_STAGE_ACCESS_CAPABILITIES = "access_capabilities"
_STAGE_DATA = "data"
_GRAFANA_DEEP_STATUSES = {
    "open_no_auth",
    "invalid_credentials_anonymous",
    "valid_credentials",
    "weak_default_creds",
}


@dataclass
class GrafanaLifecycleState:
    auth_attempts: list[dict[str, Any]] = field(default_factory=list)
    auth_header: str | None = None
    credentials_source: str | None = None
    effective_username: str | None = None
    effective_password: str | None = None
    deep_record: dict[str, Any] | None = None
    deep_record_context: tuple[Any, ...] | None = field(default=None, repr=False)
    http: HttpSessionPool | None = None
    scheme: str | None = None
    host: str | None = None
    port: int | None = None
    origin_resolved: bool = False
    anonymous_responses: dict[str, tuple[int, str, dict[str, str]]] = field(default_factory=dict)
    invalid_responses: dict[str, tuple[int, str, dict[str, str]]] = field(default_factory=dict)
    invalid_username: str = field(default_factory=lambda: f"redposture-invalid-{uuid.uuid4().hex}")
    invalid_login_response: tuple[int, str, dict[str, str]] | None = None
    invalid_password_responses: dict[tuple[str, str], tuple[int, str, dict[str, str]]] = field(default_factory=dict)
    selected_session: dict[str, str] | None = None
    prefetched_data: dict[str, Any] | None = None
    header_read_context: tuple[Any, ...] | None = field(default=None, repr=False)
    header_read_data: Any = field(default=None, repr=False)
    debug_emit: Callable[[str], None] | None = None
    control_scope: tuple[Any, ...] | None = field(default=None, repr=False)
    control_closed: bool = False
    control_lock: Any = field(default_factory=threading.RLock, repr=False, compare=False)
    http_attempts: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=8), repr=False)

    def close(self) -> None:
        with self.control_lock:
            self.control_closed = True
            self.control_scope = None
            self.anonymous_responses.clear()
            self.invalid_responses.clear()
            self.invalid_login_response = None
            self.invalid_password_responses.clear()
        self.auth_attempts.clear()
        self.http_attempts.clear()
        self.auth_header = None
        self.credentials_source = None
        self.effective_username = None
        self.effective_password = None
        self.deep_record = None
        self.deep_record_context = None
        self.selected_session = None
        self.prefetched_data = None
        self.header_read_context = None
        self.header_read_data = None
        self.debug_emit = None
        if self.http is not None:
            self.http.close()
            self.http = None


_THREAD_LOCAL_HTTP = threading.local()
_DETECT_RESPONSE_CAP = 256 * 1024


def _grafana_header_context() -> dict[str, Any] | None:
    context = http_auth_header_context()
    proxy_headers = {name.lower() for name in merge_custom_http_headers(None) if name.lower() == "x-webauth-user"}
    names = sorted(set(context.custom_header_names) | proxy_headers)
    if not names:
        return None
    return {
        "source": "custom_headers",
        "custom_header_names": names,
        "reason": "custom HTTP authentication headers do not independently verify the supplied credential",
    }


def _grafana_selected_request_header(ctx: Any) -> str | None:
    credential = ctx.credential
    token = str(getattr(credential, "token", None) or "").strip()
    if token:
        return "Bearer " + token
    if getattr(credential, "password", None) is not None:
        username = str(getattr(credential, "username", None) or "admin").strip() or "admin"
        return _auth_header(username, str(credential.password))
    return None


def _grafana_read_context(ctx: Any, authorization: str | None) -> tuple[Any, ...]:
    state = ctx.lifecycle_state
    return (
        str(ctx.host),
        int(ctx.port),
        state.host,
        state.port,
        state.scheme,
        state.http,
        current_http_target_binding().base_path,
        authorization,
        tuple(sorted((name.lower(), value) for name, value in merge_custom_http_headers(None).items())),
    )


def _grafana_request_headers(headers: dict[str, str], url: str) -> dict[str, str]:
    """Replay only the selected identity's session, never during verification."""
    if _grafana_header_context() is not None or getattr(_THREAD_LOCAL_HTTP, "verifying_credentials", False):
        return headers
    state = getattr(_THREAD_LOCAL_HTTP, "state", None)
    session = (
        state.selected_session
        if isinstance(state, GrafanaLifecycleState)
        else getattr(_THREAD_LOCAL_HTTP, "legacy_selected_session", None)
    )
    if not session:
        return headers
    authorization = _header_lookup(headers, "Authorization")
    parsed = urllib.parse.urlsplit(url)
    origin = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
    cookie_path = session["path"]
    path = parsed.path or "/"
    if authorization != session["authorization"] or origin != session["origin"]:
        return headers
    if path != cookie_path and not path.startswith(cookie_path.rstrip("/") + "/"):
        return headers
    return {
        **{key: value for key, value in headers.items() if key.lower() != "authorization"},
        "Cookie": session["cookie"],
    }


def grafana_lifecycle_state_factory(ctx: Any) -> GrafanaLifecycleState:
    target_scheme = str(getattr(getattr(ctx, "target", None), "scheme", "") or "").lower()
    proxy = getattr(ctx.args, "_proxy_config", None)
    return GrafanaLifecycleState(
        http=HttpSessionPool(
            timeout=float(getattr(ctx.args, "timeout", 1.0)),
            insecure=True,
            proxy=proxy,
        ),
        scheme=target_scheme if target_scheme in {"http", "https"} else None,
        host=str(getattr(ctx, "host", "") or "") or None,
        port=int(ctx.port) if getattr(ctx, "port", None) is not None else None,
        debug_emit=getattr(ctx, "debug_emit", None) if bool(getattr(ctx.args, "debug", False)) else None,
    )


def _activate_grafana_transport(state: GrafanaLifecycleState) -> None:
    _THREAD_LOCAL_HTTP.state = state


def _grafana_control_state(host: str, port: int, timeout: float) -> GrafanaLifecycleState | None:
    """Negative controls belong to one transport, API mount and header policy."""
    state = getattr(_THREAD_LOCAL_HTTP, "state", None)
    if not isinstance(state, GrafanaLifecycleState):
        return None
    pool = state.http
    scope = (
        pool,
        state.scheme,
        state.host or host,
        state.port or port,
        current_http_target_binding().base_path,
        getattr(state, "_http_effective_base_path", None),
        timeout,
        *(getattr(pool, name, None) for name in ("insecure", "ca_file", "cert_file", "key_file", "proxy")),
        tuple(sorted((key.lower(), value) for key, value in merge_custom_http_headers({}).items())),
    )
    with state.control_lock:
        if state.control_closed:
            return None
        if state.control_scope != scope:
            state.anonymous_responses.clear()
            state.invalid_responses.clear()
            state.invalid_password_responses.clear()
            state.invalid_login_response = None
            state.control_scope = scope
    return state


def _clip(text: str, width: int = 64) -> str:
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def _retry_delay(attempt_index: int) -> float:
    return min(1.50, 0.20 * (2**attempt_index))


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


def _http_request(
    host: str,
    port: int,
    path: str,
    timeout: float,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
) -> tuple[int, str, dict[str, str]]:
    return run_sync(_http_request_steps(host, port, path, timeout, method=method, headers=headers, data=data))


def _remember_http_attempt(state: Any, response: Any, url: str, method: str, cap: int) -> dict[str, Any]:
    attempt = {
        "url": url,
        "final_url": getattr(response, "final_url", None) or url,
        "status": int(response.status),
        "error": response.error,
        "truncated": bool(response.truncated),
    }
    if isinstance(state, GrafanaLifecycleState):
        state.http_attempts.append(attempt)
        if callable(state.debug_emit):
            state.debug_emit(
                "grafana_http "
                + json.dumps(
                    {
                        **attempt,
                        "method": method,
                        "headers": response.headers,
                        "body": response.text,
                        "response_size_cap": cap,
                    },
                    ensure_ascii=False,
                )
            )
    return attempt


def _http_request_steps(
    host: str,
    port: int,
    path: str,
    timeout: float,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
) -> Any:
    req_headers = {"User-Agent": "RedPosture/1.0"}
    if headers:
        req_headers.update(headers)
    state = getattr(_THREAD_LOCAL_HTTP, "state", None)
    attempts: list[dict[str, Any]] = []
    cap = (
        _DETECT_RESPONSE_CAP
        if path in {"/api/health", "/login", "/bootdata", "/api/user", "/api/org", "/api/login/ping"}
        else 10 * 1024 * 1024
    )
    if isinstance(state, GrafanaLifecycleState) and state.http is not None:
        request_host = state.host or str(host)
        request_port = state.port or int(port)
        schemes = (
            (str(state.scheme or ("https" if request_port in {443, 8443} else "http")),)
            if method.upper() not in {"GET", "HEAD"}
            else http_scheme_candidates(state.scheme, request_port, tls_ports=frozenset({443, 8443}))
        )
        response = None
        for scheme in schemes:
            url = build_http_target_url(
                request_host,
                request_port,
                path,
                default_scheme=str(scheme),
                override_bound_scheme=True,
            )
            outgoing_headers = _grafana_request_headers(req_headers, url)
            response = yield HttpRead(
                state.http,
                method,
                url,
                {
                    "headers": outgoing_headers,
                    "body": data,
                    "timeout": timeout,
                    "response_size_cap": cap,
                    "allow_cross_origin_redirects": path not in {"/login", "/bootdata"}
                    and method.upper() in {"GET", "HEAD"}
                    and not bool(_header_lookup(outgoing_headers, "Cookie")),
                },
            )
            attempts.append(_remember_http_attempt(state, response, url, method, cap))
            if (
                path == "/login"
                and method.upper() == "GET"
                and str(response.error or "").startswith("cross-origin redirect blocked:")
            ):
                if _grafana_http_sso(response) is not None:
                    break
                # Preserve canonical redirects which are not external login providers.
                response = yield HttpRead(
                    state.http,
                    method,
                    url,
                    {
                        "headers": outgoing_headers,
                        "body": data,
                        "timeout": timeout,
                        "response_size_cap": cap,
                        "allow_cross_origin_redirects": not bool(_header_lookup(outgoing_headers, "Cookie")),
                    },
                )
                attempts.append(_remember_http_attempt(state, response, url, method, cap))
            if response.error is None and not (
                scheme == "http"
                and http_response_requires_https(
                    response.status, getattr(response, "body", getattr(response, "text", ""))
                )
            ):
                final_origin = http_response_origin(
                    response,
                    fallback_scheme=str(scheme),
                    fallback_host=request_host,
                    fallback_port=request_port,
                )
                # A login provider or WAF page must never replace the Grafana API origin.
                final_path = urllib.parse.urlsplit(getattr(response, "final_url", None) or url).path.rstrip("/")
                requested_path = urllib.parse.urlsplit(path).path.rstrip("/")
                canonical_route = (
                    bool(requested_path)
                    and final_path.endswith(requested_path)
                    and (
                        path != "/login" or _looks_like_grafana_login(response.status, response.text, response.headers)
                    )
                )
                if (
                    (
                        str(final_origin[1]).casefold() == request_host.casefold()
                        or canonical_route
                        or (path == "/api/health" and _is_grafana_health_api_response(response.status, response.text))
                    )
                    and _grafana_http_sso(response) is None
                    and not (path == "/bootdata" and (response.redirected or response.truncated))
                ):
                    state.scheme, state.host, state.port = final_origin
                    state.origin_resolved = True
                break
        assert response is not None
    else:
        scheme = yield DetectCall(resolve_http_scheme, (host, port, timeout), {"probe_path": "/api/health"})
        url = build_http_target_url(host, port, path, default_scheme=scheme)
        outgoing_headers = _grafana_request_headers(req_headers, url)
        client = HttpApiClient(
            HttpClientConfig(
                timeout=timeout,
                response_size_cap=cap,
                insecure=True,
                allow_cross_origin_redirects=path not in {"/login", "/bootdata"}
                and method.upper() in {"GET", "HEAD"}
                and not bool(_header_lookup(outgoing_headers, "Cookie")),
            )
        )
        response = yield DetectCall(
            client.request, (method, url), {"headers": outgoing_headers, "body": data, "timeout": timeout}
        )
        if (
            path == "/login"
            and method.upper() == "GET"
            and str(response.error or "").startswith("cross-origin redirect blocked:")
            and _grafana_http_sso(response) is None
            and not _header_lookup(outgoing_headers, "Cookie")
        ):
            client = HttpApiClient(HttpClientConfig(timeout=timeout, response_size_cap=cap, insecure=True))
            response = yield DetectCall(
                client.request, (method, url), {"headers": outgoing_headers, "body": data, "timeout": timeout}
            )
        attempts.append(_remember_http_attempt(state, response, url, method, cap))
    _THREAD_LOCAL_HTTP.last_response_url = getattr(response, "final_url", None) or url
    response_text = response.text
    if path == "/login" and method.upper() == "GET":
        _THREAD_LOCAL_HTTP.last_login_response = (response_text, response.headers, response)
    if response.error and not (
        path == "/login"
        and method.upper() == "GET"
        and str(response.error).startswith("cross-origin redirect blocked:")
        and _grafana_http_sso(response) is not None
    ):
        errors = [str(item["error"]) for item in attempts if item["error"]]
        detail = "; ".join(dict.fromkeys(errors)) or str(response.error)
        if any("timed out" in error.lower() or "connection timeout" in error.lower() for error in errors):
            # Keep the existing timeout recovery eligible even if a later
            # fallback closed/reset or spoke the wrong protocol.
            raise TimeoutError(detail)
        raise urllib.error.URLError(detail)
    if response.truncated:
        raise urllib.error.URLError(
            f"response truncated: status={response.status}; url={_THREAD_LOCAL_HTTP.last_response_url}; "
            f"response_size_cap={cap}"
        )
    if path == "/bootdata" and response.redirected:
        raise urllib.error.URLError("redirected bootdata cannot establish independent Grafana identity")
    # A small, complete anonymous identity response is already an auth control.
    # Memoize it without another request; large responses still follow the full
    # reader and are not retained here. Never memoize an authenticated request,
    # an incomplete frame, or a redirect into a different API origin/mount.
    if (
        isinstance(state, GrafanaLifecycleState)
        and state.http is not None
        and method.upper() == "GET"
        and path in {"/api/user", "/api/org", "/api/login/ping", *_GRAFANA_AUTH_FALLBACK_PATHS}
        and not response.error
        and not response.truncated
        and len(response.body) <= 16_384
        and sum(len(key) + len(value) for key, value in response.headers.items()) <= 8192
        and response.request_url == url
        and response.final_url == url
        and not response.redirect_history
        and _grafana_header_context() is None
        and not any(key.lower() in {"authorization", "cookie"} for key in merge_custom_http_headers(outgoing_headers))
        and _grafana_auth_limit_reason(int(response.status), response_text) is None
        and (
            response.status in {401, 403}
            or (
                response.status == 200
                and (
                    _looks_like_grafana_user(response_text)
                    if path == "/api/user"
                    else _looks_like_grafana_org(response_text)
                    if path == "/api/org"
                    else _looks_like_grafana_login_ping(response_text)
                    if path == "/api/login/ping"
                    else _looks_like_grafana_auth_fallback(path, response_text)
                )
            )
        )
    ):
        with state.control_lock:
            control_state = _grafana_control_state(host, port, timeout)
            if control_state is state:
                state.anonymous_responses[path] = (int(response.status), response_text, dict(response.headers))
    return int(response.status), response_text, response.headers


def _load_json_dict(body: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


def _load_json_list(body: str) -> list[Any] | None:
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return None
    if not isinstance(parsed, list):
        return None
    return parsed


def _fetch_renderer_plugin_version(host: str, port: int, timeout: float, auth_header: str | None) -> str | None:
    return run_sync(_fetch_renderer_plugin_version_steps(host, port, timeout, auth_header))


def _fetch_renderer_plugin_version_steps(host: str, port: int, timeout: float, auth_header: str | None) -> Any:
    """Read the installed renderer version; Grafana's own version is not a substitute."""
    headers = {"Authorization": auth_header} if auth_header else None
    try:
        status, body, _headers = yield DetectCall(
            _http_request, (host, port, "/api/plugins", timeout), {"headers": headers}
        )
    except (urllib.error.URLError, OSError, TimeoutError, ValueError):
        return None
    if status != 200:
        return None
    plugins = _load_json_list(body)
    if plugins is None:
        return None
    for item in plugins:
        if not isinstance(item, dict) or item.get("id") != "grafana-image-renderer":
            continue
        info = item.get("info")
        version = info.get("version") if isinstance(info, dict) else None
        if isinstance(version, str) and re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", version.strip()):
            return version.strip()
    return None


def _header_lookup(headers: dict[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if str(key).lower() == target:
            return str(value)
    return None


def _looks_like_grafana_login(status: int, body: str, headers: dict[str, str]) -> bool:
    if status not in {200, 301, 302, 303, 307, 308}:
        return False
    cookies = set_cookie_names(_header_lookup(headers, "Set-Cookie") or "")
    from ...product_markup import grafana_application

    return grafana_application(body or "", session_cookie="grafana_session" in cookies)


def _grafana_http_sso(response: Any) -> SsoDetection | None:
    return detect_browser_sso(
        final_url=getattr(response, "final_url", None),
        redirect_history=getattr(response, "redirect_history", ()),
        headers=response.headers,
        body=response.text,
    )


def _grafana_sso_response(body: str, headers: dict[str, str]) -> SsoDetection | None:
    last = getattr(_THREAD_LOCAL_HTTP, "last_login_response", None)
    if last is not None and last[0] == body and last[1] is headers:
        return _grafana_http_sso(last[2])
    return detect_browser_sso(headers=headers, body=body)


def _grafana_health_payload(body: str) -> tuple[dict[str, Any] | None, str | None]:
    payload = _load_json_dict(body)
    if payload is None:
        return None, None
    version = payload.get("version")
    version_text = str(version).strip() if isinstance(version, str) else ""
    version_ok = bool(re.fullmatch(r"v?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?", version_text))
    database_ok = str(payload.get("database") or "").strip().lower() == "ok"
    commit = payload.get("commit")
    commit_ok = isinstance(commit, str) and bool(commit.strip())
    if not (version_ok and database_ok and commit_ok):
        return None, version_text or None
    return payload, version_text


def _looks_like_grafana_health(status: int, body: str) -> tuple[bool, str | None]:
    if status != 200:
        return False, None
    payload, version = _grafana_health_payload(body)
    if payload is not None:
        return True, version
    return False, None


def _is_grafana_health_api_response(status: int, body: str) -> bool:
    if status != 200:
        return False
    payload, _version = _grafana_health_payload(body)
    return payload is not None


def _grafana_bootdata_identity(status: int, body: str) -> tuple[bool, str | None]:
    """Validate Grafana's public IndexViewData, without inferring login rights."""
    if status != 200:
        return False, None
    try:
        doc = _load_json_dict(body)
    except RecursionError:
        return False, None
    if not isinstance(doc, dict):
        return False, None
    settings = doc.get("settings")
    assets = doc.get("assets")
    if not isinstance(settings, dict) or not isinstance(assets, dict) or not isinstance(doc.get("user"), dict):
        return False, None
    build = settings.get("buildInfo")
    auth = settings.get("auth")
    if (
        not isinstance(build, dict)
        or not isinstance(auth, dict)
        or type(auth.get("disableLogin")) is not bool
        or not isinstance(settings.get("appUrl"), str)
        or not isinstance(settings.get("appSubUrl"), str)
        or not isinstance(settings.get("datasources"), dict)
        or not isinstance(assets.get("jsFiles"), list)
        or not assets["jsFiles"]
        or any(not isinstance(item, dict) or not isinstance(item.get("filePath"), str) for item in assets["jsFiles"])
        or type(build.get("buildstamp")) is not int
        or not isinstance(build.get("commit"), str)
        or not isinstance(build.get("edition"), str)
    ):
        return False, None
    brand = build.get("versionString")
    version = build.get("version")
    if build.get("hideVersion") is True and version == "" and brand == "Grafana":
        return True, None
    if (
        not isinstance(version, str)
        or not re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", version)
        or brand != "Grafana v" + version
        or not re.fullmatch(r"[0-9a-fA-F]{7,64}", build["commit"])
    ):
        return False, None
    return True, version


def _looks_like_grafana_user(body: str) -> bool:
    payload = _load_json_dict(body)
    if payload is None:
        return False
    user_id = payload.get("id")
    login = payload.get("login")
    grafana_fields = {"isGrafanaAdmin", "orgId", "orgName", "theme", "isDisabled"}
    return (
        isinstance(user_id, int)
        and not isinstance(user_id, bool)
        and isinstance(login, str)
        and bool(login.strip())
        and bool(grafana_fields.intersection(payload))
    )


def _auth_header(username: str, password: str) -> str:
    raw = f"{username}:{password}".encode()
    token = base64.b64encode(raw).decode("ascii")
    return f"Basic {token}"


def _new_grafana_access(
    host: str, port: int, timeout: float, path: str, *, identity_body: str | None = None
) -> tuple[bool | None, str | None]:
    """Attribute a successful response only after comparing anonymous access."""
    state = _grafana_control_state(host, port, timeout)
    cache = state.anonymous_responses if state is not None and state.http is not None else {}
    try:
        if path not in cache:
            cache[path] = _http_request(host, port, path, timeout)
        status, body, _headers = cache[path]
    except (urllib.error.URLError, OSError, TimeoutError, ValueError):
        return None, "anonymous baseline unavailable; credential unverified"
    if status in {401, 403}:
        return True, None
    if identity_body is not None and status == 200 and _looks_like_grafana_user(body):
        observed = _load_json_dict(identity_body) or {}
        anonymous = _load_json_dict(body) or {}
        if (observed.get("id"), observed.get("login")) != (anonymous.get("id"), anonymous.get("login")):
            return True, None
    return None, "response already available without this credential; credential unverified"


def _verify_credentials(
    host: str, port: int, timeout: float, username: str, password: str
) -> tuple[bool | None, str | None]:
    """Verify a pair independently of public, proxy and previous-session access."""
    _THREAD_LOCAL_HTTP.credential_result = {}
    previous = getattr(_THREAD_LOCAL_HTTP, "verifying_credentials", False)
    _THREAD_LOCAL_HTTP.verifying_credentials = True
    try:
        verdict, reason = _verify_grafana_pair(host, port, timeout, username, password)
        context = _grafana_header_context()
        if context is not None:
            _THREAD_LOCAL_HTTP.credential_result.pop("session", None)
            return None, str(context["reason"]) + ("; " + reason if reason else "")
        return verdict, reason
    finally:
        _THREAD_LOCAL_HTTP.verifying_credentials = previous


def _grafana_auth_limit_reason(status: int, body: str) -> str | None:
    detail = str((_load_json_dict(body) or {}).get("message") or body)
    message = detail.lower()
    if status == 429 or any(
        text in message
        for text in (
            "too many login attempts",
            "too many requests",
            "rate limit",
            "account locked",
            "account has been locked",
        )
    ):
        return f"Grafana authentication stopped: status={status}; {detail}"
    return None


def _grafana_auth_limited(status: int, body: str) -> str | None:
    reason = _grafana_auth_limit_reason(status, body)
    if reason is not None:
        metadata = getattr(_THREAD_LOCAL_HTTP, "credential_result", None)
        if not isinstance(metadata, dict):
            metadata = {}
            _THREAD_LOCAL_HTTP.credential_result = metadata
        metadata.update(auth_http_status=status, auth_error_detail=reason)
        return reason
    return None


def _looks_like_grafana_org(body: str) -> bool:
    payload = _load_json_dict(body)
    return bool(
        payload is not None
        and isinstance(payload.get("id"), int)
        and not isinstance(payload.get("id"), bool)
        and payload["id"] > 0
        and isinstance(payload.get("name"), str)
        and payload["name"].strip()
        and isinstance(payload.get("address"), dict)
    )


def _looks_like_grafana_login_ping(body: str) -> bool:
    payload = _load_json_dict(body)
    return bool(payload is not None and str(payload.get("message") or "").strip().casefold() == "logged in")


def _looks_like_grafana_auth_fallback(path: str, body: str) -> bool:
    """Validate documented, authenticated API schemas, never just HTTP 200."""

    def positive_id(value: Any) -> bool:
        return isinstance(value, int) and not isinstance(value, bool) and value > 0

    def text(value: Any) -> bool:
        return isinstance(value, str) and bool(value.strip())

    if path == "/api/user/preferences":
        payload = _load_json_dict(body)
        return bool(
            payload is not None and isinstance(payload.get("theme"), str) and isinstance(payload.get("timezone"), str)
        )
    if path == "/api/access-control/user/permissions":
        payload = _load_json_dict(body)
        return bool(payload) and all(
            isinstance(action, str)
            and (":" in action or "." in action)
            and isinstance(scopes, list)
            and all(isinstance(scope, str) for scope in scopes)
            for action, scopes in (payload or {}).items()
        )
    items = _load_json_list(body)
    if not items or not all(isinstance(item, dict) for item in items):
        return False
    if path == "/api/user/orgs":
        return all(
            positive_id(item.get("orgId")) and text(item.get("name")) and text(item.get("role")) for item in items
        )
    if path == "/api/user/teams":
        return all(
            positive_id(item.get("id"))
            and positive_id(item.get("orgId"))
            and text(item.get("name"))
            and isinstance(item.get("email"), str)
            for item in items
        )
    if path == "/api/org/users":
        return all(
            positive_id(item.get("orgId"))
            and positive_id(item.get("userId"))
            and text(item.get("login"))
            and text(item.get("role"))
            for item in items
        )
    return False


_GRAFANA_AUTH_FALLBACK_PATHS = (
    "/api/user/orgs",
    "/api/user/preferences",
    "/api/access-control/user/permissions",
    "/api/user/teams",
    "/api/org/users",
)


def _verify_grafana_fallbacks(
    host: str,
    port: int,
    timeout: float,
    headers: dict[str, str],
    *,
    username: str | None = None,
    password: str | None = None,
    token: bool = False,
) -> tuple[bool | None, str | None]:
    reasons: list[str] = []
    for path in _GRAFANA_AUTH_FALLBACK_PATHS:
        try:
            status, body, _headers = _http_request(host, port, path, timeout, headers=headers)
            limited = _grafana_auth_limited(status, body)
            if limited:
                return None, limited
            if status != 200 or not _looks_like_grafana_auth_fallback(path, body):
                reasons.append(f"{path} verification unavailable status={status}")
                continue
            if token:
                # A public endpoint or a proxy accepting any Bearer token is not proof.
                ok, reason = _grafana_token_access(host, port, timeout, path)
            else:
                ok, reason = _grafana_pair_access(host, port, timeout, path, body)
            if ok and username is not None and password is not None:
                ok, reason = _grafana_password_control(host, port, timeout, username, password, path=path)
            if ok:
                return True, None
            if getattr(_THREAD_LOCAL_HTTP, "credential_result", {}).get("auth_error_detail"):
                return None, reason
            reasons.append(reason or f"{path} credential proof unavailable")
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
            reasons.append(f"{path} verification unavailable: {exc}")
    return None, "; ".join(reasons)


def _grafana_token_access(
    host: str, port: int, timeout: float, path: str, *, identity_body: str | None = None
) -> tuple[bool | None, str | None]:
    state = _grafana_control_state(host, port, timeout)
    anonymous = state.anonymous_responses if isinstance(state, GrafanaLifecycleState) else {}
    invalid = state.invalid_responses if isinstance(state, GrafanaLifecycleState) else {}
    for cache, key, headers, label in (
        (anonymous, path, None, "anonymous"),
        (invalid, "Bearer " + path, {"Authorization": "Bearer " + uuid.uuid4().hex}, "invalid-token"),
    ):
        if key not in cache:
            cache[key] = _http_request(host, port, path, timeout, headers=headers)
        status, body, _headers = cache[key]
        limited = _grafana_auth_limited(status, body)
        if limited:
            return None, limited
        if status in {401, 403}:
            continue
        if (
            status == 200
            and path == "/api/user"
            and identity_body is not None
            and _looks_like_grafana_user(identity_body)
            and _looks_like_grafana_user(body)
        ):
            candidate = _load_json_dict(identity_body) or {}
            control = _load_json_dict(body) or {}
            if (candidate.get("id"), candidate.get("login")) != (control.get("id"), control.get("login")):
                continue
        return None, f"{path} access is not token-specific ({label} baseline status={status}); token unverified; {body}"
    return True, None


def _grafana_password_control(
    host: str, port: int, timeout: float, username: str, password: str, *, path: str, login: bool = False
) -> tuple[bool, str | None]:
    """A known username alone must not be mistaken for password verification."""
    state = _grafana_control_state(host, port, timeout)
    cache = state.invalid_password_responses if isinstance(state, GrafanaLifecycleState) else {}
    key = (("POST " if login else "GET ") + path, username)
    if key not in cache:
        invalid_password = uuid.uuid4().hex
        if invalid_password == password:
            invalid_password += "!"
        if login:
            cache[key] = _http_request(
                host,
                port,
                path,
                timeout,
                method="POST",
                headers={"Content-Type": "application/json"},
                data=json.dumps({"user": username, "password": invalid_password}).encode("utf-8"),
            )
        else:
            cache[key] = _http_request(
                host, port, path, timeout, headers={"Authorization": _auth_header(username, invalid_password)}
            )
    status, body, _headers = cache[key]
    limited = _grafana_auth_limited(status, body)
    if limited:
        return False, limited
    message = str((_load_json_dict(body) or {}).get("message") or "").strip().lower()
    rejected = (
        status == 401
        and message
        in {
            "invalid username or password",
            "invalid username or password.",
            "invalid credentials",
        }
        if login
        else status in {401, 403}
    )
    if rejected:
        return True, None
    return False, "same-user invalid-password control was not rejected; credential unverified"


def _verify_grafana_ping(
    host: str, port: int, timeout: float, headers: dict[str, str]
) -> tuple[bool | None, str | None]:
    path = "/api/login/ping"
    try:
        status, body, _headers = _http_request(host, port, path, timeout, headers=headers)
    except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
        return None, f"{path} verification unavailable: {exc}"
    limited = _grafana_auth_limited(status, body)
    if limited:
        return None, limited
    if status == 200 and _looks_like_grafana_login_ping(body):
        return _grafana_pair_access(host, port, timeout, path, body)
    return None, f"{path} verification unavailable status={status}"


def _grafana_pair_access(host: str, port: int, timeout: float, path: str, body: str) -> tuple[bool | None, str | None]:
    """Both anonymous and a nonexistent user must fail to reproduce access."""
    state = _grafana_control_state(host, port, timeout)
    anonymous = state.anonymous_responses if isinstance(state, GrafanaLifecycleState) else {}
    invalid = state.invalid_responses if isinstance(state, GrafanaLifecycleState) else {}
    invalid_user = (
        state.invalid_username if isinstance(state, GrafanaLifecycleState) else f"redposture-invalid-{uuid.uuid4().hex}"
    )
    validator = (
        _looks_like_grafana_user
        if path == "/api/user"
        else _looks_like_grafana_login_ping
        if path == "/api/login/ping"
        else _looks_like_grafana_org
    )
    observed = _load_json_dict(body) or {}

    def differs(status: int, other_body: str) -> bool:
        if status in {401, 403}:
            return True
        if path in {"/api/user", "/api/org"} and status == 200 and validator(other_body):
            other = _load_json_dict(other_body) or {}
            fields = ("id", "login") if path == "/api/user" else ("id", "name")
            return tuple(observed.get(key) for key in fields) != tuple(other.get(key) for key in fields)
        return False

    for cache, headers, label in (
        (anonymous, None, "anonymous"),
        (invalid, {"Authorization": _auth_header(invalid_user, uuid.uuid4().hex)}, "invalid-pair"),
    ):
        try:
            if path not in cache:
                cache[path] = _http_request(host, port, path, timeout, headers=headers)
            status, other_body, _headers = cache[path]
        except (urllib.error.URLError, OSError, TimeoutError, ValueError):
            return None, f"{label} baseline unavailable; credential unverified"
        limited = _grafana_auth_limited(status, other_body)
        if limited:
            return None, limited
        if (label == "invalid-pair" and status not in {401, 403}) or not differs(status, other_body):
            return None, f"{path} access is not pair-specific ({label} baseline); credential unverified"
    return True, None


def _grafana_login_cookie(headers: dict[str, str], url: str) -> dict[str, str] | None:
    """Accept response cookies only for the current login origin and API path."""
    parsed = urllib.parse.urlsplit(url)
    pairs: list[str] = []
    cookie_path = "/"
    for line in (_header_lookup(headers, "Set-Cookie") or "").splitlines():
        cookies = SimpleCookie()
        try:
            cookies.load(line)
        except CookieError:
            continue
        for name, cookie in cookies.items():
            domain = cookie["domain"].lstrip(".").lower()
            if domain and domain != str(parsed.hostname or "").lower():
                continue
            if cookie["secure"] and parsed.scheme != "https":
                continue
            if cookie["max-age"] and cookie["max-age"].lstrip("-").isdigit() and int(cookie["max-age"]) <= 0:
                continue
            if cookie["expires"] and not cookie["max-age"]:
                try:
                    if parsedate_to_datetime(cookie["expires"]).timestamp() <= time.time():
                        continue
                except (ValueError, TypeError, OverflowError):
                    continue
            path = cookie["path"] or parsed.path.rsplit("/", 1)[0] or "/"
            api_path = parsed.path.rsplit("/", 1)[0] + "/api/user"
            if not path.startswith("/") or (api_path != path and not api_path.startswith(path.rstrip("/") + "/")):
                continue
            if not cookie.value:
                continue
            pairs.append(f"{name}={cookie.coded_value}")
            if len(path) > len(cookie_path):
                cookie_path = path
    if not pairs:
        return None
    return {
        "cookie": "; ".join(pairs),
        "path": cookie_path,
        "origin": urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "", "", "")),
    }


def _verify_grafana_pair(
    host: str, port: int, timeout: float, username: str, password: str
) -> tuple[bool | None, str | None]:
    basic_headers = {"Authorization": _auth_header(username, password)}
    failures: list[str] = []
    fallback_needed = False
    for path, validator in (("/api/user", _looks_like_grafana_user), ("/api/org", _looks_like_grafana_org)):
        try:
            status, body, _headers = _http_request(host, port, path, timeout, headers=basic_headers)
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
            failures.append(f"{path} verification unavailable: {exc}")
            fallback_needed = True
            continue
        fallback_needed = fallback_needed or status != 401
        limited = _grafana_auth_limited(status, body)
        if limited:
            return None, limited
        if status == 200 and validator(body):
            ok, reason = _grafana_pair_access(host, port, timeout, path, body)
            if ok:
                controlled, reason = _grafana_password_control(host, port, timeout, username, password, path=path)
                if controlled:
                    return True, None
            if getattr(_THREAD_LOCAL_HTTP, "credential_result", {}).get("auth_error_detail"):
                return None, reason
            failures.append(reason or "credential proof unavailable")
        elif status == 200:
            failures.append(
                f"{path} returned an invalid identity payload"
                if path == "/api/user"
                else f"{path} returned an invalid organization payload"
            )
        elif status == 403:
            failures.append(f"{path} access denied without credential evidence")
        else:
            failures.append(f"{path} verification unavailable status={status}")
    if fallback_needed:
        ok, reason = _verify_grafana_ping(host, port, timeout, basic_headers)
        if ok:
            controlled, reason = _grafana_password_control(
                host, port, timeout, username, password, path="/api/login/ping"
            )
            if controlled:
                return True, None
        if getattr(_THREAD_LOCAL_HTTP, "credential_result", {}).get("auth_error_detail"):
            return None, reason
        failures.append(reason or "signed-in proof unavailable")
        ok, reason = _verify_grafana_fallbacks(host, port, timeout, basic_headers, username=username, password=password)
        if ok:
            return True, None
        if getattr(_THREAD_LOCAL_HTTP, "credential_result", {}).get("auth_error_detail"):
            return None, reason
        failures.append(reason or "authenticated API proof unavailable")
    status, body, headers = _http_request(
        host,
        port,
        "/login",
        timeout,
        method="POST",
        headers={"Content-Type": "application/json"},
        data=json.dumps({"user": username, "password": password}).encode("utf-8"),
    )
    limited = _grafana_auth_limited(status, body)
    if limited:
        return None, limited
    payload = _load_json_dict(body)
    message = str((payload or {}).get("message") or "").strip().lower()
    if status == 401 and message in {
        "invalid username or password",
        "invalid username or password.",
        "invalid credentials",
    }:
        return False, "invalid credentials"
    if status != 200 or payload is None or message != "logged in":
        return None, "; ".join(failures)
    state = getattr(_THREAD_LOCAL_HTTP, "state", None)
    scheme = str(state.scheme or "http") if isinstance(state, GrafanaLifecycleState) else "http"
    url = getattr(_THREAD_LOCAL_HTTP, "last_response_url", None) or build_http_target_url(
        host, port, "/login", default_scheme=scheme
    )
    session = _grafana_login_cookie(headers, url)
    if session is None:
        return None, "login returned no usable session cookie; credential unverified"
    invalid_login = state.invalid_login_response if isinstance(state, GrafanaLifecycleState) else None
    if invalid_login is None:
        invalid_user = (
            state.invalid_username
            if isinstance(state, GrafanaLifecycleState)
            else f"redposture-invalid-{uuid.uuid4().hex}"
        )
        invalid_login = _http_request(
            host,
            port,
            "/login",
            timeout,
            method="POST",
            headers={"Content-Type": "application/json"},
            data=json.dumps({"user": invalid_user, "password": uuid.uuid4().hex}).encode("utf-8"),
        )
        if isinstance(state, GrafanaLifecycleState):
            state.invalid_login_response = invalid_login
    invalid_status, invalid_body, _invalid_headers = invalid_login
    limited = _grafana_auth_limited(invalid_status, invalid_body)
    if limited:
        return None, limited
    invalid_message = str((_load_json_dict(invalid_body) or {}).get("message") or "").strip().lower()
    if invalid_status != 401 or invalid_message not in {
        "invalid username or password",
        "invalid username or password.",
        "invalid credentials",
    }:
        return None, "login invalid-pair control was not rejected; credential unverified"
    controlled, reason = _grafana_password_control(host, port, timeout, username, password, path="/login", login=True)
    if not controlled:
        return None, reason
    fallback_needed = False
    for path, validator in (("/api/user", _looks_like_grafana_user), ("/api/org", _looks_like_grafana_org)):
        try:
            status, body, _headers = _http_request(host, port, path, timeout, headers={"Cookie": session["cookie"]})
        except (urllib.error.URLError, OSError, TimeoutError, ValueError):
            fallback_needed = True
            continue
        fallback_needed = fallback_needed or status != 401
        limited = _grafana_auth_limited(status, body)
        if limited:
            return None, limited
        if status == 200 and validator(body):
            ok, reason = _grafana_pair_access(host, port, timeout, path, body)
            if ok:
                _THREAD_LOCAL_HTTP.credential_result["session"] = {
                    **session,
                    "authorization": basic_headers["Authorization"],
                }
                return True, None
            if getattr(_THREAD_LOCAL_HTTP, "credential_result", {}).get("auth_error_detail"):
                return None, reason
    if fallback_needed:
        ok, reason = _verify_grafana_ping(host, port, timeout, {"Cookie": session["cookie"]})
        if ok:
            _THREAD_LOCAL_HTTP.credential_result["session"] = {
                **session,
                "authorization": basic_headers["Authorization"],
            }
            return True, None
        if getattr(_THREAD_LOCAL_HTTP, "credential_result", {}).get("auth_error_detail"):
            return None, reason
    ok, reason = _verify_grafana_fallbacks(host, port, timeout, {"Cookie": session["cookie"]})
    if ok:
        _THREAD_LOCAL_HTTP.credential_result["session"] = {**session, "authorization": basic_headers["Authorization"]}
        return True, None
    return None, reason or "login session has no pair-specific authenticated API proof; credential unverified"


def _verify_apitoken(host: str, port: int, timeout: float, apitoken: str) -> tuple[bool | None, str | None]:
    verdict, reason = _verify_grafana_apitoken(host, port, timeout, apitoken)
    context = _grafana_header_context()
    if context is not None:
        ownership = http_auth_header_context({"Authorization": f"Bearer {apitoken}"})
        if (
            verdict is False
            and context["custom_header_names"] == ["authorization"]
            and ownership.matches_intended_credentials
        ):
            return False, reason
        return None, str(context["reason"]) + ("; " + reason if reason else "")
    return verdict, reason


def _grafana_native_token_rejection(status: int, body: str, headers: dict[str, str]) -> bool:
    """A proxy's generic 401 is not evidence that Grafana checked a token."""
    if status != 401:
        return False
    payload = _load_json_dict(body)
    if payload is None:
        return False
    if "messageId" in payload or "statusCode" in payload:
        return (
            payload.get("messageId") in {"api-key.invalid", "api-key.expired"}
            and type(payload.get("statusCode")) is int
            and payload["statusCode"] == 401
            and isinstance(payload.get("message"), str)
            and bool(payload["message"].strip())
        )
    # Older native errors lack messageId/statusCode. Recognize only the exact
    # token-specific JSON shape, never a bare Unauthorized or an HTML gateway.
    return (
        set(payload) == {"message"}
        and payload.get("message") == "Invalid API key"
        and "application/json" in str(_header_lookup(headers, "Content-Type") or "").lower()
    )


def _verify_grafana_apitoken(host: str, port: int, timeout: float, apitoken: str) -> tuple[bool | None, str | None]:
    """Validate user tokens and capability-scoped service-account tokens.

    Grafana service-account tokens are not guaranteed to expose ``/api/user``.
    A denial alone does not prove that the token was accepted, so a 401 is
    cross-checked against a normal service-account capability endpoint and a
    bare 403 remains unverified.
    """
    headers = {"Authorization": f"Bearer {apitoken}"}
    failures: list[str] = []

    def read(path: str) -> tuple[int, str, dict[str, str]]:
        try:
            return _http_request(host, port, path, timeout, headers=headers)
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
            reason = f"{path} verification unavailable: {exc}"
            failures.append(reason)
            return 0, reason, {}

    def fallback(context: str) -> tuple[bool | None, str | None]:
        ok, reason = _verify_grafana_fallbacks(host, port, timeout, headers, token=True)
        return ok, None if ok else "; ".join([context, *failures, str(reason or "")])

    status, body, _headers = read("/api/user")
    identity_status, identity_body, identity_headers = status, body, _headers
    limited = _grafana_auth_limited(status, body)
    if limited:
        return None, limited
    if status == 200 and _looks_like_grafana_user(body):
        try:
            ok, reason = _grafana_token_access(host, port, timeout, "/api/user", identity_body=body)
            if ok:
                return True, None
            failures.append(str(reason or "identity proof unavailable"))
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
            failures.append(f"/api/user credential control unavailable: {exc}")
    elif status == 200:
        failures.append("/api/user returned an invalid identity payload")
    elif status == 403:
        failures.append("identity access denied without token evidence")
    # A private identity endpoint can be missing, denied or incomplete while a
    # separately protected service-account capability remains verifiable.
    capability_status, capability_body, capability_headers = read("/api/datasources")
    limited = _grafana_auth_limited(capability_status, capability_body)
    if limited:
        return None, limited
    if capability_status == 200 and _grafana_datasource_rows(capability_body) is not None:
        try:
            ok, reason = _grafana_token_access(host, port, timeout, "/api/datasources")
            if ok:
                return True, None
            failures.append(str(reason or "datasource credential proof unavailable"))
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
            failures.append(f"/api/datasources credential control unavailable: {exc}")
    if (
        identity_status == capability_status == 401
        and _grafana_native_token_rejection(identity_status, identity_body, identity_headers)
        and _grafana_native_token_rejection(capability_status, capability_body, capability_headers)
    ):
        return False, "invalid api token"
    return fallback(
        "native Grafana token rejection not established; "
        f"/api/user status={identity_status}: {identity_body}; "
        f"/api/datasources status={capability_status}: {capability_body}"
    )


def _grafana_datasource_rows(body: str) -> list[dict[str, Any]] | None:
    payload = _load_json_list(body)
    if payload is None or any(
        not isinstance(item, dict)
        or not isinstance(item.get("name"), str)
        or not item["name"].strip()
        or not isinstance(item.get("type"), str)
        or not item["type"].strip()
        for item in payload
    ):
        return None
    return payload


def _fetch_datasources(
    host: str, port: int, timeout: float, *, auth_header: str | None = None
) -> tuple[list[dict[str, str]] | None, str | None, int]:
    return run_sync(_fetch_datasources_steps(host, port, timeout, auth_header=auth_header))


def _fetch_datasources_steps(host: str, port: int, timeout: float, *, auth_header: str | None = None) -> Any:
    headers: dict[str, str] = {}
    if auth_header:
        headers["Authorization"] = auth_header
    status, body, _response_headers = yield DetectCall(
        _http_request, (host, port, "/api/datasources", timeout), {"headers": headers}
    )
    if status == 200:
        payload = _grafana_datasource_rows(body)
        if payload is None:
            return (
                None,
                "/api/datasources returned invalid JSON"
                if _load_json_list(body) is None
                else "/api/datasources returned invalid datasource schema",
                status,
            )
        result: list[dict[str, str]] = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            result.append(
                {
                    "name": str(item.get("name") or "-"),
                    "type": str(item.get("type") or "-"),
                    "url": str(item.get("url") or "-"),
                    "access": str(item.get("access") or "-"),
                }
            )
        return result, None, status
    if status == 401:
        return None, "authentication required", status
    if status == 403:
        return None, "datasource access denied" + (f": {body}" if body else ""), status
    return None, f"/api/datasources returned status {status}" + (f": {body}" if body else ""), status


def _infer_grafana_auth_required(
    host: str, port: int, timeout: float, *, health_status: int, health_api_ok: bool
) -> bool | None:
    return run_sync(
        _infer_grafana_auth_required_steps(
            host, port, timeout, health_status=health_status, health_api_ok=health_api_ok
        )
    )


def _infer_grafana_auth_required_steps(
    host: str, port: int, timeout: float, *, health_status: int, health_api_ok: bool
) -> Any:
    observed = yield from _infer_grafana_actual_auth_steps(
        host, port, timeout, health_status=health_status, health_api_ok=health_api_ok
    )
    return None if _grafana_header_context() is not None else observed


def _infer_grafana_actual_auth_steps(
    host: str, port: int, timeout: float, *, health_status: int, health_api_ok: bool
) -> Any:
    _ = (health_status, health_api_ok)
    try:
        datasources, _error, status = yield DetectCall(_fetch_datasources, (host, port, timeout), {})
    except (urllib.error.URLError, OSError, TimeoutError, ValueError):
        status, datasources = 0, None
    if status in {401, 403}:
        return True
    if status == 200 and datasources is not None:
        return False
    if status != 429:
        for path, validator in (
            ("/api/user", _looks_like_grafana_user),
            ("/api/org", _looks_like_grafana_org),
            ("/api/login/ping", _looks_like_grafana_login_ping),
            *(
                (path, lambda body, path=path: _looks_like_grafana_auth_fallback(path, body))
                for path in _GRAFANA_AUTH_FALLBACK_PATHS
            ),
        ):
            try:
                response_status, body, _headers = yield DetectCall(_http_request, (host, port, path, timeout), {})
            except (urllib.error.URLError, OSError, TimeoutError, ValueError):
                continue
            if response_status in {401, 403}:
                return True
            if response_status == 200 and validator(body):
                return False
            if response_status == 429:
                return None
    return None


def _normalize_ssrf_path(path_str: str | None) -> tuple[str, str] | None:
    raw = (path_str or "").strip()
    if not raw:
        return None

    parsed_query = ""
    parsed_path = raw

    if "://" in raw:
        try:
            parsed = urllib.parse.urlsplit(raw)
        except ValueError:
            return None
        parsed_path = parsed.path or "/"
        parsed_query = parsed.query
    else:
        if "?" in raw:
            parsed_path, parsed_query = raw.split("?", 1)
        else:
            parsed_path, parsed_query = raw, ""

    parsed_path = parsed_path.strip() or "/"
    if not parsed_path.startswith("/"):
        parsed_path = f"/{parsed_path}"
    return parsed_path, parsed_query


def _expand_ssrf_cidr_targets(token: str, max_hosts: int = DEFAULT_MAX_NETWORK_HOSTS) -> list[str] | None:
    try:
        network = ipaddress.ip_network(token, strict=False)
    except ValueError:
        return None

    if network.version == 4:
        estimated = int(network.num_addresses if network.prefixlen >= 31 else network.num_addresses - 2)
    else:
        estimated = int(network.num_addresses if network.prefixlen >= 127 else network.num_addresses)

    if estimated > max_hosts:
        return []

    hosts = [str(addr) for addr in network.hosts()]
    if not hosts:
        hosts = [str(network.network_address)]
    return hosts


def _normalize_check_urls(targets_str: str | None, ports_str: str | None, path_str: str | None = None) -> list[str]:
    if not targets_str:
        return []

    raw_targets = [t.strip() for t in targets_str.split(",") if t.strip()]
    raw_ports = [p.strip() for p in (ports_str or "").split(",") if p.strip()]

    if not raw_targets:
        return []

    parsed_ports: list[int] = []
    for port_str in raw_ports:
        try:
            port_int = int(port_str)
        except ValueError:
            continue
        if 1 <= port_int <= 65535:
            parsed_ports.append(port_int)

    if ports_str and not parsed_ports:
        return []

    path_override = _normalize_ssrf_path(path_str)
    if path_str and path_override is None:
        return []

    results: list[str] = []
    seen: set[str] = set()

    for target in raw_targets:
        candidate_urls: list[str] = []
        if "://" not in target and "/" in target:
            expanded_hosts = _expand_ssrf_cidr_targets(target)
            if expanded_hosts is not None:
                if not expanded_hosts:
                    continue
                for host in expanded_hosts:
                    if ":" in host and not host.startswith("["):
                        candidate_urls.append(f"http://[{host}]")
                    else:
                        candidate_urls.append(f"http://{host}")
        if not candidate_urls:
            candidate_urls = [target if "://" in target else f"http://{target}"]

        for candidate in candidate_urls:
            try:
                parsed = urllib.parse.urlsplit(candidate)
            except ValueError:
                continue

            scheme = parsed.scheme.lower() or "http"
            if scheme not in {"http", "https"}:
                scheme = "http"

            host = parsed.hostname or ""
            if not host:
                continue

            path = parsed.path or "/"
            query = parsed.query
            if path_override is not None:
                path, query = path_override
            target_port = parsed.port

            if parsed_ports:
                ports_for_target = parsed_ports
            elif target_port is not None:
                ports_for_target = [target_port]
            else:
                ports_for_target = [443 if scheme == "https" else 80]

            for port_int in ports_for_target:
                netloc = f"[{host}]" if ":" in host and not host.startswith("[") else host
                netloc += f":{port_int}"

                normalized = urllib.parse.urlunsplit((scheme, netloc, path, query, ""))
                if normalized in seen:
                    continue
                seen.add(normalized)
                results.append(normalized)

    return results


def _safe_excerpt(text: str, limit: int = 180) -> str:
    compact = " ".join(str(text or "").split())
    return _clip(compact, limit)


def _safe_full_line(text: str) -> str:
    return " ".join(str(text or "").split())


def _extract_create_payload(body: str, *, expected_name: str | None = None) -> tuple[int | None, str | None]:
    payload = _load_json_dict(body)
    if payload is None:
        return None, None
    rows = [payload]
    datasource_raw = payload.get("datasource")
    if isinstance(datasource_raw, dict):
        rows.append(datasource_raw)
    ids: set[int] = set()
    uids: set[str] = set()
    owned_ids: set[int] = set()
    owned_uids: set[str] = set()
    for row in rows:
        if expected_name is not None and "name" in row and row["name"] != expected_name:
            return None, None
        if "id" in row:
            # bool is an int subclass, but True cannot authorize DELETE /1.
            if type(row["id"]) is not int or row["id"] <= 0:
                return None, None
            ids.add(row["id"])
            if row.get("name") == expected_name:
                owned_ids.add(row["id"])
        if "uid" in row:
            if not isinstance(row["uid"], str) or not row["uid"].strip():
                return None, None
            uids.add(row["uid"].strip())
            if row.get("name") == expected_name:
                owned_uids.add(row["uid"].strip())
    if len(ids) > 1 or len(uids) > 1:
        return None, None
    if expected_name is not None and (not owned_ids and not owned_uids or ids != owned_ids or uids != owned_uids):
        # Correlate the identifier with the unique name sent in this POST.
        # An unrelated cached/rewritten response must not select a resource
        # for either the proxy request or cleanup. No extra API grant needed.
        return None, None
    return next(iter(ids), None), next(iter(uids), None)


def _split_check_target_url(target_url: str) -> tuple[str, str] | None:
    try:
        parsed = urllib.parse.urlsplit(str(target_url or ""))
    except ValueError:
        return None
    if not parsed.scheme or not parsed.netloc:
        return None

    base_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = f"/{path}"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return base_url, path


def _delete_temp_datasource(
    host: str,
    port: int,
    timeout: float,
    auth_header: str | None,
    datasource_id: int | None,
    datasource_uid: str | None,
) -> tuple[bool | None, str | None]:
    headers: dict[str, str] = {}
    if auth_header:
        headers["Authorization"] = auth_header
    if datasource_uid:
        encoded_uid = urllib.parse.quote(datasource_uid, safe="")
        path = f"/api/datasources/uid/{encoded_uid}"
    elif datasource_id is not None:
        path = f"/api/datasources/{int(datasource_id)}"
    else:
        return None, "temporary datasource id/uid is missing"
    try:
        status, body, _ = _http_request(host, port, path, timeout, method="DELETE", headers=headers)
    except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
        return False, _friendly_error_from_exception(exc)
    if status in {200, 202}:
        return True, None
    detail = _safe_excerpt(body) if body else f"status {status}"
    return False, f"delete failed: {detail}"


def _run_temp_prometheus_check(
    host: str,
    port: int,
    timeout: float,
    auth_header: str | None,
    target_url: str,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "enabled": True,
        "target_url": target_url,
        "probe_proxy_path": None,
        "create_ok": False,
        "create_status": None,
        "create_error": None,
        "datasource_id": None,
        "datasource_uid": None,
        "probe_ok": None,
        "probe_status": None,
        "probe_elapsed_ms": None,
        "probe_error": None,
        "probe_sample": None,
        "cleanup_ok": None,
        "cleanup_error": None,
    }
    headers: dict[str, str] = {
        "Content-Type": "application/json; charset=utf-8",
    }
    if auth_header:
        headers["Authorization"] = auth_header

    split_target = _split_check_target_url(target_url)
    if split_target is None:
        result["create_error"] = "invalid target url"
        return result
    datasource_url, upstream_path = split_target

    temp_name = f"redposture-egress-{uuid.uuid4().hex}"
    create_payload = {
        "name": temp_name,
        "type": "prometheus",
        "access": "proxy",
        "url": datasource_url,
        "basicAuth": False,
        "isDefault": False,
        "jsonData": {"httpMethod": "GET"},
    }
    try:
        create_status, create_body, _ = _http_request(
            host,
            port,
            "/api/datasources",
            timeout,
            method="POST",
            headers=headers,
            data=json.dumps(create_payload).encode("utf-8"),
        )
        result["create_status"] = create_status
    except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
        result["create_error"] = _friendly_error_from_exception(exc)
        return result

    datasource_id, datasource_uid = _extract_create_payload(create_body, expected_name=temp_name)
    result["datasource_id"] = datasource_id
    result["datasource_uid"] = datasource_uid

    if create_status not in {200, 201}:
        detail = _safe_excerpt(create_body) if create_body else f"status {create_status}"
        result["create_error"] = f"create failed: {detail}"
        return result
    if datasource_id is None and not datasource_uid:
        result["create_error"] = (
            "create response did not confirm the temporary datasource name and valid id/uid; "
            "returned resource was not used for proxy or cleanup"
        )
        return result

    result["create_ok"] = True

    probe_headers: dict[str, str] = {}
    if auth_header:
        probe_headers["Authorization"] = auth_header
    probe_started = time.monotonic()
    try:
        # Grafana 13 removed the legacy numeric datasource proxy route and
        # returns a local 404 before contacting the configured upstream. The
        # UID route is supported by current Grafana releases and keeps the
        # probe on the real server-side datasource path. Retain the numeric
        # fallback for older responses that do not include a UID.
        if datasource_uid:
            encoded_uid = urllib.parse.quote(datasource_uid, safe="")
            proxy_path = f"/api/datasources/proxy/uid/{encoded_uid}{upstream_path}"
        else:
            assert datasource_id is not None
            proxy_path = f"/api/datasources/proxy/{int(datasource_id)}{upstream_path}"
        result["probe_proxy_path"] = proxy_path
        probe_status, probe_body, _ = _http_request(
            host,
            port,
            proxy_path,
            timeout,
            headers=probe_headers,
        )
        result["probe_status"] = probe_status
        result["probe_ok"] = 200 <= int(probe_status) < 300
        if not result["probe_ok"]:
            result["probe_error"] = f"upstream returned status {probe_status}"
        result["probe_sample"] = _safe_full_line(probe_body)
    except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
        result["probe_ok"] = False
        result["probe_error"] = _friendly_error_from_exception(exc)
    finally:
        result["probe_elapsed_ms"] = int((time.monotonic() - probe_started) * 1000)

    cleanup_ok, cleanup_error = _delete_temp_datasource(
        host,
        port,
        timeout,
        auth_header,
        datasource_id,
        datasource_uid,
    )
    result["cleanup_ok"] = cleanup_ok
    result["cleanup_error"] = cleanup_error
    return result


def _build_credential_candidates(
    username: str | None,
    password: str | None,
    defcreds: bool,
) -> list[tuple[str, str, str]]:
    candidates: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    if password is not None:
        user = (username or "admin").strip() or "admin"
        pair = (user, password)
        candidates.append((user, password, "provided"))
        seen.add(pair)
    if defcreds:
        defaults = (
            ("admin", "admin"),
            ("admin", "changeme"),
            ("admin", "grafana"),
            ("admin", "password"),
            ("admin", "12345678"),
            ("grafana", "grafana"),
            ("grafana", "password"),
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


def _audit_grafana_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str | None,
    password: str | None,
    defcreds: bool,
    check_urls: list[str] | None,
    apitoken: str | None = None,
) -> dict[str, Any]:
    attempts = max(1, retries + 1)
    _THREAD_LOCAL_HTTP.legacy_selected_session = None
    _THREAD_LOCAL_HTTP.credential_result = {}
    last_error: str | None = None
    provided_credentials = password is not None or bool(apitoken)
    for attempt in range(attempts):
        started = time.monotonic()
        try:
            health_status, health_body, health_headers = _http_request(host, port, "/api/health", timeout)
            health_api_ok = _is_grafana_health_api_response(health_status, health_body)
            is_grafana, version = _looks_like_grafana_health(health_status, health_body)
            login_status = 0
            login_body = ""
            login_headers: dict[str, str] = {}
            if not health_api_ok or health_status in {401, 403}:
                login_status, login_body, login_headers = _http_request(host, port, "/login", timeout)
                if _looks_like_grafana_login(login_status, login_body, login_headers):
                    is_grafana = True
            if not is_grafana:
                return {
                    "timestamp": utc_now_iso(),
                    "host": host,
                    "port": port,
                    "is_grafana": False,
                    "status": "fail",
                    "auth_required": None,
                    "server_version": None,
                    "provided_credentials": provided_credentials,
                    "provided_username": username,
                    "provided_credentials_ok": None,
                    "default_credentials": None,
                    "defcreds_enabled": defcreds,
                    "attempted_credentials": [],
                    "attempted_credentials_count": 0,
                    "credential_attempts": [],
                    "credentials_source": None,
                    "effective_username": None,
                    "effective_password": None,
                    "datasource_count": None,
                    "datasources": None,
                    "auth_attempts": [],
                    "check_urls": check_urls,
                    "check_results": None,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "error": "service is not grafana",
                }

            # A confirmed Grafana may expose /api/health publicly while its UI
            # redirects to an external IdP. Inspect /login even in that case.
            if not login_body and is_grafana:
                try:
                    login_status, login_body, login_headers = _http_request(host, port, "/login", timeout)
                except (urllib.error.URLError, OSError, TimeoutError, ValueError):
                    # The service is already confirmed by /api/health. A slow
                    # IdP must not turn that positive detection into a failure.
                    login_status, login_body, login_headers = 0, "", {}
            sso = _grafana_sso_response(login_body, login_headers)
            auth_required = (
                True
                if sso is not None
                else _infer_grafana_auth_required(
                    host, port, timeout, health_status=health_status, health_api_ok=health_api_ok
                )
            )
            auth_method = "sso" if sso is not None else None
            if sso is not None:
                auth_required = True
            header_context = _grafana_header_context()
            if header_context is not None:
                auth_required = None
                auth_method = "custom_headers"

            errors: list[str] = []
            candidates = _build_credential_candidates(username, password, defcreds)
            attempted_credentials = 0
            credentials_source: str | None = None
            effective_username: str | None = None
            effective_password: str | None = None
            default_credentials = False
            provided_credentials_ok: bool | None = None
            auth_header: str | None = None
            candidates_checked = False
            auth_attempts: list[dict[str, Any]] = []
            auth_metadata: dict[str, Any] = {}

            def _limited_attempt(error: str | None, auth_metadata: dict[str, Any] = auth_metadata) -> bool:
                metadata = getattr(_THREAD_LOCAL_HTTP, "credential_result", {})
                auth_metadata.update(metadata)
                text = str(error or "").lower()
                return bool(metadata.get("auth_http_status") == 429 or metadata.get("auth_error_detail")) or any(
                    marker in text
                    for marker in (
                        "status=429",
                        "status 429",
                        "too many login attempts",
                        "too many requests",
                        "rate limit",
                        "account locked",
                    )
                )

            def _try_candidates(
                candidates_local: list[tuple[str, str, str]] = candidates,
                errors_local: list[str] = errors,
                auth_attempts_local: list[dict[str, Any]] = auth_attempts,
                auth_metadata: dict[str, Any] = auth_metadata,
            ) -> None:
                nonlocal candidates_checked
                nonlocal attempted_credentials, credentials_source, effective_username, effective_password
                nonlocal default_credentials, provided_credentials_ok, auth_header
                if (
                    candidates_checked
                    or auth_metadata.get("auth_error_detail")
                    or (not defcreds and auth_header is not None)
                ):
                    return
                candidates_checked = True
                for cand_user, cand_pass, source in candidates_local:
                    attempted_credentials += 1
                    try:
                        ok, cred_error = _verify_credentials(host, port, timeout, cand_user, cand_pass)
                    except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
                        if not defcreds:
                            raise
                        ok = None
                        cred_error = _friendly_error_from_exception(exc)
                    auth_attempts_local.append(
                        {
                            "username": cand_user,
                            "password": cand_pass,
                            "source": source,
                            "ok": ok,
                            "error": str(cred_error or ""),
                        }
                    )
                    if ok:
                        if auth_header is None:
                            credentials_source = source
                            effective_username = cand_user
                            effective_password = cand_pass
                            auth_header = _auth_header(cand_user, cand_pass)
                            session = getattr(_THREAD_LOCAL_HTTP, "credential_result", {}).get("session")
                            _THREAD_LOCAL_HTTP.legacy_selected_session = session
                            current_state = getattr(_THREAD_LOCAL_HTTP, "state", None)
                            if isinstance(current_state, GrafanaLifecycleState):
                                current_state.selected_session = session
                        if source == "default":
                            default_credentials = True
                        if source == "provided":
                            provided_credentials_ok = True
                    elif source == "provided" and ok is False:
                        provided_credentials_ok = False
                    if cred_error:
                        errors_local.append(cred_error)
                    if _limited_attempt(cred_error):
                        auth_metadata["auth_error_detail"] = cred_error
                        break
                    if ok and not defcreds:
                        break

            # E2E-batch fix: try `--apitoken` BEFORE the username/password
            # candidate loop. Grafana treats API keys and service-account
            # tokens as first-class credentials, so downstream fields must
            # reflect a successful token check just like a successful basic
            # auth check would.
            if apitoken:
                try:
                    token_ok, token_error = _verify_apitoken(host, port, timeout, apitoken)
                except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
                    if not defcreds:
                        raise
                    token_ok = None
                    token_error = _friendly_error_from_exception(exc)
                attempted_credentials += 1
                auth_attempts.append(
                    {
                        "username": None,
                        "password": None,
                        "token": apitoken,
                        "source": "apitoken",
                        "ok": token_ok,
                        "error": str(token_error or ""),
                    }
                )
                if token_ok:
                    provided_credentials_ok = True
                    credentials_source = "apitoken"
                    effective_username = None
                    auth_header = f"Bearer {apitoken}"
                elif token_ok is False:
                    provided_credentials_ok = False
                elif token_error:
                    errors.append(token_error)
                if _limited_attempt(token_error):
                    auth_metadata["auth_error_detail"] = token_error

            if (
                candidates
                and (auth_method != "sso" or provided_credentials)
                and (auth_required is True or auth_required is None or provided_credentials or defcreds)
            ):
                _try_candidates()

            datasources: list[dict[str, str]] | None = None
            datasource_count: int | None = None
            datasource_error: str | None = None

            if auth_required is False:
                datasources, datasource_error, datasource_status = _fetch_datasources(
                    host, port, timeout, auth_header=None
                )
                if datasource_error and datasource_status in {401, 403}:
                    auth_required = True
                    _try_candidates()

            unverified_token_read = bool(apitoken) and provided_credentials_ok is None and auth_header is None
            if (header_context is not None or unverified_token_read) and auth_header is None:
                actual_header = (
                    f"Bearer {apitoken}"
                    if apitoken
                    else _auth_header(username, password)
                    if username is not None and password is not None
                    else None
                )
                datasources, datasource_error, _ = _fetch_datasources(host, port, timeout, auth_header=actual_header)
            if auth_header is not None:
                datasources, datasource_error, _ = _fetch_datasources(
                    host,
                    port,
                    timeout,
                    auth_header=auth_header,
                )
            elif datasource_error:
                errors.append(datasource_error)

            if isinstance(datasources, list):
                datasource_count = len(datasources)

            check_results = None
            if check_urls:
                check_results = []
                for target_url in check_urls:
                    res = _run_temp_prometheus_check(
                        host,
                        port,
                        timeout,
                        auth_header,
                        target_url,
                    )
                    check_results.append(res)

            # E2E-batch fix: recognize a successful token check as
            # valid_credentials too. Previously only `effective_username` was
            # inspected, so `--apitoken glsa-...` (where effective_username
            # stays None) fell through to invalid_credentials_anonymous even
            # when Grafana had returned 200 to the Bearer probe.
            if effective_username is not None or (provided_credentials_ok is True and credentials_source == "apitoken"):
                status = "weak_default_creds" if credentials_source == "default" else "valid_credentials"
            elif auth_required is False and attempted_credentials > 0 and (provided_credentials or defcreds):
                status = (
                    "invalid_credentials_anonymous"
                    if provided_credentials_ok is False or any(item.get("ok") is False for item in auth_attempts)
                    else "open_no_auth"
                )
            elif auth_required is False:
                status = "open_no_auth"
            elif auth_required is True:
                status = "auth_required"
            else:
                status = "unknown_auth"

            dedup_errors: list[str] = []
            for item in errors:
                clean = str(item).strip()
                if not clean or clean in dedup_errors:
                    continue
                dedup_errors.append(clean)
            error = "; ".join(dedup_errors) if dedup_errors else None

            return {
                "timestamp": utc_now_iso(),
                "host": host,
                "port": port,
                "is_grafana": True,
                "status": status,
                "auth_required": auth_required,
                "auth_method": auth_method,
                **({"http_auth_context": header_context} if header_context is not None else {}),
                "sso_provider": sso.provider if sso is not None else None,
                "sso_protocol": sso.protocol if sso is not None else None,
                "sso_evidence": list(sso.evidence) if sso is not None else [],
                "server_version": version,
                "provided_credentials": provided_credentials,
                "provided_username": username,
                "provided_credentials_ok": provided_credentials_ok,
                "default_credentials": default_credentials,
                "defcreds_enabled": defcreds,
                # E2E-batch fix: `attempted_credentials` used to be exposed as an
                # int counter here, breaking every downstream JSON/render helper
                # that walks `attempted_credentials` as `list[dict]` (mongo/kafka/
                # postgres shape). Keep the auth-attempt shape uniform with the
                # rest of the modules and expose the count under a distinct key.
                "attempted_credentials": auth_attempts,
                "attempted_credentials_count": attempted_credentials,
                "credential_attempts": auth_attempts,
                "credentials_source": credentials_source,
                "effective_username": effective_username,
                "effective_password": effective_password,
                "datasource_count": datasource_count,
                **(
                    {"datasource_source": "custom_headers"}
                    if header_context is not None
                    else {"datasource_source": "supplied_token_unverified"}
                    if unverified_token_read
                    else {}
                ),
                "datasources": datasources,
                "auth_attempts": auth_attempts,
                "auth_http_status": auth_metadata.get("auth_http_status"),
                "auth_error_detail": auth_metadata.get("auth_error_detail"),
                "credential_attempts_skipped": max(0, len(candidates) + bool(apitoken) - attempted_credentials),
                "check_urls": check_urls,
                "check_results": check_results,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "error": error,
            }
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
            last_error = _friendly_error_from_exception(exc)
            if attempt >= attempts - 1:
                break
            time.sleep(_retry_delay(attempt))

    return {
        "timestamp": utc_now_iso(),
        "host": host,
        "port": port,
        "is_grafana": False,
        "status": "fail",
        "auth_required": None,
        "server_version": None,
        "provided_credentials": provided_credentials,
        "provided_username": username,
        "provided_credentials_ok": None,
        "default_credentials": None,
        "defcreds_enabled": defcreds,
        "attempted_credentials": [],
        "attempted_credentials_count": 0,
        "credential_attempts": [],
        "credentials_source": None,
        "effective_username": None,
        "effective_password": None,
        "datasource_count": None,
        "datasources": None,
        "auth_attempts": [],
        "check_urls": check_urls,
        "check_results": None,
        "elapsed_ms": None,
        "error": last_error or "connection failed",
    }


def _nxc_prefix(record: dict[str, Any]) -> str:
    host = _clip(str(record.get("host") or "-"), 64)
    port = str(record.get("port") or "-")
    return f"{'GRAFANA':<8}\t{host}\t{port}\t"


def _with_optional_datasources(record: dict[str, Any], message: str) -> str:
    return f"{message} (datasources:{format_count_value(record.get('datasource_count'))})"


def _format_detect_record(record: dict[str, Any], output_format: str) -> str:
    auth_required_value = record.get("auth_required")
    auth_text = auth_required_text(auth_required_value, record.get("auth_method"))
    if output_format == "json":
        return json.dumps(
            {
                "timestamp": record.get("timestamp"),
                "type": "detect",
                "host": record.get("host"),
                "port": record.get("port"),
                "service": "grafana",
                "detected": bool(record.get("is_grafana")),
                "auth_required": auth_required_value,
                "auth_method": record.get("auth_method"),
                "sso_provider": record.get("sso_provider"),
                "sso_protocol": record.get("sso_protocol"),
                "version": record.get("server_version"),
            },
            ensure_ascii=False,
        )
    suffix = f" (provider:{record['sso_provider']})" if auth_text == "sso" and record.get("sso_provider") else ""
    version = str(record.get("server_version") or "unknown")
    return f"{_nxc_prefix(record)} [*] Grafana Service (auth required:{auth_text}){suffix} (version:{version})"


def _format_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        payload = dict(record)
        payload.pop("effective_password", None)
        payload.pop("auth_attempts", None)
        return json.dumps(payload, ensure_ascii=False)

    status = str(record.get("status") or "fail")
    prefix = _nxc_prefix(record)
    err = _clip(str(record.get("error") or "-"), 72)

    if status == "open_no_auth":
        return ""
    attempts_raw = record.get("auth_attempts")
    has_attempt_history = isinstance(attempts_raw, list) and bool(attempts_raw)

    if status == "invalid_credentials_anonymous":
        if has_attempt_history:
            return ""
        return _with_optional_datasources(record, f"{prefix} [-] credentials invalid (anonymous access)")
    if status in {"valid_credentials", "weak_default_creds"}:
        if has_attempt_history:
            return ""
        user = str(record.get("effective_username") or "admin")
        source = str(record.get("credentials_source") or "")
        if source == "default":
            password_text = str(record.get("effective_password") or "")
            return _with_optional_datasources(record, f"{prefix} [+] {user}:{password_text}")
        return _with_optional_datasources(record, f"{prefix} [+] {user}")
    if status == "auth_required":
        if has_attempt_history:
            return ""
        # E2E fix: `attempted_credentials` is now the list of attempt dicts.
        # Read the count from `attempted_credentials_count` first, but keep a
        # `len()`-fallback so we render correctly against any older cached
        # records that still store the int in `attempted_credentials`.
        n_attempts_raw = record.get("attempted_credentials_count")
        if n_attempts_raw is None:
            legacy = record.get("attempted_credentials")
            if isinstance(legacy, list):
                n_attempts_raw = len(legacy)
            else:
                n_attempts_raw = legacy
        if int(n_attempts_raw or 0) > 0:
            return f"{prefix} [-] authentication required (credentials invalid)"
        return ""
    if status == "unknown_auth":
        return ""
    line = f"{prefix} [!] connection failed"
    if err != "-":
        return f"{line} err={err}"
    return line


def _format_auth_attempt_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if output_format != "txt":
        return []

    attempts_raw = record.get("auth_attempts")
    if not isinstance(attempts_raw, list) or not attempts_raw:
        return []

    attempts: list[dict[str, Any]] = [item for item in attempts_raw if isinstance(item, dict)]
    if not attempts:
        return []

    prefix = _nxc_prefix(record)
    lines: list[str] = []
    effective_username = record.get("effective_username")
    effective_password = record.get("effective_password")
    credentials_source = str(record.get("credentials_source") or "")
    for attempt in attempts:
        raw_username = attempt.get("username")
        raw_password = attempt.get("password")
        source = str(attempt.get("source") or "provided")
        token_attempt = raw_username is None and raw_password is None
        if token_attempt:
            credential_text = f"API token (source:{source})"
        else:
            username = str(raw_username or "admin")
            password = "" if raw_password is None else str(raw_password)
            password_text = "<empty>" if password == "" else password
            credential_text = f"{username}:{password_text}"
        ok = attempt.get("ok")
        if ok:
            if token_attempt:
                selected = effective_username is None and bool(credentials_source) and source == credentials_source
            else:
                selected = (
                    effective_username is not None
                    and str(raw_username or "admin") == str(effective_username)
                    and raw_password == effective_password
                    and (not credentials_source or source == credentials_source)
                )
            line = f"{prefix} [+] {credential_text}"
            lines.append(_with_optional_datasources(attempt_capabilities(record, attempt, selected=selected), line))
            continue
        if ok is None:
            reason = (
                "custom HTTP authentication headers"
                if record.get("http_auth_context", {}).get("source") == "custom_headers"
                else "token not verified"
                if token_attempt and record.get("datasource_source") == "supplied_token_unverified"
                else "api's unavailable"
            )
            lines.append(f"{prefix} [*] {credential_text} (unverified: {reason})")
        else:
            lines.append(f"{prefix} [-] {credential_text}")
    return lines


def _format_datasources_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if not bool(record.get("show_datasources")):
        return []
    datasources = record.get("datasources")
    if not isinstance(datasources, list) or not datasources:
        return []
    items: list[dict[str, str]] = []
    for item in datasources:
        if not isinstance(item, dict):
            continue
        items.append(
            {
                "name": str(item.get("name") or "-"),
                "type": str(item.get("type") or "-"),
                "url": str(item.get("url") or "-"),
                "access": str(item.get("access") or "-"),
            }
        )
    if not items:
        return []
    if output_format == "json":
        return [
            json.dumps(
                {
                    "timestamp": record.get("timestamp"),
                    "type": "datasources_dump",
                    "service": "grafana",
                    "host": record.get("host"),
                    "port": record.get("port"),
                    "datasource_count": len(items),
                    "datasources": items,
                },
                ensure_ascii=False,
            )
        ]
    prefix = _nxc_prefix(record)
    lines = [f"{prefix} [*] Datasources Enumeration (datasources:{len(items)})"]
    for item in items:
        lines.append(f"{prefix} name={item['name']} type={item['type']} url={item['url']} access={item['access']}")
    return lines


def _format_check_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    check_results = record.get("check_results")
    if not isinstance(check_results, list) or not check_results:
        return []

    if output_format == "json":
        lines: list[str] = []
        total = len(check_results)
        for i, res in enumerate(check_results, 1):
            payload = {
                "timestamp": record.get("timestamp"),
                "type": "ssrf_check",
                "service": "grafana",
                "host": record.get("host"),
                "port": record.get("port"),
                "index": i,
                "total": total,
                "target_url": res.get("target_url"),
                "probe_proxy_path": res.get("probe_proxy_path"),
                "create_ok": res.get("create_ok"),
                "create_status": res.get("create_status"),
                "create_error": res.get("create_error"),
                "probe_ok": res.get("probe_ok"),
                "probe_status": res.get("probe_status"),
                "probe_elapsed_ms": res.get("probe_elapsed_ms"),
                "probe_error": res.get("probe_error"),
                "probe_sample": res.get("probe_sample"),
                "cleanup_ok": res.get("cleanup_ok"),
                "cleanup_error": res.get("cleanup_error"),
            }
            lines.append(json.dumps(payload, ensure_ascii=False))
        return lines

    prefix = _nxc_prefix(record)
    lines = []

    for i, res in enumerate(check_results, 1):
        url = str(res.get("target_url") or "-")
        lines.append(f"{prefix} [*] Check {i}/{len(check_results)} → {url}")

        if res.get("create_ok"):
            lines.append(f"{prefix} [+]   temporary datasource created")
        else:
            err = res.get("create_error") or f"status {res.get('create_status')}"
            lines.append(f"{prefix} [!]   create failed → {err}")
            continue
        proxy_path = str(res.get("probe_proxy_path") or "").strip()
        if proxy_path:
            lines.append(f"{prefix} [*]   proxy request: GET {proxy_path}")

        if res.get("probe_ok"):
            elapsed = res.get("probe_elapsed_ms")
            status = res.get("probe_status")
            sample = res.get("probe_sample") or ""
            elapsed_part = f" elapsed={elapsed}ms" if elapsed is not None else ""
            lines.append(f"{prefix} [+]   probe succeeded status={status}{elapsed_part}")
            if sample:
                lines.append(f"{prefix}       sample: {_safe_full_line(sample)}")
        else:
            err = res.get("probe_error") or "unknown error"
            elapsed = res.get("probe_elapsed_ms")
            status = res.get("probe_status")
            elapsed_part = f" elapsed={elapsed}ms" if elapsed is not None else ""
            status_part = f" status={status}" if status is not None else ""
            lines.append(f"{prefix} [!]   probe failed{status_part}{elapsed_part} → {err}")
            sample = res.get("probe_sample") or ""
            if sample:
                lines.append(f"{prefix}       sample: {_safe_full_line(sample)}")

        if res.get("cleanup_ok"):
            lines.append(f"{prefix} [+]   temporary datasource deleted")
        elif res.get("cleanup_ok") is False:
            err = res.get("cleanup_error") or "unknown error"
            lines.append(f"{prefix} [!]   cleanup failed → {err}")

    return lines


def _render_colored_grafana_line(console: Console, line: str) -> bool:
    if render_colored_marker_line(
        console,
        line,
        tag="GRAFANA",
        literals=(("auth required:sso", "bright_green"), ("provider:keycloak", "cyan")),
        counts=(CountColorRule("datasources", "true_red", unknown_color="orange", zero_color="bright_green"),),
        extra_spans=lambda marker, payload: (
            [(payload.index("(unverified:") + 1, len(payload) - int(payload.endswith(")")), "orange")]
            if marker == "[*]" and "(unverified:" in payload
            else []
        ),
    ):
        return True
    if line.startswith("GRAFANA") and "\t" in line:
        return render_tagged_detail_line(console, line, tag="GRAFANA", default_color="orange")
    return False


def _call_audit_grafana_host_with_stage_debug(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    username: str | None,
    password: str | None,
    defcreds: bool,
    check_urls: list[str] | None,
    *,
    show_datasources: bool,
    apitoken: str | None = None,
    run_deep_checks: bool,
    debug: bool,
    debug_emit: Callable[[str], None] | None,
) -> dict[str, Any]:
    started = time.monotonic()
    try:
        record = _audit_grafana_host(
            host,
            port,
            timeout,
            retries,
            username,
            password,
            defcreds,
            check_urls if run_deep_checks else None,
            apitoken=apitoken,
        )
    except TypeError as exc:
        # E2E-batch fix: tests monkeypatch `_audit_grafana_host` with fakes
        # that predate the `apitoken` kwarg. Fall back to the legacy signature
        # when only the newly-added keyword is missing.
        if not is_signature_compat_typeerror(exc, expected_keywords={"apitoken"}):
            raise
        record = _audit_grafana_host(
            host,
            port,
            timeout,
            retries,
            username,
            password,
            defcreds,
            check_urls if run_deep_checks else None,
        )

    result: dict[str, Any] = dict(record)
    result["show_datasources"] = bool(show_datasources and run_deep_checks)

    attempts = max(1, retries + 1)
    status = str(result.get("status") or "fail")
    is_grafana = bool(result.get("is_grafana"))
    elapsed_ms = int((time.monotonic() - started) * 1000)
    telemetry = StageTelemetryBuilder(host=host, port=port, attempts=attempts, debug=debug, debug_emit=debug_emit)
    if debug and (result.get("auth_required") is None or result.get("error")):
        telemetry.debug(
            "grafana_auth "
            + json.dumps(
                {
                    "host": host,
                    "port": port,
                    "auth_required": result.get("auth_required"),
                    "error": result.get("error"),
                },
                ensure_ascii=False,
            )
        )
    if attempts > 1 and status == "fail":
        telemetry.debug(format_retry_decision(_STAGE_DETECT_PROTOCOL, 1, attempts, _retry_delay(0), "error"))

    detect_result = "ok" if is_grafana else ("error" if status == "fail" else "skip")
    detect_error = str(result.get("error") or "") if detect_result == "error" else None
    telemetry.stage(_STAGE_DETECT_PROTOCOL, detect_result, detect_error, 0)

    auth_result = (
        "ok"
        if is_grafana and status in _GRAFANA_DEEP_STATUSES.union({"auth_required", "unknown_auth"})
        else detect_result
    )
    telemetry.stage(_STAGE_AUTH_INFERENCE, auth_result, detect_error if auth_result == "error" else None, 0)

    if run_deep_checks and status in _GRAFANA_DEEP_STATUSES:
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


def _merge_stage2_record(detect_record: dict[str, Any], deep_record: dict[str, Any]) -> dict[str, Any]:
    return merge_stage_records(detect_record, deep_record)


def detect_grafana(ctx: Any, options: dict[str, Any]) -> dict[str, Any]:
    return run_sync(_detect_grafana_steps(ctx, options))


def _detect_grafana_steps(ctx: Any, options: dict[str, Any]) -> Any:
    if isinstance(ctx.lifecycle_state, GrafanaLifecycleState):
        _activate_grafana_transport(ctx.lifecycle_state)
        ctx.lifecycle_state.http_attempts.clear()
    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    last_error: str | None = None
    for attempt in range(attempts):
        started = time.monotonic()
        try:
            health_status, health_body, _health_headers = yield DetectCall(
                _http_request,
                (str(ctx.host), int(ctx.port), "/api/health", float(getattr(ctx.args, "timeout", 5.0))),
                {},
            )
            health_api_ok = _is_grafana_health_api_response(health_status, health_body)
            is_grafana, version = _looks_like_grafana_health(health_status, health_body)
            login_body = ""
            login_headers: dict[str, str] = {}
            login_status = 0
            if not health_api_ok or health_status in {401, 403}:
                login_status, login_body, login_headers = yield DetectCall(
                    _http_request,
                    (str(ctx.host), int(ctx.port), "/login", float(getattr(ctx.args, "timeout", 5.0))),
                    {},
                )
                is_grafana = is_grafana or _looks_like_grafana_login(login_status, login_body, login_headers)
            health_doc = _load_json_dict(health_body) if not is_grafana and health_status == 200 else None
            hidden_version = (
                health_status == 200
                and isinstance(health_doc, dict)
                and health_doc.get("database") == "ok"
                and isinstance(health_doc.get("commit"), str)
                and health_doc.get("version") in (None, "")
            )
            if not is_grafana and (health_status in {401, 403} or login_status in {401, 403} or hidden_version):
                try:
                    boot_status, boot_body, _boot_headers = yield DetectCall(
                        _http_request,
                        (str(ctx.host), int(ctx.port), "/bootdata", float(getattr(ctx.args, "timeout", 5.0))),
                        {},
                    )
                    is_grafana, version = _grafana_bootdata_identity(boot_status, boot_body)
                except (urllib.error.URLError, OSError, TimeoutError, ValueError):
                    pass
            if not is_grafana:
                unavailable = [
                    f"{path} status={status}"
                    for path, status in (("/api/health", health_status), ("/login", login_status))
                    if status in {401, 403, 429} or status >= 500
                ]
                recent = (
                    list(ctx.lifecycle_state.http_attempts)
                    if isinstance(ctx.lifecycle_state, GrafanaLifecycleState)
                    else []
                )
                unavailable.extend(
                    str(item["error"] or "response truncated") for item in recent if item["error"] or item["truncated"]
                )
                return {
                    "timestamp": utc_now_iso(),
                    "host": str(ctx.host),
                    "port": int(ctx.port),
                    "is_grafana": False,
                    "status": "fail" if unavailable else "not_grafana",
                    "auth_required": None,
                    "server_version": version,
                    "provided_credentials": False,
                    "attempted_credentials": [],
                    "attempted_credentials_count": 0,
                    "credential_attempts": [],
                    "auth_attempts": [],
                    "show_datasources": bool(options["show_datasources"]),
                    "check_urls": list(options["check_urls"]),
                    "check_results": None,
                    "error": "Grafana detection unavailable: " + "; ".join(unavailable)
                    if unavailable
                    else "service is not grafana",
                    **({"operational_failure": True, "detection_http_attempts": recent} if unavailable else {}),
                }
            if not login_body:
                try:
                    _login_status, login_body, login_headers = yield DetectCall(
                        _http_request,
                        (str(ctx.host), int(ctx.port), "/login", float(getattr(ctx.args, "timeout", 5.0))),
                        {},
                    )
                except (urllib.error.URLError, OSError, TimeoutError, ValueError):
                    # /api/health already proved Grafana. SSO enrichment is a
                    # best-effort probe and cannot invalidate that result.
                    login_body, login_headers = "", {}
            sso = _grafana_sso_response(login_body, login_headers)
            auth_required = (
                True
                if sso is not None
                else (
                    yield DetectCall(
                        _infer_grafana_auth_required,
                        (str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0))),
                        {"health_status": health_status, "health_api_ok": health_api_ok},
                    )
                )
            )
            auth_method = "sso" if sso is not None else None
            if sso is not None:
                auth_required = True
            header_context = _grafana_header_context()
            if header_context is not None:
                auth_required = None
                auth_method = "custom_headers"
            if bool(getattr(ctx.args, "debug", False)) and callable(getattr(ctx, "debug_emit", None)):
                ctx.debug_emit(
                    "grafana_auth_inference "
                    + json.dumps({"host": ctx.host, "port": ctx.port, "auth_required": auth_required})
                )
            explicit_auth = bool(
                str(getattr(ctx.args, "apitoken", "") or "").strip()
                or getattr(ctx.args, "password", None) is not None
                or getattr(ctx.args, "username", None) is not None
            )
            renderer_version = (
                (
                    yield DetectCall(
                        _fetch_renderer_plugin_version,
                        (str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0)), None),
                        {},
                    )
                )
                if bool(getattr(ctx.args, "enum_cve", False))
                else None
            )
            return {
                "timestamp": utc_now_iso(),
                "host": str(ctx.host),
                "port": int(ctx.port),
                "is_grafana": True,
                "status": "open_no_auth"
                if auth_required is False
                else "auth_required"
                if auth_required is True
                else "unknown_auth",
                "auth_required": auth_required,
                "auth_method": auth_method,
                **({"http_auth_context": header_context} if header_context is not None else {}),
                "sso_provider": sso.provider if sso is not None else None,
                "sso_protocol": sso.protocol if sso is not None else None,
                "sso_evidence": list(sso.evidence) if sso is not None else [],
                "credential_verification_status": (
                    "unavailable" if sso is not None and not explicit_auth else "available"
                ),
                "server_version": version,
                "renderer_plugin_version": renderer_version,
                "provided_credentials": False,
                "provided_username": None,
                "provided_credentials_ok": None,
                "default_credentials": False,
                "defcreds_enabled": False,
                "attempted_credentials": [],
                "attempted_credentials_count": 0,
                "credential_attempts": [],
                "credentials_source": None,
                "effective_username": None,
                "effective_password": None,
                "datasource_count": None,
                "datasources": None,
                "auth_attempts": [],
                "show_datasources": bool(options["show_datasources"]),
                "check_urls": list(options["check_urls"]),
                "check_results": None,
                "elapsed_ms": int((time.monotonic() - started) * 1000),
                "error": None,
            }
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
            last_error = _friendly_error_from_exception(exc)
            if attempt >= attempts - 1:
                break
            (yield DetectDelay(_retry_delay(attempt)))
    return {
        "timestamp": utc_now_iso(),
        "host": str(ctx.host),
        "port": int(ctx.port),
        "is_grafana": False,
        "status": "fail",
        "auth_required": None,
        "server_version": None,
        "provided_credentials": False,
        "attempted_credentials": [],
        "attempted_credentials_count": 0,
        "credential_attempts": [],
        "auth_attempts": [],
        "show_datasources": bool(options["show_datasources"]),
        "check_urls": list(options["check_urls"]),
        "check_results": None,
        "error": last_error or "connection failed",
        **(
            {"detection_http_attempts": list(ctx.lifecycle_state.http_attempts)}
            if isinstance(ctx.lifecycle_state, GrafanaLifecycleState)
            else {}
        ),
    }


def authenticate_grafana(ctx: Any, detect_record: Any, options: dict[str, Any]) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, GrafanaLifecycleState):
        raise TypeError("grafana lifecycle state is unavailable")
    _activate_grafana_transport(state)
    _THREAD_LOCAL_HTTP.credential_result = {}
    record = dict(detect_record.to_dict() if hasattr(detect_record, "to_dict") else detect_record)
    record.pop("datasource_source", None)
    record.pop("request_capabilities", None)
    credential = ctx.credential
    token = str(credential.token or "").strip() or None
    username = credential.username
    password = credential.password
    source = str(credential.source or "provided")
    if source == "anonymous" and (token is not None or username is not None or password is not None):
        source = "provided"
    if token is None and username is None and password is None:
        return record
    continue_after_error = bool(getattr(ctx.args, "defcreds", False))
    if token is not None:
        try:
            ok, error = _verify_apitoken(
                str(ctx.host),
                int(ctx.port),
                float(getattr(ctx.args, "timeout", 5.0)),
                token,
            )
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
            if not continue_after_error:
                raise
            ok = None
            error = _friendly_error_from_exception(exc)
        attempt: dict[str, Any] = {
            "username": None,
            "password": None,
            "token": token,
            "source": source,
            "ok": ok,
            "error": error or "",
        }
        auth_header = f"Bearer {token}"
    else:
        effective_user = (username or "admin").strip() or "admin"
        effective_password = password or ""
        try:
            ok, error = _verify_credentials(
                str(ctx.host),
                int(ctx.port),
                float(getattr(ctx.args, "timeout", 5.0)),
                effective_user,
                effective_password,
            )
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
            if not continue_after_error:
                raise
            ok = None
            error = _friendly_error_from_exception(exc)
        attempt = {
            "username": effective_user,
            "password": effective_password,
            "source": source,
            "ok": ok,
            "error": error or "",
        }
        auth_header = _auth_header(effective_user, effective_password)
        username, password = effective_user, effective_password
    if ok is False and state.auth_header == auth_header:
        # Rejection of the selected actor invalidates its reusable transport
        # and data proof. A different failed candidate must leave it intact.
        state.auth_header = None
        state.credentials_source = None
        state.effective_username = None
        state.effective_password = None
        state.selected_session = None
        state.deep_record = None
        state.deep_record_context = None
        state.prefetched_data = None
        if state.header_read_context == _grafana_read_context(ctx, auth_header):
            state.header_read_context = None
            state.header_read_data = None
    state.auth_attempts.append(attempt)
    if bool(getattr(ctx.args, "debug", False)) and callable(getattr(ctx, "debug_emit", None)):
        ctx.debug_emit(
            "grafana_auth "
            + json.dumps(
                {
                    "host": ctx.host,
                    "port": ctx.port,
                    "username": username,
                    "source": source,
                    "verified": ok,
                    "error": error,
                },
                ensure_ascii=False,
            )
        )
    datasource_probe = None
    header_context = _grafana_header_context()
    actual_unverified_read = header_context is not None or (token is not None and ok is None)
    if header_context is not None:
        record["http_auth_context"] = header_context
    elif actual_unverified_read:
        record["datasource_source"] = "supplied_token_unverified"
    if ok or actual_unverified_read:
        selected_session = state.selected_session
        state.selected_session = getattr(_THREAD_LOCAL_HTTP, "credential_result", {}).get("session")
        try:
            datasource_probe = _fetch_datasources(
                str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0)), auth_header=auth_header
            )
            items, datasource_error, datasource_status = datasource_probe
            attempt["request_capabilities" if actual_unverified_read else "credential_capabilities"] = {
                "datasource_count": len(items) if isinstance(items, list) else None,
                "datasource_error": datasource_error,
                "datasource_http_status": datasource_status,
            }
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
            attempt["request_capabilities" if actual_unverified_read else "credential_capabilities"] = {
                "datasource_count": None,
                "datasource_error": str(exc),
            }
        finally:
            state.selected_session = selected_session
    if actual_unverified_read:
        state.deep_record = None
        state.deep_record_context = None
        state.header_read_context = _grafana_read_context(ctx, auth_header)
        state.header_read_data = datasource_probe
    verification = getattr(_THREAD_LOCAL_HTTP, "credential_result", {})
    if ok and (state.auth_header is None or bool(getattr(ctx.args, "_spray_capabilities", False))):
        state.selected_session = verification.get("session")
    if ok and not record.get("server_version"):
        try:
            health_status, health_body, _headers = _http_request(
                str(ctx.host),
                int(ctx.port),
                "/api/health",
                float(getattr(ctx.args, "timeout", 5.0)),
                headers={"Authorization": auth_header},
            )
            health_ok, version = _looks_like_grafana_health(health_status, health_body)
            if health_ok and version:
                record["server_version"] = version
        except (urllib.error.URLError, OSError, TimeoutError, ValueError):
            pass  # Optional metadata must not erase a verified login.
    if ok and (state.auth_header is None or bool(getattr(ctx.args, "_spray_capabilities", False))):
        state.auth_header = auth_header
        state.credentials_source = source
        state.effective_username = username
        state.effective_password = password
        if bool(getattr(ctx.args, "_spray_capabilities", False)):
            state.deep_record = None
            state.deep_record_context = None
            state.prefetched_data = None
        if (
            bool(getattr(ctx.args, "defcreds", False))
            or bool(getattr(ctx.args, "_spray_capabilities", False))
            or not options.get("check_urls")
        ):
            # Later rejected pairs can lock Basic Auth in Grafana. Preserve the
            # capabilities of this independently verified pair while still
            # checking every requested default credential.
            try:
                datasources = datasource_probe if datasource_probe is not None else (None, "capability probe failed", 0)
                checks = [
                    _run_temp_prometheus_check(
                        str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0)), auth_header, target_url
                    )
                    for target_url in options.get("check_urls", [])
                ]
                state.prefetched_data = {"datasources": datasources, "check_results": checks}
            except (urllib.error.URLError, OSError, TimeoutError, ValueError):
                # Data collection will make its normal request and report any
                # persistent failure without turning a proven pair into a miss.
                state.prefetched_data = None
    if ok and bool(getattr(ctx.args, "enum_cve", False)) and not record.get("renderer_plugin_version"):
        record["renderer_plugin_version"] = _fetch_renderer_plugin_version(
            str(ctx.host), int(ctx.port), float(getattr(ctx.args, "timeout", 5.0)), auth_header
        )
    anonymous_open = record.get("auth_required") is False
    status = (
        "weak_default_creds"
        if ok and source == "default"
        else "valid_credentials"
        if ok
        else "invalid_credentials_anonymous"
        if anonymous_open and ok is False
        else "open_no_auth"
        if anonymous_open
        else "unknown_auth"
        if ok is None
        else "auth_required"
    )
    record.update(
        {
            "timestamp": utc_now_iso(),
            "status": status,
            "provided_credentials": source != "default",
            "provided_username": username,
            "provided_credentials_ok": ok if source != "default" else None,
            "default_credentials": bool(ok and source == "default"),
            "defcreds_enabled": source == "default",
            "attempted_credentials": list(state.auth_attempts),
            "attempted_credentials_count": len(state.auth_attempts),
            "credential_attempts": list(state.auth_attempts),
            "auth_attempts": list(state.auth_attempts),
            "credentials_source": source if ok else None,
            "effective_username": username if ok else None,
            "effective_password": password if ok else None,
            "error": None if ok or anonymous_open else error,
            "auth_http_status": verification.get("auth_http_status"),
            "auth_error_detail": verification.get("auth_error_detail") or (error if ok is None else None),
            "credential_capabilities": attempt.get("credential_capabilities", {}),
            **({"request_capabilities": attempt.get("request_capabilities", {})} if actual_unverified_read else {}),
        }
    )
    return record


def collect_grafana_data(ctx: Any, source_record: Any, options: dict[str, Any]) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, GrafanaLifecycleState):
        raise TypeError("grafana lifecycle state is unavailable")
    _activate_grafana_transport(state)
    header_context = _grafana_header_context()
    source = source_record.to_dict() if hasattr(source_record, "to_dict") else source_record
    actual_unverified_read = (
        header_context is not None or source.get("datasource_source") == "supplied_token_unverified"
    )
    read_auth_header = _grafana_selected_request_header(ctx) if actual_unverified_read else state.auth_header
    read_context = _grafana_read_context(ctx, read_auth_header)
    data_context = (
        read_context,
        tuple(sorted((state.selected_session or {}).items())) if not actual_unverified_read else (),
        bool(options["show_datasources"]),
        tuple(options["check_urls"]),
        bool(getattr(ctx.args, "discover", False)),
    )
    if state.deep_record is not None and state.deep_record_context == data_context:
        return state.deep_record
    stale_data_context = state.deep_record_context is not None and state.deep_record_context != data_context
    record = dict(source_record.to_dict() if hasattr(source_record, "to_dict") else source_record)
    runtime_attempts = record.get("attempted_credentials")

    def _attempt_key(attempt: dict[str, Any]) -> tuple[str | None, str | None, str, str | None]:
        raw_username = attempt.get("username")
        raw_password = attempt.get("password")
        source = str(attempt.get("source") or "provided")
        if raw_username is None and raw_password is None:
            return None, None, source, str(attempt["token"]) if attempt.get("token") is not None else None
        return (
            str(raw_username or "admin"),
            "" if raw_password is None else str(raw_password),
            source,
            None,
        )

    merged_attempts = list(state.auth_attempts)
    if isinstance(runtime_attempts, list):
        actual_by_key: dict[tuple[str | None, str | None, str, str | None], deque[dict[str, Any]]] = {}
        for attempt in state.auth_attempts:
            actual_by_key.setdefault(_attempt_key(attempt), deque()).append(attempt)
        merged_attempts = []
        for runtime_attempt in runtime_attempts:
            if not isinstance(runtime_attempt, dict):
                continue
            key = _attempt_key(runtime_attempt)
            actual_attempts = actual_by_key.get(key)
            if actual_attempts:
                merged_attempts.append(dict(actual_attempts.popleft()))
                continue
            merged_attempts.append(
                {
                    "username": key[0],
                    "password": key[1],
                    "source": key[2],
                    **({"token": key[3]} if key[3] is not None else {}),
                    "ok": True
                    if str(runtime_attempt.get("status") or "") in {"valid_credentials", "weak_default_creds"}
                    else runtime_attempt.get("ok")
                    if type(runtime_attempt.get("ok")) is bool
                    else runtime_attempt.get("provided_credentials_ok")
                    if type(runtime_attempt.get("provided_credentials_ok")) is bool
                    else None,
                    "error": str(runtime_attempt.get("error") or ""),
                }
            )
    record["attempted_credentials"] = merged_attempts
    record["attempted_credentials_count"] = len(merged_attempts)
    record["credential_attempts"] = merged_attempts
    record["auth_attempts"] = merged_attempts
    record["defcreds_enabled"] = bool(record.get("defcreds_enabled")) or any(
        str(attempt.get("source") or "") == "default" for attempt in merged_attempts
    )
    timeout = float(getattr(ctx.args, "timeout", 5.0))
    header_context = _grafana_header_context()
    read_auth_header = _grafana_selected_request_header(ctx) if actual_unverified_read else state.auth_header
    if header_context is not None:
        record["http_auth_context"] = header_context
        record["datasource_source"] = "custom_headers"
        record["auth_required"] = None
    if bool(getattr(ctx.args, "_spray_capabilities", False)) and state.auth_header and not record.get("server_version"):
        try:
            health_status, health_body, _headers = _http_request(
                str(ctx.host),
                int(ctx.port),
                "/api/health",
                timeout,
                headers={"Authorization": state.auth_header},
            )
            health_ok, version = _looks_like_grafana_health(health_status, health_body)
            if health_ok and version:
                record["server_version"] = version
        except (urllib.error.URLError, OSError, TimeoutError, ValueError):
            pass  # Exact version is optional; do not erase a verified login.
    prefetched = None if actual_unverified_read or stale_data_context else state.prefetched_data
    if actual_unverified_read and state.header_read_context == read_context and state.header_read_data is not None:
        prefetched = {"datasources": state.header_read_data, "check_results": None}
    if prefetched is None and bool(getattr(ctx.args, "discover", False)) and not options["show_datasources"]:
        # Discovery reads the complete configuration through its bounded JSON
        # reader; do not first materialize a capped inventory response here.
        datasources, datasource_error, datasource_status = None, None, None
    elif prefetched is None:
        datasources, datasource_error, datasource_status = _fetch_datasources(
            str(ctx.host),
            int(ctx.port),
            timeout,
            auth_header=read_auth_header,
        )
    else:
        datasources, datasource_error, datasource_status = prefetched["datasources"]
    if datasource_status in {401, 403} and state.auth_header is None and not actual_unverified_read:
        record["auth_required"] = True
        record["status"] = "auth_required"
    record["datasources"] = datasources
    record["datasource_count"] = len(datasources) if isinstance(datasources, list) else None
    record["show_datasources"] = bool(options["show_datasources"])
    record["check_results"] = (
        prefetched["check_results"]
        if prefetched is not None and prefetched["check_results"] is not None
        else [
            _run_temp_prometheus_check(str(ctx.host), int(ctx.port), timeout, read_auth_header, target_url)
            for target_url in options["check_urls"]
        ]
    )
    record["check_urls"] = list(options["check_urls"])
    if datasource_error:
        record["error"] = datasource_error
    if bool(getattr(ctx.args, "discover", False)):
        ready = getattr(ctx, "emit_ready_inventory", None)
        if callable(ready):
            ready(record)
        from .discover import discover

        record["content_discovery"] = discover(ctx, record)
    state.deep_record = record
    state.deep_record_context = data_context
    return record


# Typed runner boundary -----------------------------------------------------
host_stage = _call_audit_grafana_host_with_stage_debug


_ASYNC_DETECT_STEPS = {
    _fetch_datasources: _fetch_datasources_steps,
    _fetch_renderer_plugin_version: _fetch_renderer_plugin_version_steps,
    _http_request: _http_request_steps,
    _infer_grafana_auth_required: _infer_grafana_auth_required_steps,
    detect_grafana: _detect_grafana_steps,
}
