"""GitLab audit stage."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from html.parser import HTMLParser
from http.cookies import SimpleCookie
from typing import Any

from ...auth_detection import auth_required_text, detect_browser_sso
from ...clients.http_api import (
    HttpApiClient,
    HttpClientConfig,
    build_http_target_url,
    format_http_authority,
    http_response_origin,
    http_response_requires_https,
    http_scheme_candidates,
)
from ...clients.http_session import HttpSessionPool
from ...console import Console
from ...detection_io import DetectCall, DetectDelay, HttpRead, run_sync
from ...html_fingerprint import markup_evidence
from ...http_headers import http_auth_header_context
from ...rendering import CountColorRule, render_colored_marker_line, render_tagged_detail_line
from ...scheduler import BoundedScheduler
from ...stage_runtime import (
    StageTelemetryBuilder,
    format_retry_decision,
    merge_stage_records,
)
from ...utils import utc_now_iso

_CONNECTION_TIMEOUT_PREFIX = "connection timeout"
_CONNECTION_REFUSED_PREFIX = "connection refused"
_STAGE_DETECT_PROTOCOL = "detect_protocol"
_STAGE_AUTH_INFERENCE = "auth_inference_credentials"
_STAGE_ACCESS_CAPABILITIES = "access_capabilities"
_STAGE_DATA = "data"
_GITLAB_DEEP_STATUSES = {"detected", "valid_credentials", "invalid_credentials"}
_PUBLIC_ENDPOINT_PATHS: tuple[str, ...] = (
    "/api/v4/version",
    "/-/health",
    "/-/readiness",
    "/-/liveness",
    "/help",
    "/explore/projects",
)
_DEFAULT_CLONE_DIR = "./gitlab_clones"
_MAX_PER_PAGE = 100
_MAX_PROJECT_PAGES = 100
_GIT_CLONE_TIMEOUT_SECONDS = 300


@dataclass
class GitLabLifecycleState:
    token_valid: bool | None = None
    token_user: dict[str, Any] | None = None
    token_error: str | None = None
    token_capability: str | None = None
    deep_record: dict[str, Any] | None = None
    http: HttpSessionPool | None = None
    scheme: str | None = None
    host: str | None = None
    port: int | None = None
    origin_resolved: bool = False
    web_auth_blocked: bool = False
    web_observed_user: dict[str, Any] | None = None

    def close(self) -> None:
        if self.http is not None:
            self.http.close()
            self.http = None


_THREAD_LOCAL_HTTP = threading.local()
_DETECT_RESPONSE_CAP = 256 * 1024


def gitlab_lifecycle_state_factory(ctx: Any) -> GitLabLifecycleState:
    target_scheme = str(getattr(getattr(ctx, "target", None), "scheme", "") or "").lower()
    return GitLabLifecycleState(
        http=HttpSessionPool(
            timeout=float(getattr(ctx.args, "timeout", 1.0)),
            insecure=True,
            proxy=getattr(ctx.args, "_proxy_config", None),
        ),
        scheme=target_scheme if target_scheme in {"http", "https"} else None,
        host=str(getattr(ctx, "host", "") or "") or None,
        port=int(ctx.port) if getattr(ctx, "port", None) is not None else None,
    )


def _activate_gitlab_transport(state: GitLabLifecycleState) -> None:
    _THREAD_LOCAL_HTTP.state = state


def _clip(text: str, width: int = 72) -> str:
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


def _normalize_path(path: str) -> str:
    raw = str(path or "").strip()
    if not raw:
        return "/"
    if raw.startswith("http://") or raw.startswith("https://"):
        return raw
    if not raw.startswith("/"):
        raw = "/" + raw
    return raw


def _build_base_url(host: str, port: int, use_https: bool) -> str:
    scheme = "https" if use_https else "http"
    return f"{scheme}://{format_http_authority(host, port)}"


def _http_request(
    host: str,
    port: int,
    method: str,
    path: str,
    timeout: float,
    *,
    use_https: bool,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    response_size_cap: int | None = None,
) -> tuple[int, bytes, dict[str, str], str | None]:
    return run_sync(
        _http_request_steps(
            host,
            port,
            method,
            path,
            timeout,
            use_https=use_https,
            headers=headers,
            body=body,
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
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    response_size_cap: int | None = None,
) -> Any:
    request_headers = {"User-Agent": "RedPosture/1.0"}
    if headers:
        request_headers.update(headers)
    state = getattr(_THREAD_LOCAL_HTTP, "state", None)
    normalized_endpoint = _normalize_path(path).partition("?")[0]
    cap = (
        _DETECT_RESPONSE_CAP
        if normalized_endpoint in {"/users/sign_in", "/api/v4/version", "/api/v4/user"}
        else 10 * 1024 * 1024
    )
    if response_size_cap is not None:
        cap = max(1, int(response_size_cap))
    if isinstance(state, GitLabLifecycleState) and state.http is not None:
        absolute_url = path.startswith("http://") or path.startswith("https://")
        request_host = state.host or str(host)
        request_port = state.port or int(port)
        preferred = state.scheme or ("https" if use_https else "http")
        schemes = (
            (preferred,)
            if absolute_url or method.upper() not in {"GET", "HEAD"}
            else http_scheme_candidates(preferred, request_port, tls_ports=frozenset({443, 8443}))
        )
        response = None
        for scheme in schemes:
            url = (
                path
                if absolute_url
                else build_http_target_url(
                    request_host,
                    request_port,
                    _normalize_path(path),
                    default_scheme=scheme,
                    override_bound_scheme=True,
                )
            )
            response = yield HttpRead(
                state.http,
                method,
                url,
                {
                    "headers": request_headers,
                    "body": body,
                    "timeout": timeout,
                    "response_size_cap": cap,
                    "allow_cross_origin_redirects": True,
                    "preserve_authorization_on_cross_origin": True,
                },
            )
            if response.error is None and not (
                not absolute_url
                and scheme == "http"
                and http_response_requires_https(
                    response.status, getattr(response, "body", getattr(response, "text", ""))
                )
            ):
                if not absolute_url:
                    state.scheme, state.host, state.port = http_response_origin(
                        response,
                        fallback_scheme=scheme,
                        fallback_host=request_host,
                        fallback_port=request_port,
                    )
                    state.origin_resolved = True
                break
        assert response is not None
    else:
        if path.startswith("http://") or path.startswith("https://"):
            url = path
        else:
            url = build_http_target_url(
                host,
                port,
                _normalize_path(path),
                default_scheme="https" if use_https else "http",
            )
        response = yield DetectCall(
            HttpApiClient(
                HttpClientConfig(
                    timeout=timeout,
                    insecure=True,
                    response_size_cap=cap,
                    allow_cross_origin_redirects=True,
                )
            ).request,
            (method, url),
            {"headers": request_headers, "body": body, "timeout": timeout},
        )
    if response.error:
        return 0, b"", {}, _friendly_error_text(response.error)
    response_headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
    if getattr(response, "truncated", False):
        response_headers["x-redposture-truncated"] = "true"
    return int(response.status), response.body, response_headers, None


def _json_loads_bytes(raw: bytes) -> Any:
    return json.loads(raw.decode("utf-8", errors="replace"))


def _gitlab_api_headers(token: str | None) -> dict[str, str]:
    if not token:
        return {}
    return {"PRIVATE-TOKEN": token}


def _gitlab_custom_auth_context(token: str | None = None) -> dict[str, Any] | None:
    context = http_auth_header_context(_gitlab_api_headers(token))
    if not context.custom_header_names:
        return None
    return {
        "source": "custom_headers",
        "header_names": list(context.custom_header_names),
        "replaced_header_names": list(context.replaced_header_names),
        "reason": "custom HTTP authentication headers ("
        + ", ".join(context.custom_header_names)
        + "); request identity is separate from the submitted credential",
    }


def _scope_gitlab_header_record(
    record: dict[str, Any], token: str | None, *, catalogue_read: bool = False
) -> dict[str, Any]:
    context = _gitlab_custom_auth_context(token)
    if context is None:
        return record
    record.update(http_auth_context=context, inventory_source="custom_headers", public_projects_source="custom_headers")
    record["custom_header_endpoints"] = list(
        record.get("open_endpoints") or record.get("custom_header_endpoints") or []
    )
    record["open_endpoints"] = []
    if catalogue_read and record.get("token_valid") is not True:
        for source, destination in (
            ("token_projects", "custom_header_projects"),
            ("token_projects_count", "custom_header_projects_count"),
            ("token_access", "custom_header_access"),
        ):
            if source in record:
                record[destination] = record[source]
                record[source] = None
        record["custom_header_projects_error"] = record.get("token_projects_error")
        # The verifier reason and catalogue reason describe different APIs.
        record["token_projects_error"] = record.get("credential_verification_reason") or context["reason"]
    return record


def _looks_like_gitlab_user(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    user_id = payload.get("id")
    username = payload.get("username")
    gitlab_fields = {"state", "web_url", "created_at", "avatar_url", "namespace_id", "bot"}
    return (
        isinstance(user_id, int)
        and not isinstance(user_id, bool)
        and isinstance(username, str)
        and bool(username.strip())
        and bool(gitlab_fields.intersection(payload))
    )


def _gitlab_identity_rejected(status: int, payload: Any) -> bool:
    """Recognize the native user API rejection, not a proxy's generic 401."""
    return status == 401 and isinstance(payload, dict) and payload.get("message") == "401 Unauthorized"


def _api_get_json(
    host: str,
    port: int,
    path: str,
    timeout: float,
    *,
    use_https: bool,
    token: str | None = None,
) -> tuple[int, Any, dict[str, str], str | None]:
    status, payload, headers, error = _http_request(
        host,
        port,
        "GET",
        path,
        timeout,
        use_https=use_https,
        headers=_gitlab_api_headers(token),
    )
    if error:
        return status, None, headers, error
    if not payload:
        return status, None, headers, None
    try:
        return status, _json_loads_bytes(payload), headers, None
    except json.JSONDecodeError:
        return status, None, headers, None


def _detect_login_page(body: str) -> bool:
    page = markup_evidence(body)
    if page is None or not re.search(r"\bgitlab\b", page.title, re.I):
        return False
    for form in page.forms:
        try:
            if urllib.parse.urlsplit(form.action).path.endswith("/users/sign_in"):
                return True
        except ValueError:
            continue
    return False


class _GitLabLoginForm(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.in_form = False
        self.token: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "form" and str(values.get("action") or "").split("?", 1)[0].endswith("/users/sign_in"):
            self.in_form = True
        elif tag == "input" and self.in_form and values.get("name") == "authenticity_token":
            self.token = values.get("value")

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self.in_form = False


def _gitlab_session_cookie(headers: dict[str, str]) -> str | None:
    raw = str(headers.get("set-cookie") or "")
    if not raw:
        return None
    cookie = SimpleCookie()
    try:
        cookie.load(raw)
    except Exception:  # noqa: BLE001 — malformed Set-Cookie must not abort a scan
        return None
    morsel = cookie.get("_gitlab_session")
    return f"_gitlab_session={morsel.value}" if morsel is not None else None


def _gitlab_active_captcha(body: str) -> bool:
    """Ignore GitLab's inert recaptcha configuration embedded on normal login pages."""
    return bool(
        re.search(r"gon\.recaptcha_sitekey\s*=\s*['\"][^'\"]+['\"]", body, re.IGNORECASE)
        or re.search(
            r"(?:class|name)\s*=\s*['\"][^'\"]*(?:g-recaptcha|h-captcha|captcha-response)", body, re.IGNORECASE
        )
    )


def _gitlab_login_feedback(body: str) -> bool:
    """A rendered credential error is proof; status/form/CSRF alone are not."""
    page = markup_evidence(body, capture=("div", "flash-alert"))
    if page is None:
        return False
    feedback = "".join(page.captured)
    if not feedback:
        # Current GitLab/Bootstrap alert variants; never inspect inert script,
        # template or example strings as an actual sign-in failure.
        classes = {token for row in page.attributes.get("div", []) for token in row.get("class", "").split()}
        for css in ("gl-alert-danger", "alert-danger"):
            if css in classes:
                alert = markup_evidence(body, capture=("div", css))
                if alert is not None:
                    feedback = "".join(alert.captured)
                    if feedback:
                        break
    rejected = re.search(r"\binvalid\s+(?:login|email|username)\s+or\s+password\b", feedback, re.I) is not None
    return rejected


def verify_gitlab_web_credentials(ctx: Any, username: str, password: str) -> tuple[bool | None, str | None]:
    """Use one isolated CSRF login session and require GitLab's user identity."""
    state = ctx.lifecycle_state
    if not isinstance(state, GitLabLifecycleState) or state.http is None:
        return None, "GitLab login transport unavailable"
    state.web_observed_user = None
    custom_context = _gitlab_custom_auth_context()
    if state.web_auth_blocked:
        return None, "GitLab login attempts stopped after SSO, CAPTCHA or rate limit"
    host, port = str(state.host or ctx.host), int(state.port or ctx.port)
    scheme = str(state.scheme or "http")
    timeout = float(getattr(ctx.args, "timeout", 5.0))

    def _url(path: str) -> str:
        return build_http_target_url(host, port, path, default_scheme=scheme, override_bound_scheme=True)

    login = state.http.request_once("GET", _url("/users/sign_in"), timeout=timeout)
    if login.error:
        return None, str(login.error)
    if login.status == 429:
        state.web_auth_blocked = True
        return None, "GitLab login rate limited"
    login_location = str(login.headers.get("location") or login.headers.get("Location") or "")
    if login.status in {301, 302, 303, 307, 308} and login_location:
        try:
            destination = urllib.parse.urlsplit(urllib.parse.urljoin(_url("/users/sign_in"), login_location))
            if destination.port == 0:
                raise ValueError("port 0 is not a valid login destination")
        except ValueError as exc:
            return None, f"GitLab login redirect URL invalid: {exc}"
        if destination.hostname and destination.hostname != host:
            state.web_auth_blocked = True
            return None, "GitLab login redirected to an identity provider"
    body = login.body.decode("utf-8", errors="replace")
    form = _GitLabLoginForm()
    form.feed(body)
    if _gitlab_active_captcha(body) or (
        not form.token and detect_browser_sso(headers=login.headers, body=body) is not None
    ):
        state.web_auth_blocked = True
        return None, "GitLab SSO or CAPTCHA login is not checked"
    cookie = _gitlab_session_cookie({str(k).lower(): str(v) for k, v in login.headers.items()})
    if login.status != 200 or not form.token or not cookie:
        return None, "GitLab CSRF login form unavailable"
    fields = urllib.parse.urlencode(
        {
            "authenticity_token": form.token,
            "user[login]": username,
            "user[password]": password,
        }
    ).encode("utf-8")
    posted = state.http.request_once(
        "POST",
        _url("/users/sign_in"),
        timeout=timeout,
        body=fields,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie},
    )
    if posted.error:
        return None, str(posted.error)
    if posted.status == 429:
        state.web_auth_blocked = True
        return None, "GitLab login rate limited"
    posted_text = posted.body.decode("utf-8", errors="replace")
    if _gitlab_active_captcha(posted_text) or detect_browser_sso(headers=posted.headers, body=posted_text) is not None:
        state.web_auth_blocked = True
        return None, "GitLab SSO or CAPTCHA login is not checked"
    if posted.status in {200, 401, 422}:
        if _gitlab_login_feedback(posted_text):
            if custom_context is not None:
                return None, custom_context["reason"] + "; login feedback has no independent session control"
            return False, "GitLab login rejected"
        if posted.status in {401, 422}:
            return None, f"GitLab login inconclusive status={posted.status}; credential rejection was not confirmed"
    if posted.status not in {200, 302, 303}:
        return None, f"GitLab login inconclusive status={posted.status}"
    location = str(posted.headers.get("location") or posted.headers.get("Location") or "")
    if location:
        try:
            destination = urllib.parse.urlsplit(urllib.parse.urljoin(_url("/users/sign_in"), location))
            if destination.port == 0:
                raise ValueError("port 0 is not a valid login destination")
        except ValueError as exc:
            return None, f"GitLab login redirect URL invalid: {exc}"
        if destination.hostname != host:
            state.web_auth_blocked = True
            return None, "GitLab login redirected to an identity provider"
    session_cookie = _gitlab_session_cookie({str(k).lower(): str(v) for k, v in posted.headers.items()}) or cookie
    identity = state.http.request_once("GET", _url("/api/v4/user"), timeout=timeout, headers={"Cookie": session_cookie})
    if identity.error:
        return None, str(identity.error)
    try:
        user = _json_loads_bytes(identity.body)
    except json.JSONDecodeError:
        user = None
    if custom_context is not None:
        if identity.status == 200 and _looks_like_gitlab_user(user):
            state.web_observed_user = user
        return None, custom_context["reason"] + f"; web login identity HTTP {identity.status}"
    if identity.status == 200 and _looks_like_gitlab_user(user) and user.get("username") == username:
        return True, None
    return None, "GitLab identity was not confirmed after login"


def _detect_version_payload(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    version = payload.get("version")
    revision = payload.get("revision")
    version_text = str(version).strip() if isinstance(version, str) else ""
    revision_text = str(revision).strip() if isinstance(revision, str) else ""
    if not re.fullmatch(r"v?\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?", version_text):
        return None
    if not revision_text:
        return None
    return version_text


def _normalize_project_filters(values: list[str] | None) -> list[str]:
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


def _project_path(project: dict[str, Any]) -> str:
    value = str(project.get("path_with_namespace") or project.get("path") or project.get("name") or "-").strip()
    return value or "-"


def _project_matches_filters(project: dict[str, Any], filters: list[str]) -> bool:
    if not filters:
        return True
    path_value = _project_path(project).lower()
    id_value = str(project.get("id") or "").strip()
    for item in filters:
        clean = item.strip()
        if not clean:
            continue
        if path_value == clean.lower():
            return True
        if id_value and id_value == clean:
            return True
    return False


def _extract_access_level(project: dict[str, Any]) -> int | None:
    permissions = project.get("permissions")
    if not isinstance(permissions, dict):
        return None
    levels: list[int] = []
    for key in ("project_access", "group_access"):
        section = permissions.get(key)
        if not isinstance(section, dict):
            continue
        raw_level = section.get("access_level")
        if type(raw_level) is int:
            levels.append(raw_level)
        elif isinstance(raw_level, str) and raw_level.isdigit():
            levels.append(int(raw_level))
    if not levels:
        return None
    return max(levels)


def _status_to_access_flag(status: int) -> bool | None:
    if status == 200:
        return True
    if status in {401, 403, 404}:
        return False
    return None


def _gitlab_feature_flag(value: Any) -> bool | None:
    return value if type(value) is bool else None


def _probe_project_capabilities(
    host: str,
    port: int,
    timeout: float,
    *,
    use_https: bool,
    token: str | None,
    project: dict[str, Any],
) -> dict[str, Any]:
    project_id = project.get("id")
    project_id_text = str(project_id) if project_id is not None else ""
    encoded_project_id = urllib.parse.quote(project_id_text, safe="") if project_id_text else ""

    def read_resource(suffix: str) -> tuple[bool | None, str | None]:
        if not encoded_project_id:
            return None, "project id unavailable"
        path = f"/api/v4/projects/{encoded_project_id}/{suffix}?per_page=1"
        status, payload, _headers, error = _api_get_json(host, port, path, timeout, use_https=use_https, token=token)
        if error is not None:
            return None, error
        if status == 200:
            if isinstance(payload, list) and all(isinstance(row, dict) for row in payload):
                return True, None
            return None, f"invalid GitLab resource list payload: {path}"
        detail = payload.get("message") if isinstance(payload, dict) else None
        reason = f"resource response status={status}: {path}"
        if detail is not None:
            reason += "; " + (detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False))
        return (False if status in {401, 403} else None), reason

    repo_read, repo_error = read_resource("repository/tree")
    issues_read, issues_error = read_resource("issues")
    members_read, members_error = read_resource("members/all")
    feature_fields = ("merge_requests_enabled", "issues_enabled", "wiki_enabled", "snippets_enabled")
    features = {name: _gitlab_feature_flag(project.get(name)) for name in feature_fields}
    feature_errors = {
        name: "project metadata did not provide a boolean (" + type(project.get(name)).__name__ + ")"
        for name, value in features.items()
        if value is None
    }
    return {
        "id": project_id,
        "path_with_namespace": _project_path(project),
        "visibility": project.get("visibility"),
        "access_level": _extract_access_level(project),
        "repo_read": repo_read,
        "issues_read": issues_read,
        "members_read": members_read,
        **features,
        **({"feature_errors": feature_errors} if feature_errors else {}),
        "http_url_to_repo": project.get("http_url_to_repo"),
        "web_url": project.get("web_url"),
        "repo_error": repo_error,
        "issues_error": issues_error,
        "members_error": members_error,
    }


def _exact_project_total(headers: dict[str, str], items: list[dict[str, Any]], *, payload_items: int) -> int | None:
    """Use an internally consistent first-page REST total, never an estimate.

    GitLab can omit totals (notably above 10k records). Missing, malformed or
    inconsistent metadata falls back to the original full pagination path.
    """
    values = []
    for name in ("x-total", "x-total-pages", "x-page", "x-per-page"):
        value = str(headers.get(name) or "").strip()
        if not value.isascii() or not value.isdecimal() or len(value) > 20:
            return None
        values.append(int(value))
    total, pages, page, per_page = values
    if page != 1 or not 1 <= per_page <= _MAX_PER_PAGE or payload_items != len(items):
        return None
    if len(items) != min(total, per_page):
        return None
    expected_pages = (total + per_page - 1) // per_page
    if pages != expected_pages and not (total == 0 and pages == 1):
        return None
    next_page = str(headers.get("x-next-page") or "").strip()
    if next_page != ("2" if pages > 1 else ""):
        return None
    return total


def _paginate_projects(
    host: str, port: int, timeout: float, *, use_https: bool, token: str | None, public_only: bool
) -> tuple[list[dict[str, Any]] | None, str | None]:
    rows, error = _read_project_pages(host, port, timeout, use_https=use_https, token=token, public_only=public_only)
    assert rows is None or isinstance(rows, list)
    return rows, error


def _count_projects(
    host: str, port: int, timeout: float, *, use_https: bool, token: str | None, public_only: bool
) -> tuple[int | None, str | None]:
    count, error = _read_project_pages(
        host, port, timeout, use_https=use_https, token=token, public_only=public_only, count_only=True
    )
    assert count is None or isinstance(count, int)
    return count, error


def _read_project_pages(
    host: str,
    port: int,
    timeout: float,
    *,
    use_https: bool,
    token: str | None,
    public_only: bool,
    count_only: bool = False,
) -> tuple[list[dict[str, Any]] | int | None, str | None]:
    page = 1
    projects: list[dict[str, Any]] = []
    count = 0
    visited_pages: set[int] = set()
    catalogue_read = False
    row_error: str | None = None

    def obtained() -> list[dict[str, Any]] | int:
        return count if count_only else projects

    def interrupted(message: str) -> tuple[list[dict[str, Any]] | int | None, str]:
        if row_error:
            message = f"{row_error}; {message}"
        return (obtained(), "partial: " + message) if catalogue_read else (None, message)

    while len(visited_pages) < _MAX_PROJECT_PAGES:
        if page in visited_pages:
            return obtained(), "partial: GitLab pagination loop detected"
        visited_pages.add(page)
        query: list[tuple[str, str]] = [
            ("per_page", str(_MAX_PER_PAGE)),
            ("page", str(page)),
            ("simple", "true"),
            ("order_by", "id"),
            ("sort", "asc"),
        ]
        if public_only:
            query.append(("visibility", "public"))
        path = "/api/v4/projects?" + urllib.parse.urlencode(query)
        status, payload, headers, error = _api_get_json(
            host,
            port,
            path,
            timeout,
            use_https=use_https,
            token=token,
        )
        if error:
            return interrupted(error)
        if status == 401 or status == 403:
            message = "authentication required"
            return interrupted(message)
        if status == 404:
            message = "GitLab API v4 not available"
            return interrupted(message)
        if status != 200:
            message = f"unexpected API status={status}"
            return interrupted(message)
        if not isinstance(payload, list):
            message = "unexpected API payload"
            return interrupted(message)

        page_items: list[dict[str, Any]] = [item for item in payload if isinstance(item, dict)]
        if len(page_items) != len(payload):
            row_error = "invalid GitLab project items in catalogue"
        if not payload or page_items:
            catalogue_read = True
        if count_only and page == 1 and row_error is None:
            exact = _exact_project_total(headers, page_items, payload_items=len(payload))
            if exact is not None:
                return exact, None
        count += len(page_items)
        if not count_only:
            projects.extend(page_items)

        next_page = str(headers.get("x-next-page") or "").strip()
        if next_page.isdigit() and int(next_page) > page:
            page = int(next_page)
            continue
        if len(page_items) >= _MAX_PER_PAGE:
            page += 1
            continue
        if row_error:
            return interrupted("catalogue contains skipped malformed rows")
        return obtained(), None
    return interrupted("GitLab pagination limit exceeded")


def _fetch_project_by_ref(
    host: str,
    port: int,
    timeout: float,
    *,
    use_https: bool,
    token: str | None,
    project_ref: str,
) -> tuple[dict[str, Any] | None, str | None]:
    ref = str(project_ref or "").strip()
    if not ref:
        return None, "empty project ref"
    if ref.isdigit():
        encoded = ref
    else:
        encoded = urllib.parse.quote(ref, safe="")
    status, payload, _headers, error = _api_get_json(
        host,
        port,
        f"/api/v4/projects/{encoded}",
        timeout,
        use_https=use_https,
        token=token,
    )
    if error:
        return None, error
    if status == 404:
        return None, "project not found"
    if status in {401, 403}:
        return None, "access denied"
    if status != 200 or not isinstance(payload, dict):
        return None, f"unexpected project lookup status={status}"
    return payload, None


def _safe_slug(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value))
    slug = slug.strip("._-")
    return slug or "item"


def _safe_repo_relative_path(path_with_namespace: str) -> str:
    raw = str(path_with_namespace or "").replace("\\", "/")
    segments: list[str] = []
    for token in raw.split("/"):
        clean = token.strip()
        if not clean or clean in {".", ".."}:
            continue
        segments.append(_safe_slug(clean))
    if not segments:
        segments.append(_safe_slug(path_with_namespace))
    return os.path.join(*segments)


def _clone_url_with_token(clone_url: str, token: str | None) -> str:
    if not token:
        return clone_url
    parsed = urllib.parse.urlsplit(clone_url)
    if parsed.scheme not in {"http", "https"}:
        return clone_url
    hostport = parsed.netloc.rsplit("@", 1)[-1]
    userinfo = "oauth2:" + urllib.parse.quote(token, safe="")
    new_netloc = f"{userinfo}@{hostport}"
    return urllib.parse.urlunsplit((parsed.scheme, new_netloc, parsed.path, parsed.query, parsed.fragment))


def _git_subprocess_env() -> dict[str, str]:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_SSL_NO_VERIFY"] = "true"
    return env


def _probe_repository_token(
    host: str,
    port: int,
    *,
    use_https: bool,
    token: str,
    project_ref: str,
) -> tuple[bool | None, str | None]:
    """Check a read_repository-only token without cloning repository data."""

    project_path = str(project_ref or "").strip().strip("/")
    if not project_path or project_path.isdigit():
        return None, "repository path is required to validate a repository-scoped token"
    git_path = shutil.which("git")
    if not git_path:
        return None, "git binary not found in PATH"
    clone_url = build_http_target_url(
        host,
        port,
        f"/{project_path}.git",
        default_scheme="https" if use_https else "http",
    )
    authenticated_url = _clone_url_with_token(clone_url, token)
    try:
        completed = subprocess.run(
            [git_path, "ls-remote", authenticated_url, "HEAD"],
            check=False,
            capture_output=True,
            text=True,
            timeout=min(_GIT_CLONE_TIMEOUT_SECONDS, 30),
            env=_git_subprocess_env(),
        )
    except subprocess.TimeoutExpired:
        return None, "git repository capability probe timed out"
    except OSError as exc:
        return None, f"git repository capability probe failed: {exc}"
    if completed.returncode == 0:
        return True, None
    return False, _clip((completed.stderr or completed.stdout or "repository access denied").strip(), 160)


def _clone_source_identity(url: str) -> str:
    """Canonical HTTP source, excluding credentials but preserving mounted paths."""
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    if ":" in host:
        host = f"[{host}]"
    port = parsed.port
    if port is not None and port != (443 if parsed.scheme.lower() == "https" else 80):
        host += f":{port}"
    return urllib.parse.urlunsplit((parsed.scheme.lower(), host, parsed.path, parsed.query, ""))


def _clone_project(
    project: dict[str, Any],
    host: str,
    port: int,
    *,
    use_https: bool,
    token: str | None,
    clone_dir: str,
) -> dict[str, Any]:
    path_with_namespace = _project_path(project)
    project_id = project.get("id")
    http_url = str(project.get("http_url_to_repo") or "").strip()
    if http_url and "://" in http_url:
        try:
            parsed = urllib.parse.urlsplit(http_url)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                http_url = ""
        except ValueError:
            http_url = ""
    if not http_url or "://" not in http_url:
        http_url = build_http_target_url(
            host,
            port,
            f"/{path_with_namespace}.git",
            default_scheme="https" if use_https else "http",
        )

    final_url = _clone_url_with_token(http_url, token)
    source_identity = _clone_source_identity(http_url)
    source_key = hashlib.sha256(source_identity.encode("utf-8")).hexdigest()[:16]
    dest_root = os.path.join(clone_dir, _safe_slug(f"{host}_{port}"), source_key)
    dest_root_abs = os.path.abspath(dest_root)
    relative_repo_path = _safe_repo_relative_path(path_with_namespace)
    candidate_dest_path = os.path.abspath(os.path.normpath(os.path.join(dest_root_abs, relative_repo_path)))
    try:
        in_root = os.path.commonpath([dest_root_abs, candidate_dest_path]) == dest_root_abs
    except ValueError:
        in_root = False
    dest_path = candidate_dest_path if in_root else os.path.join(dest_root_abs, _safe_slug(path_with_namespace))
    os.makedirs(os.path.dirname(dest_path), exist_ok=True)

    if os.path.isdir(os.path.join(dest_path, ".git")):
        matching_source = False
        git_path = shutil.which("git")
        if git_path:
            try:
                origin = subprocess.run(
                    [git_path, "-C", dest_path, "config", "--local", "--get", "remote.origin.url"],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=_GIT_CLONE_TIMEOUT_SECONDS,
                    env=_git_subprocess_env(),
                )
                matching_source = (
                    origin.returncode == 0 and _clone_source_identity(origin.stdout.strip()) == source_identity
                )
            except (OSError, ValueError, subprocess.TimeoutExpired):
                pass
        return {
            "project": path_with_namespace,
            "project_id": project_id,
            "status": "exists" if matching_source else "failed",
            "dest": dest_path,
            "error": None if matching_source else "existing repository source does not match requested clone source",
        }
    if os.path.exists(dest_path):
        return {
            "project": path_with_namespace,
            "project_id": project_id,
            "status": "failed",
            "dest": dest_path,
            "error": "destination exists but is not a complete git repository",
        }

    git_path = shutil.which("git")
    if not git_path:
        return {
            "project": path_with_namespace,
            "project_id": project_id,
            "status": "failed",
            "dest": dest_path,
            "error": "git binary not found in PATH",
        }

    temporary_path = f"{dest_path}.redposture-{uuid.uuid4().hex}.tmp"
    command = [git_path, "clone", "--depth", "1", final_url, temporary_path]

    def _run_clone(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            cmd,
            check=False,
            capture_output=True,
            text=True,
            timeout=_GIT_CLONE_TIMEOUT_SECONDS,
            env=_git_subprocess_env(),
        )

    try:
        completed = _run_clone(command)
    except subprocess.TimeoutExpired:
        shutil.rmtree(temporary_path, ignore_errors=True)
        return {
            "project": path_with_namespace,
            "project_id": project_id,
            "status": "failed",
            "dest": dest_path,
            "error": "git clone timeout",
        }
    except OSError as exc:
        shutil.rmtree(temporary_path, ignore_errors=True)
        return {
            "project": path_with_namespace,
            "project_id": project_id,
            "status": "failed",
            "dest": dest_path,
            "error": f"git clone failed: {exc}",
        }

    stderr = (completed.stderr or "").strip()
    stdout = (completed.stdout or "").strip()
    shallow_unsupported = (
        completed.returncode != 0
        and "dumb http transport does not support shallow capabilities" in (stderr or stdout).lower()
    )
    if shallow_unsupported:
        shutil.rmtree(temporary_path, ignore_errors=True)
        fallback_command = [git_path, "clone", final_url, temporary_path]
        try:
            completed = _run_clone(fallback_command)
        except subprocess.TimeoutExpired:
            shutil.rmtree(temporary_path, ignore_errors=True)
            return {
                "project": path_with_namespace,
                "project_id": project_id,
                "status": "failed",
                "dest": dest_path,
                "error": "git clone timeout",
            }
        except OSError as exc:
            shutil.rmtree(temporary_path, ignore_errors=True)
            return {
                "project": path_with_namespace,
                "project_id": project_id,
                "status": "failed",
                "dest": dest_path,
                "error": f"git clone failed: {exc}",
            }
        stderr = (completed.stderr or "").strip()
        stdout = (completed.stdout or "").strip()

    if completed.returncode == 0:
        try:
            os.replace(temporary_path, dest_path)
        except OSError as exc:
            shutil.rmtree(temporary_path, ignore_errors=True)
            return {
                "project": path_with_namespace,
                "project_id": project_id,
                "status": "failed",
                "dest": dest_path,
                "error": f"failed to publish cloned repository: {exc}",
            }
        return {
            "project": path_with_namespace,
            "project_id": project_id,
            "status": "cloned",
            "dest": dest_path,
            "error": None,
        }

    error = stderr or stdout or f"git clone exit={completed.returncode}"
    shutil.rmtree(temporary_path, ignore_errors=True)
    return {
        "project": path_with_namespace,
        "project_id": project_id,
        "status": "failed",
        "dest": dest_path,
        "error": _clip(error, 160),
    }


def _audit_gitlab_host(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    use_https: bool,
    token: str | None,
    project_filters: list[str],
    clone: bool,
    clone_dir: str,
    workers: int,
    run_deep_checks: bool = True,
) -> dict[str, Any]:
    attempts = max(1, retries + 1)
    last_error: str | None = None
    token_provided = bool(token)

    for attempt in range(attempts):
        started = time.monotonic()
        login_page: bool | None = None
        version: str | None = None
        open_endpoints: list[dict[str, Any]] = []
        public_projects: list[dict[str, Any]] = []
        public_projects_error: str | None = None
        token_valid: bool | None = None
        token_user: dict[str, Any] | None = None
        token_projects: list[dict[str, Any]] = []
        token_projects_error: str | None = None
        token_access: list[dict[str, Any]] = []
        clone_results: list[dict[str, Any]] = []
        clone_scope: str | None = None

        try:
            login_status, login_payload, login_headers, login_error = _http_request(
                host, port, "GET", "/users/sign_in", timeout, use_https=use_https
            )
            if login_error:
                raise ValueError(login_error)
            login_body = login_payload.decode("utf-8", errors="replace")
            login_page = login_status == 200 and _detect_login_page(login_body)
            sso = detect_browser_sso(headers=login_headers, body=login_body)

            version_status, version_payload, _version_headers, version_error = _http_request(
                host, port, "GET", "/api/v4/version", timeout, use_https=use_https
            )
            if version_error:
                version = None
            else:
                if version_status == 200:
                    try:
                        version_json = _json_loads_bytes(version_payload)
                    except json.JSONDecodeError:
                        version_json = None
                    version = _detect_version_payload(version_json)
                if (not token_provided) and version_status < 400 and version is not None:
                    open_endpoints.append({"path": "/api/v4/version", "status": version_status})

            if not token_provided:
                for path in _PUBLIC_ENDPOINT_PATHS[1:]:
                    status, _payload, _headers, error = _http_request(
                        host, port, "GET", path, timeout, use_https=use_https
                    )
                    if error:
                        continue
                    if status < 400:
                        open_endpoints.append({"path": path, "status": status})

            projects_all, public_projects_error = _paginate_projects(
                host,
                port,
                timeout,
                use_https=use_https,
                token=None,
                public_only=True,
            )
            if isinstance(projects_all, list):
                public_projects = [item for item in projects_all if _project_matches_filters(item, project_filters)]
                if not token_provided:
                    open_endpoints.append({"path": "/api/v4/projects?visibility=public", "status": 200})
            elif public_projects_error == "authentication required":
                pass

            is_gitlab = bool(login_page) or bool(version)

            custom_context = _gitlab_custom_auth_context(token)
            custom_user: dict[str, Any] | None = None
            if token_provided:
                user_status, user_payload, _user_headers, user_error = _api_get_json(
                    host,
                    port,
                    "/api/v4/user",
                    timeout,
                    use_https=use_https,
                    token=token,
                )
                header_context = http_auth_header_context(_gitlab_api_headers(token))
                if custom_context is not None and _looks_like_gitlab_user(user_payload):
                    custom_user = user_payload
                if custom_context is not None and not header_context.matches_intended_credentials:
                    token_valid = None
                    token_projects_error = custom_context["reason"] + f"; /api/v4/user HTTP {user_status}"
                    if user_error:
                        token_projects_error += "; " + user_error
                elif user_error:
                    token_valid = None
                    token_projects_error = user_error
                elif user_status == 200 and _looks_like_gitlab_user(user_payload):
                    token_valid = True
                    token_user = user_payload
                elif _gitlab_identity_rejected(user_status, user_payload):
                    token_valid = False
                    token_projects_error = "invalid token"
                elif user_status == 403:
                    token_valid = None
                    token_projects_error = "identity access denied without token evidence"
                elif user_status == 200:
                    token_valid = None
                    token_projects_error = "identity response contained no GitLab-specific evidence"
                else:
                    token_valid = None
                    token_projects_error = f"unexpected /api/v4/user status={user_status}"

            credential_reason = token_projects_error
            if (token_valid is True or custom_context is not None) and run_deep_checks:
                token_projects_all, token_projects_error = _paginate_projects(
                    host,
                    port,
                    timeout,
                    use_https=use_https,
                    token=token,
                    public_only=False,
                )
                if isinstance(token_projects_all, list):
                    token_projects = [
                        item for item in token_projects_all if _project_matches_filters(item, project_filters)
                    ]
                    scheduler = BoundedScheduler[dict[str, Any], dict[str, Any]](
                        max_workers=max(1, min(workers, 20)),
                        max_inflight=max(1, min(workers, 20)) * 4,
                    )

                    def _probe_project(project: dict[str, Any]) -> dict[str, Any]:
                        return _probe_project_capabilities(
                            host,
                            port,
                            timeout,
                            use_https=use_https,
                            token=token or "",
                            project=project,
                        )

                    for _project, access_record in scheduler.iter_completed(token_projects, _probe_project):
                        token_access.append(access_record)
                    token_access.sort(key=lambda item: str(item.get("path_with_namespace") or ""))

            clone_candidates: list[dict[str, Any]] = []
            if clone and run_deep_checks:
                if token_valid:
                    clone_scope = "token"
                    clone_candidates = token_projects
                else:
                    clone_scope = "public"
                    clone_candidates = public_projects

                if project_filters:
                    for ref in project_filters:
                        if any(_project_matches_filters(project, [ref]) for project in clone_candidates):
                            continue
                        fetched, fetch_error = _fetch_project_by_ref(
                            host,
                            port,
                            timeout,
                            use_https=use_https,
                            token=token if token_valid else None,
                            project_ref=ref,
                        )
                        if fetched is not None and _project_matches_filters(fetched, project_filters):
                            clone_candidates.append(fetched)
                            continue
                        clone_results.append(
                            {
                                "project": ref,
                                "project_id": None,
                                "status": "failed",
                                "dest": None,
                                "error": fetch_error or "project lookup failed",
                            }
                        )

                seen_clone_ids: set[str] = set()
                deduped_candidates: list[dict[str, Any]] = []
                for item in clone_candidates:
                    clone_key = str(item.get("id") or _project_path(item))
                    if clone_key in seen_clone_ids:
                        continue
                    seen_clone_ids.add(clone_key)
                    deduped_candidates.append(item)
                clone_candidates = deduped_candidates

                for project in sorted(clone_candidates, key=lambda item: _project_path(item)):
                    clone_results.append(
                        _clone_project(
                            project,
                            host,
                            port,
                            use_https=use_https,
                            token=token if token_valid else None,
                            clone_dir=clone_dir,
                        )
                    )

            # E2E-batch fix: previously the status was always `detected` when
            # the target looked like a GitLab instance, regardless of whether
            # the supplied token was valid. Operators couldn't distinguish
            # "we tried the token and it worked" from "we tried the token and
            # it was rejected" without parsing the token_valid / token_user
            # fields by hand. Reflect the token verdict in the status:
            #   - token_valid=True  → `valid_credentials`
            #   - token provided but token_valid=False → `invalid_credentials`
            #   - otherwise the instance is up but we didn't authenticate → `detected`
            if is_gitlab:
                if token_valid is True:
                    computed_status = "valid_credentials"
                elif token_provided and token_valid is False:
                    computed_status = "invalid_credentials"
                else:
                    computed_status = "detected"
            else:
                computed_status = "not_gitlab"
            return _scope_gitlab_header_record(
                {
                    "timestamp": utc_now_iso(),
                    "host": host,
                    "port": port,
                    "https": use_https,
                    "is_gitlab": is_gitlab,
                    "status": computed_status,
                    "login_page": login_page,
                    "auth_required": True if sso is not None and is_gitlab else None,
                    "auth_method": "sso" if sso is not None and is_gitlab else None,
                    "sso_provider": sso.provider if sso is not None and is_gitlab else None,
                    "sso_protocol": sso.protocol if sso is not None and is_gitlab else None,
                    "sso_evidence": list(sso.evidence) if sso is not None and is_gitlab else [],
                    "version": version,
                    "open_endpoints": open_endpoints,
                    "public_projects": public_projects if projects_all is not None else None,
                    "public_projects_error": public_projects_error,
                    "project_filters": list(project_filters),
                    "token_provided": token_provided,
                    "token_valid": token_valid,
                    "token_user": token_user,
                    **(
                        {"custom_header_user": custom_user, "credential_verification_reason": credential_reason}
                        if custom_context is not None
                        else {}
                    ),
                    "token_projects": None
                    if (token_valid is True or custom_context is not None)
                    and run_deep_checks
                    and token_projects_all is None
                    else token_projects,
                    "token_projects_error": token_projects_error,
                    "token_access": token_access,
                    "clone_requested": bool(clone),
                    "clone_scope": clone_scope,
                    "clone_dir": clone_dir if clone else None,
                    "clone_results": clone_results,
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "error": None,
                },
                token,
                catalogue_read=run_deep_checks,
            )
        except (OSError, ValueError, ConnectionError) as exc:
            last_error = str(exc)
            if attempt >= attempts - 1:
                break
            time.sleep(_retry_delay(attempt))

    return {
        "timestamp": utc_now_iso(),
        "host": host,
        "port": port,
        "https": use_https,
        "is_gitlab": False,
        "status": "fail",
        "login_page": None,
        "version": None,
        "open_endpoints": [],
        "public_projects": [],
        "public_projects_error": None,
        "project_filters": list(project_filters),
        "token_provided": token_provided,
        "token_valid": None,
        "token_user": None,
        "token_projects": [],
        "token_projects_error": None,
        "token_access": [],
        "clone_requested": bool(clone),
        "clone_scope": None,
        "clone_dir": clone_dir if clone else None,
        "clone_results": [],
        "elapsed_ms": None,
        "error": _friendly_error_text(last_error or "connection failed"),
    }


def _nxc_prefix(record: dict[str, Any]) -> str:
    host = _clip(str(record.get("host") or "-"), 64)
    port = str(record.get("port") or "-")
    return f"{'GITLAB':<8}\t{host}\t{port}\t"


def _bool_text(value: bool | None) -> str:
    if value is True:
        return "True"
    if value is False:
        return "False"
    return "unknown"


def _format_gitlab_text(value: Any) -> str:
    return str(value if value is not None else "").replace("\n", "\\n")


def _gitlab_access_level_name(value: int | None) -> str:
    if value is None:
        return "-"
    names = {
        0: "no_access",
        5: "minimal_access",
        10: "guest",
        15: "planner",
        20: "reporter",
        30: "developer",
        40: "maintainer",
        50: "owner",
    }
    return names.get(value, str(value))


def _format_record(record: dict[str, Any], output_format: str) -> str:
    if output_format == "json":
        payload = dict(record)
        if payload.get("token_provided"):
            payload["token_provided"] = True
        return json.dumps(payload, ensure_ascii=False)

    prefix = _nxc_prefix(record)
    status = str(record.get("status") or "fail")
    if status == "fail":
        err = _clip(str(record.get("error") or "connection failed"), 96)
        return f"{prefix} [!] connection failed err={err}"

    if status == "not_gitlab":
        return f"{prefix} [-] not a GitLab service"

    login_page_text = _bool_text(record.get("login_page"))
    version_text = str(record.get("version") or "-")
    auth_text = auth_required_text(record.get("auth_required"), record.get("auth_method"))
    if auth_text == "sso":
        provider = str(record.get("sso_provider") or "sso")
        return f"{prefix} [*] GitLab Service (auth required:sso) (provider:{provider}) (version:{version_text})"
    return f"{prefix} [*] GitLab Service (login page:{login_page_text}) (version:{version_text})"


def _project_summary_line(project: dict[str, Any]) -> str:
    path = _project_path(project)
    visibility = str(project.get("visibility") or "-")
    archived = _bool_text(_gitlab_feature_flag(project.get("archived")))
    return f"{path} (visibility:{visibility}) (archived:{archived})"


def _token_access_summary_line(item: dict[str, Any]) -> str:
    path = str(item.get("path_with_namespace") or "-")
    access_level = item.get("access_level")
    access_text = _gitlab_access_level_name(access_level if isinstance(access_level, int) else None)
    repo_text = _bool_text(item.get("repo_read"))
    issues_text = _bool_text(item.get("issues_read"))
    members_text = _bool_text(item.get("members_read"))
    mr_text = _bool_text(_gitlab_feature_flag(item.get("merge_requests_enabled")))
    wiki_text = _bool_text(_gitlab_feature_flag(item.get("wiki_enabled")))
    snippets_text = _bool_text(_gitlab_feature_flag(item.get("snippets_enabled")))
    return (
        f"{path} (access:{access_text}) (repo:{repo_text}) (issues:{issues_text}) "
        f"(members:{members_text}) (mr:{mr_text}) (wiki:{wiki_text}) (snippets:{snippets_text})"
    )


def _format_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    if output_format == "json":
        return []

    # E2E fix: the summary detail block now also renders for valid/invalid
    # credentials — before, only `detected` records reached the summary lines,
    # so token-auth outcomes were rendered without their access breakdown.
    if str(record.get("status") or "fail") not in {"detected", "valid_credentials", "invalid_credentials"}:
        return []

    prefix = _nxc_prefix(record)
    lines: list[str] = []
    project_filters = record.get("project_filters")
    targeted_mode = bool(record.get("clone_requested")) or (isinstance(project_filters, list) and bool(project_filters))
    normalized_filters = [
        str(item).strip()
        for item in (project_filters if isinstance(project_filters, list) else [])
        if str(item).strip()
    ]

    open_endpoints = record.get("open_endpoints")
    if not targeted_mode and isinstance(open_endpoints, list) and open_endpoints:
        lines.append(f"{prefix} [*] Open Endpoints")
        for item in sorted(
            (entry for entry in open_endpoints if isinstance(entry, dict)),
            key=lambda entry: str(entry.get("path") or ""),
        ):
            path = str(item.get("path") or "-")
            status = str(item.get("status") or "-")
            lines.append(f"{prefix} {path} status={status}")

    public_projects = record.get("public_projects")
    header_catalogue = record.get("public_projects_source") == "custom_headers"
    public_access_label = "HTTP header access to public projects" if header_catalogue else "public access"
    public_heading = "Public Projects (context:custom HTTP headers)" if header_catalogue else "Public Projects"
    if isinstance(public_projects, list):
        if normalized_filters:
            lines.append(f"{prefix} [*] Project Filter ({len(normalized_filters)}): {','.join(normalized_filters)}")
            lines.append(f"{prefix} [+] {public_access_label} (projects:{len(public_projects)},filtered:True)")
        else:
            lines.append(f"{prefix} [+] {public_access_label} (projects:{len(public_projects)})")
        if public_projects:
            if normalized_filters:
                lines.append(f"{prefix} [*] {public_heading} (filtered)")
            else:
                lines.append(f"{prefix} [*] {public_heading}")
            for project in sorted(
                (item for item in public_projects if isinstance(item, dict)),
                key=lambda item: _project_path(item),
            ):
                lines.append(f"{prefix} {_project_summary_line(project)}")
        else:
            public_projects_error = str(record.get("public_projects_error") or "").strip()
            if public_projects_error:
                lines.append(f"{prefix} [-] public projects unavailable: {_clip(public_projects_error, 96)}")

    token_provided = bool(record.get("token_provided"))
    if token_provided:
        token_valid = record.get("token_valid")
        if token_valid is True:
            token_user = record.get("token_user")
            if isinstance(token_user, dict):
                username = str(token_user.get("username") or token_user.get("name") or "-")
                user_id = str(token_user.get("id") or "-")
                lines.append(f"{prefix} [+] token valid user={username} id={user_id}")
            else:
                lines.append(f"{prefix} [+] token valid")

            token_access = record.get("token_access")
            if not targeted_mode and isinstance(token_access, list):
                lines.append(f"{prefix} [*] Token Project Access")
                for item in sorted(
                    (entry for entry in token_access if isinstance(entry, dict)),
                    key=lambda entry: str(entry.get("path_with_namespace") or ""),
                ):
                    lines.append(f"{prefix} {_token_access_summary_line(item)}")
        elif token_valid is False:
            err = _clip(str(record.get("token_projects_error") or "invalid token"), 96)
            lines.append(f"{prefix} [-] token invalid err={err}")

    if bool(record.get("clone_requested")):
        clone_scope = str(record.get("clone_scope") or "none")
        clone_results = record.get("clone_results")
        lines.append(f"{prefix} [*] Clone Projects (scope:{clone_scope})")
        if isinstance(clone_results, list) and clone_results:
            for item in clone_results:
                if not isinstance(item, dict):
                    continue
                project_name = str(item.get("project") or "-")
                dest = str(item.get("dest") or "-")
                status = str(item.get("status") or "failed")
                error = str(item.get("error") or "").strip()
                if status == "cloned":
                    lines.append(f"{prefix} [+] {project_name} -> {dest}")
                elif status == "exists":
                    lines.append(f"{prefix} [*] {project_name} already exists -> {dest}")
                else:
                    body = f"{project_name}"
                    if error:
                        body += f" err={_clip(error, 96)}"
                    lines.append(f"{prefix} [-] clone failed {body}")
        else:
            lines.append(f"{prefix} <no clone targets>")

    return lines


def _render_colored_gitlab_line(console: Console, line: str) -> bool:
    if render_colored_marker_line(
        console,
        line,
        tag="GITLAB",
        include_auth_required=False,
        literals=(
            ("(login page:True)", "bright_green"),
            ("(login page:False)", "yellow"),
            ("(auth required:sso)", "bright_green"),
            ("(repo:True)", "true_red"),
            ("(issues:True)", "true_red"),
            ("(members:True)", "true_red"),
        ),
        counts=(CountColorRule("projects", "true_red", unknown_color="orange", zero_color="bright_green"),),
    ):
        return True
    if line.startswith("GITLAB") and "\t" in line:
        return render_tagged_detail_line(console, line, tag="GITLAB", default_color="orange")
    return False


def _call_audit_gitlab_host_with_stage_debug(
    host: str,
    port: int,
    timeout: float,
    retries: int,
    *,
    use_https: bool,
    token: str | None,
    project_filters: list[str],
    clone: bool,
    clone_dir: str,
    workers: int,
    run_deep_checks: bool,
    debug: bool,
    debug_emit: Callable[[str], None] | None,
) -> dict[str, Any]:
    started = time.monotonic()
    call_kwargs: dict[str, Any] = {
        "use_https": use_https,
        "token": token,
        "project_filters": project_filters if run_deep_checks else [],
        "clone": clone if run_deep_checks else False,
        "clone_dir": clone_dir,
        "workers": workers,
    }
    try:
        record = _audit_gitlab_host(
            host,
            port,
            timeout,
            retries,
            run_deep_checks=run_deep_checks,
            **call_kwargs,
        )
    except TypeError as exc:
        # Keep monkeypatched test doubles compatible when they don't accept new optional kwargs.
        if "run_deep_checks" not in str(exc):
            raise
        record = _audit_gitlab_host(
            host,
            port,
            timeout,
            retries,
            **call_kwargs,
        )
    result: dict[str, Any] = dict(record)
    attempts = max(1, retries + 1)
    status = str(result.get("status") or "fail")
    is_gitlab = bool(result.get("is_gitlab"))
    elapsed_ms = int((time.monotonic() - started) * 1000)
    telemetry = StageTelemetryBuilder(host=host, port=port, attempts=attempts, debug=debug, debug_emit=debug_emit)
    if attempts > 1 and status == "fail":
        telemetry.debug(format_retry_decision(_STAGE_DETECT_PROTOCOL, 1, attempts, _retry_delay(0), "error"))

    detect_result = "ok" if is_gitlab else ("error" if status == "fail" else "skip")
    detect_error = str(result.get("error") or "") if detect_result == "error" else None
    telemetry.stage(_STAGE_DETECT_PROTOCOL, detect_result, detect_error, 0)

    auth_result = "ok" if is_gitlab else detect_result
    telemetry.stage(_STAGE_AUTH_INFERENCE, auth_result, detect_error if auth_result == "error" else None, 0)

    if run_deep_checks and status in _GITLAB_DEEP_STATUSES:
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


def detect_gitlab(ctx: Any, options: dict[str, Any]) -> dict[str, Any]:
    return run_sync(_detect_gitlab_steps(ctx, options))


def _detect_gitlab_steps(ctx: Any, options: dict[str, Any]) -> Any:
    if isinstance(ctx.lifecycle_state, GitLabLifecycleState):
        _activate_gitlab_transport(ctx.lifecycle_state)
    attempts = max(1, int(getattr(ctx.args, "retries", 0) or 0) + 1)
    target_scheme = str(ctx.target.scheme or "").lower() if ctx.target is not None else ""
    use_https = (
        target_scheme == "https" if target_scheme in {"http", "https"} else bool(getattr(ctx.args, "https", False))
    )
    last_error: str | None = None
    for attempt in range(attempts):
        started = time.monotonic()
        login_status, login_payload, login_headers, login_error = yield DetectCall(
            _http_request,
            (str(ctx.host), int(ctx.port), "GET", "/users/sign_in", float(getattr(ctx.args, "timeout", 5.0))),
            {"use_https": use_https},
        )
        version_status, version_payload, _version_headers, version_error = yield DetectCall(
            _http_request,
            (str(ctx.host), int(ctx.port), "GET", "/api/v4/version", float(getattr(ctx.args, "timeout", 5.0))),
            {"use_https": use_https},
        )
        if isinstance(ctx.lifecycle_state, GitLabLifecycleState) and ctx.lifecycle_state.scheme in {"http", "https"}:
            use_https = ctx.lifecycle_state.scheme == "https"
        login_page = (
            login_error is None
            and login_status == 200
            and _detect_login_page(login_payload.decode("utf-8", errors="replace"))
        )
        login_body = login_payload.decode("utf-8", errors="replace") if login_error is None else ""
        sso = detect_browser_sso(headers=login_headers, body=login_body)
        version: str | None = None
        if version_error is None and version_status == 200:
            try:
                payload = _json_loads_bytes(version_payload)
            except json.JSONDecodeError:
                payload = None
            version = _detect_version_payload(payload)
        if login_page or version is not None:
            return _scope_gitlab_header_record(
                {
                    "timestamp": utc_now_iso(),
                    "host": str(ctx.host),
                    "port": int(ctx.port),
                    "https": use_https,
                    "is_gitlab": True,
                    "status": "detected",
                    "login_page": login_page,
                    "auth_required": True if sso is not None else None,
                    "auth_method": "sso" if sso is not None else None,
                    "sso_provider": sso.provider if sso is not None else None,
                    "sso_protocol": sso.protocol if sso is not None else None,
                    "sso_evidence": list(sso.evidence) if sso is not None else [],
                    "version": version,
                    "open_endpoints": [],
                    "public_projects": [],
                    "public_projects_error": None,
                    "project_filters": list(options["project_filters"]),
                    "token_provided": False,
                    "token_valid": None,
                    "token_user": None,
                    "token_projects": [],
                    "token_projects_error": None,
                    "token_access": [],
                    "clone_requested": bool(options["clone"]),
                    "clone_scope": None,
                    "clone_dir": options["clone_dir"] if options["clone"] else None,
                    "clone_results": [],
                    "elapsed_ms": int((time.monotonic() - started) * 1000),
                    "error": None,
                },
                None,
            )
        last_error = login_error or version_error
        if last_error is None:
            return {
                "timestamp": utc_now_iso(),
                "host": str(ctx.host),
                "port": int(ctx.port),
                "https": use_https,
                "is_gitlab": False,
                "status": "not_gitlab",
                "login_page": False,
                "version": None,
                "error": None,
            }
        if attempt < attempts - 1:
            (yield DetectDelay(_retry_delay(attempt)))
    return {
        "timestamp": utc_now_iso(),
        "host": str(ctx.host),
        "port": int(ctx.port),
        "https": use_https,
        "is_gitlab": False,
        "status": "fail",
        "login_page": None,
        "version": None,
        "error": _friendly_error_text(last_error or "connection failed"),
    }


def authenticate_gitlab(ctx: Any, detect_record: Any, options: dict[str, Any]) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, GitLabLifecycleState):
        raise TypeError("gitlab lifecycle state is unavailable")
    _activate_gitlab_transport(state)
    record = dict(detect_record.to_dict() if hasattr(detect_record, "to_dict") else detect_record)
    token = str(ctx.credential.token or "").strip()
    if not token:
        return record
    status, payload, _headers, error = _api_get_json(
        str(ctx.host),
        int(ctx.port),
        "/api/v4/user",
        float(getattr(ctx.args, "timeout", 5.0)),
        use_https=bool(record.get("https")),
        token=token,
    )
    header_context = http_auth_header_context(_gitlab_api_headers(token))
    custom_context = _gitlab_custom_auth_context(token)
    confounded = custom_context is not None and not header_context.matches_intended_credentials
    if confounded:
        state.token_valid = None
    elif error is not None:
        state.token_valid = None
    elif status == 200 and _looks_like_gitlab_user(payload):
        state.token_valid = True
    elif _gitlab_identity_rejected(status, payload):
        state.token_valid = False
    else:
        state.token_valid = None
    state.token_user = payload if state.token_valid and isinstance(payload, dict) else None
    state.token_capability = "identity" if state.token_valid else None
    state.token_error = error or (
        None
        if state.token_valid
        else "invalid token"
        if state.token_valid is False
        else f"credential verification unavailable: /api/v4/user HTTP {status}"
    )
    if confounded:
        assert custom_context is not None
        state.token_error = (
            custom_context["reason"] + "; /api/v4/user HTTP " + str(status) + ("; " + error if error else "")
        )
    elif error is None and status == 403:
        state.token_valid = None
        state.token_capability = None
        state.token_error = "identity access denied without token evidence: /api/v4/user HTTP 403"
    elif error is None and status == 401:
        probe_errors: list[str] = []
        for project_ref in options["project_filters"]:
            repository_ok, repository_error = _probe_repository_token(
                str(ctx.host),
                int(ctx.port),
                use_https=bool(record.get("https")),
                token=token,
                project_ref=str(project_ref),
            )
            if repository_ok is True:
                state.token_valid = True
                state.token_capability = "repository"
                state.token_error = "token accepted for repository access; identity API is outside its scope"
                break
            if repository_error:
                probe_errors.append(repository_error)
        if state.token_valid is not True and probe_errors:
            state.token_error = "; ".join(dict.fromkeys(probe_errors))
    if state.token_valid is None:
        if isinstance(payload, dict):
            detail = payload.get("message") or payload.get("error")
            if detail is not None:
                state.token_error = (
                    str(state.token_error)
                    + "; "
                    + (detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False))
                )
        debug_emit = getattr(ctx, "debug_emit", None)
        if callable(debug_emit):
            debug_emit(f"gitlab token verification unavailable reason={state.token_error}")
    record.update(
        {
            "timestamp": utc_now_iso(),
            "status": (
                "valid_credentials"
                if state.token_valid is True
                else "invalid_credentials"
                if state.token_valid is False
                else "detected"
            ),
            "token_provided": True,
            "token": token,
            "token_valid": state.token_valid,
            "token_user": state.token_user,
            "token_capability": state.token_capability,
            "token_projects_error": state.token_error if not state.token_valid else None,
        }
    )
    if custom_context is not None and _looks_like_gitlab_user(payload):
        record["custom_header_user"] = payload
    record["credential_verification_reason"] = state.token_error
    if state.token_valid is True and not record.get("version"):
        version_status, version_payload, _headers, version_error = _api_get_json(
            str(ctx.host),
            int(ctx.port),
            "/api/v4/version",
            float(getattr(ctx.args, "timeout", 5.0)),
            use_https=bool(record.get("https")),
            token=token,
        )
        if version_error is None and version_status == 200:
            record["version"] = _detect_version_payload(version_payload)
    return _scope_gitlab_header_record(record, token)


def collect_gitlab_data(ctx: Any, source_record: Any, options: dict[str, Any]) -> dict[str, Any]:
    state = ctx.lifecycle_state
    if not isinstance(state, GitLabLifecycleState):
        raise TypeError("gitlab lifecycle state is unavailable")
    _activate_gitlab_transport(state)
    if state.deep_record is not None:
        return state.deep_record
    record = dict(source_record.to_dict() if hasattr(source_record, "to_dict") else source_record)
    host, port = str(ctx.host), int(ctx.port)
    timeout = float(getattr(ctx.args, "timeout", 5.0))
    use_https = bool(record.get("https"))
    token = str(ctx.credential.token or "").strip() or None
    custom_context = _gitlab_custom_auth_context(token)
    token_valid = record.get("token_valid") if "token_valid" in record else state.token_valid
    project_filters = list(options["project_filters"])
    count_only = bool(options.get("count_only")) and not (
        options.get("show_repositories") or project_filters or options["clone"]
    )
    public_count: int | None = None
    token_count: int | None = None
    read_catalogue = _count_projects if count_only else _paginate_projects
    open_endpoints: list[dict[str, Any]] = []
    if not token and record.get("version"):
        open_endpoints.append({"path": "/api/v4/version", "status": 200})
    if not token:
        for path in _PUBLIC_ENDPOINT_PATHS[1:]:
            status, _payload, _headers, error = _http_request(host, port, "GET", path, timeout, use_https=use_https)
            if error is None and status < 400:
                open_endpoints.append({"path": path, "status": status})
    public_all, public_error = read_catalogue(
        host,
        port,
        timeout,
        use_https=use_https,
        token=None,
        public_only=True,
    )
    public_projects = (
        [item for item in public_all if _project_matches_filters(item, project_filters)]
        if isinstance(public_all, list)
        else []
    )
    if count_only:
        public_count = public_all if type(public_all) is int else None
    if public_all is not None and not token:
        open_endpoints.append({"path": "/api/v4/projects?visibility=public", "status": 200})

    token_projects: list[dict[str, Any]] = []
    token_access: list[dict[str, Any]] = []
    token_projects_error = state.token_error
    if (token_valid is True and token) or custom_context is not None:
        token_all, token_projects_error = read_catalogue(
            host,
            port,
            timeout,
            use_https=use_https,
            token=token,
            public_only=False,
        )
        if count_only:
            token_count = token_all if type(token_all) is int else None
        if isinstance(token_all, list):
            token_projects = [item for item in token_all if _project_matches_filters(item, project_filters)]

            def _probe_lifecycle_project(project: dict[str, Any]) -> dict[str, Any]:
                _activate_gitlab_transport(state)
                return _probe_project_capabilities(
                    host,
                    port,
                    timeout,
                    use_https=use_https,
                    token=token,
                    project=project,
                )

            completed_projects: Iterable[tuple[dict[str, Any], dict[str, Any]]]
            if not (options.get("show_repositories") or project_filters or options["clone"]):
                completed_projects = ()
            elif ctx.nested_scheduler is not None:
                completed_projects = ctx.nested_scheduler.iter_completed(
                    token_projects,
                    _probe_lifecycle_project,
                    key=("gitlab", host, port),
                    per_key_limit=max(1, min(int(getattr(ctx.args, "workers", 1) or 1), 20)),
                )
            else:
                scheduler = BoundedScheduler[dict[str, Any], dict[str, Any]](
                    max_workers=max(1, min(int(getattr(ctx.args, "workers", 1) or 1), 20)),
                    max_inflight=max(1, min(int(getattr(ctx.args, "workers", 1) or 1), 20)) * 4,
                )
                completed_projects = scheduler.iter_completed(token_projects, _probe_lifecycle_project)
            for _project, access in completed_projects:
                token_access.append(access)
            token_access.sort(key=lambda item: str(item.get("path_with_namespace") or ""))
        if (
            record.get("token_capability", state.token_capability) == "repository"
            and token_valid is True
            and not token_projects
        ):
            token_projects = [
                {
                    "id": None,
                    "path_with_namespace": str(project_ref),
                    "http_url_to_repo": build_http_target_url(
                        host,
                        port,
                        f"/{str(project_ref).strip('/')}.git",
                        default_scheme="https" if use_https else "http",
                    ),
                }
                for project_ref in project_filters
                if str(project_ref).strip() and not str(project_ref).strip().isdigit()
            ]

    clone_results: list[dict[str, Any]] = []
    clone_scope: str | None = None
    if options["clone"]:
        clone_scope = "token" if token_valid else "public"
        clone_candidates = list(token_projects if token_valid else public_projects)
        if project_filters:
            for ref in project_filters:
                if any(_project_matches_filters(project, [ref]) for project in clone_candidates):
                    continue
                fetched, fetch_error = _fetch_project_by_ref(
                    host,
                    port,
                    timeout,
                    use_https=use_https,
                    token=token if token_valid else None,
                    project_ref=ref,
                )
                if fetched is not None and _project_matches_filters(fetched, project_filters):
                    clone_candidates.append(fetched)
                else:
                    clone_results.append(
                        {
                            "project": ref,
                            "project_id": None,
                            "status": "failed",
                            "dest": None,
                            "error": fetch_error or "project lookup failed",
                        }
                    )
        deduped: dict[str, dict[str, Any]] = {}
        for project in clone_candidates:
            deduped.setdefault(str(project.get("id") or _project_path(project)), project)
        ordered_clone_candidates = sorted(deduped.values(), key=_project_path)

        def _clone_lifecycle_project(project: dict[str, Any]) -> dict[str, Any]:
            return _clone_project(
                project,
                host,
                port,
                use_https=use_https,
                token=token if token_valid else None,
                clone_dir=str(options["clone_dir"]),
            )

        if ctx.nested_scheduler is not None:
            completed_clones = ctx.nested_scheduler.iter_completed(
                ordered_clone_candidates,
                _clone_lifecycle_project,
                key=("gitlab-clone", host, port),
                per_key_limit=max(1, min(int(getattr(ctx.args, "workers", 1) or 1), 20)),
            )
            clone_results.extend(result for _project, result in completed_clones)
        else:
            clone_results.extend(_clone_lifecycle_project(project) for project in ordered_clone_candidates)
        clone_results.sort(key=lambda item: str(item.get("project") or ""))
    record.update(
        {
            "open_endpoints": open_endpoints,
            "public_projects": None if count_only or public_all is None else public_projects,
            "public_projects_error": public_error,
            "project_filters": project_filters,
            "token_projects": None
            if count_only or (((token_valid is True and token) or custom_context is not None) and token_all is None)
            else token_projects,
            "token_projects_error": token_projects_error,
            "token_access": token_access,
            "clone_requested": bool(options["clone"]),
            "clone_scope": clone_scope,
            "clone_dir": options["clone_dir"] if options["clone"] else None,
            "clone_results": clone_results,
        }
    )
    if count_only:
        record["public_projects_count"] = public_count
        record["token_projects_count"] = token_count
    debug_emit = getattr(ctx, "debug_emit", None)
    if callable(debug_emit):
        for scope in ("public", "token"):
            reason = record.get(f"{scope}_projects_error")
            if reason:
                debug_emit(f"gitlab {scope} project catalogue reason={reason}")
        for access in token_access:
            for field in ("repo_error", "issues_error", "members_error", "feature_errors"):
                reason = access.get(field)
                if reason:
                    debug_emit(
                        f"gitlab project id={access.get('id')} {field}=" + json.dumps(reason, ensure_ascii=False)
                    )
    record = _scope_gitlab_header_record(record, token, catalogue_read=True)
    state.deep_record = record
    return record


# Typed runner boundary -----------------------------------------------------
host_stage = _call_audit_gitlab_host_with_stage_debug


_ASYNC_DETECT_STEPS: dict[Any, Any] = {
    _http_request: _http_request_steps,
    detect_gitlab: _detect_gitlab_steps,
}
