"""Bounded, read-only Jenkins fingerprint, identity and inventory probes."""

from __future__ import annotations

import base64
import json
import re
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import closing
from dataclasses import replace
from typing import Any
from urllib.parse import quote, urlsplit

from ...clients.http_api import (
    HttpApiClient,
    HttpClientConfig,
    HttpResponse,
    build_http_target_url,
    current_http_target_binding,
    http_response_requires_https,
)
from ...clients.http_session import HttpSessionPool
from ...clients.scoped_http import HttpLifecycleState, ScopedHttpClient
from ...detection_steps import DetectionRequests, run_requests
from ...discovery_frontier import DiscoveryFrontier
from ...discovery_sources import SourceManifest
from ...discovery_spool import SpoolingFindings, SpoolingRecords
from ...html_fingerprint import markup_evidence
from ...http_headers import http_auth_header_context, merge_custom_http_headers
from ...storage_discovery import DiscoveryCollector
from .completed_discovery import Collector as CheckpointCollector
from .completed_discovery import build_collector
from .discover_agents import discover_agent_configs

_VERSION = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
_MAX_JOBS = 200
_MAX_BUILDS = 5
_MAX_PLUGINS = 500
_MAX_NODES = 200
_MAX_QUEUE = 200
_MAX_ARTIFACTS = 100
_JSON_CAP = 1024 * 1024
host_stage = None  # This module uses the phase-aware audit hooks.


class JenkinsLifecycleState(HttpLifecycleState):
    """One small anonymous proof, scoped to the endpoint and live transport."""

    def __init__(self, http: HttpSessionPool | None) -> None:
        super().__init__(http)
        self._anonymous_lock = threading.Lock()
        self._anonymous_closed = False
        self._anonymous_control: tuple[tuple[Any, ...], HttpResponse] | None = None

    def _control_key(self, base: str) -> tuple[Any, ...]:
        pool = self.http
        return (
            base,
            tuple(sorted(merge_custom_http_headers({}).items())),
            pool,
            *(
                (getattr(pool, key, None))
                for key in ("insecure", "ca_file", "cert_file", "key_file", "proxy", "timeout")
            ),
        )

    def remember_anonymous(self, base: str, response: HttpResponse) -> None:
        # These are memo limits, never response-reading limits. A larger or
        # ambiguous control is fetched normally during credential verification.
        usable = (
            not http_auth_header_context().custom_header_names
            and not response.error
            and not response.truncated
            and len(response.body) <= 16_384
            and sum(len(key) + len(value) for key, value in response.headers.items()) <= 8192
            and response.request_url == base + "/whoAmI/api/json"
            and response.final_url == base + "/whoAmI/api/json"
            and (response.status in {401, 403} or _whoami(_json_object(response)))
            and not _auth_stop_reason(response)
        )
        with self._anonymous_lock:
            if self._anonymous_closed:
                return
            self._anonymous_control = (
                (self._control_key(base), replace(response, headers=dict(response.headers))) if usable else None
            )

    def anonymous_control(self, base: str) -> HttpResponse | None:
        with self._anonymous_lock:
            if not self._anonymous_closed and self._anonymous_control is not None:
                key, response = self._anonymous_control
                if key == self._control_key(base):
                    return response
            return None

    def discard_anonymous(self) -> None:
        with self._anonymous_lock:
            self._anonymous_control = None

    def close(self) -> None:
        with self._anonymous_lock:
            self._anonymous_closed = True
            self._anonymous_control = None
        super().close()


def _client(ctx: Any, *, allow_cross_origin_redirects: bool = False) -> HttpApiClient | ScopedHttpClient:
    pool = getattr(getattr(ctx, "lifecycle_state", None), "http", None)
    if isinstance(pool, HttpSessionPool):
        return ScopedHttpClient(pool, _JSON_CAP, allow_cross_origin_redirects)
    return HttpApiClient(
        HttpClientConfig(
            timeout=float(getattr(ctx.args, "timeout", 5.0) or 5.0),
            retries=int(getattr(ctx.args, "retries", 0) or 0),
            proxy=getattr(ctx.args, "proxy", None),
            insecure=True,
            response_size_cap=_JSON_CAP,
            allow_cross_origin_redirects=allow_cross_origin_redirects,
        )
    )


def _header(response: HttpResponse, name: str) -> str:
    return next((str(value) for key, value in response.headers.items() if key.lower() == name.lower()), "")


def _json_object(response: HttpResponse) -> dict[str, Any] | None:
    if response.status != 200 or response.error or response.truncated:
        return None
    try:
        value = response.json()
    except (ValueError, UnicodeDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _jenkins_api(value: dict[str, Any] | None) -> bool:
    if value is None:
        return False
    klass = value.get("_class")
    jobs = value.get("jobs")
    return (
        isinstance(klass, str)
        and klass in {"hudson.model.Hudson", "jenkins.model.Jenkins"}
        and isinstance(jobs, list)
        and _entries(value, "jobs") is not None
    )


def _whoami(value: dict[str, Any] | None) -> bool:
    return (
        value is not None
        and type(value.get("authenticated")) is bool
        and isinstance(value.get("name"), str)
        and bool(value["name"].strip())
        and isinstance(value.get("authorities"), list)
        and all(isinstance(authority, str) for authority in value["authorities"])
    )


def _login(response: HttpResponse) -> bool:
    if response.status != 200 or response.error or response.truncated:
        return False
    page = markup_evidence(response.text[:128_000])
    return bool(
        page is not None
        and re.search(r"\bjenkins\b", " ".join(page.visible), re.I)
        and any({"j_username", "j_password"}.issubset(form.inputs) for form in page.forms)
    )


def _get(client: HttpApiClient | ScopedHttpClient, base: str, path: str, basic: str | None = None) -> HttpResponse:
    headers = {"Accept": "application/json"}
    if basic:
        headers["Authorization"] = basic
    return client.get(base + path, headers=headers)


def _get_discovery(
    client: HttpApiClient | ScopedHttpClient,
    base: str,
    path: str,
    basic: str | None,
    collector: DiscoveryCollector,
    *,
    allow_truncated: bool = False,
) -> HttpResponse | None:
    cap = collector.cap(_JSON_CAP)
    if not cap:
        return None
    if isinstance(client, ScopedHttpClient):
        bounded: HttpApiClient | ScopedHttpClient = ScopedHttpClient(
            client.pool, cap, client.allow_cross_origin_redirects
        )
    elif isinstance(client, HttpApiClient):
        bounded = HttpApiClient(replace(client.config, response_size_cap=cap))
    else:
        bounded = client
    if isinstance(bounded, (ScopedHttpClient, HttpApiClient)):
        headers = {"Accept": "application/json"}
        if basic:
            headers["Authorization"] = basic
        timeout = max(0.001, collector.deadline - time.monotonic())
        response = bounded.get(base + path, headers=headers, timeout=timeout)
    else:
        response = _get(bounded, base, path, basic)
    if response.truncated or len(response.body) > cap:
        if not collector.charge(min(len(response.body), cap)):
            return None
        if not allow_truncated:
            collector.partial(path, "byte_budget")
            return None
        return response
    if not collector.charge(len(response.body)):
        return None
    return response


def _basic(username: str, secret: str) -> str:
    encoded = base64.b64encode(f"{username}:{secret}".encode()).decode("ascii")
    return f"Basic {encoded}"


def _base(ctx: Any, scheme: str) -> str:
    return build_http_target_url(ctx.host, ctx.port, "/", default_scheme=scheme, override_bound_scheme=True).rstrip("/")


def _scheme_order(ctx: Any) -> tuple[str, str]:
    selected = current_http_target_binding().scheme
    first = selected or ("https" if ctx.port in {443, 8443} else "http")
    return first, "http" if first == "https" else "https"


def _confirmed_base(
    base: str,
    api: HttpResponse,
    who: HttpResponse | None,
    login: HttpResponse | None,
    *,
    api_ok: bool,
    who_ok: bool,
    login_ok: bool,
) -> str:
    """Carry a confirmed safe redirect into auth/inventory, never an IdP redirect."""
    for response, suffix, confirmed in (
        (api, "/api/json", api_ok),
        (who, "/whoAmI/api/json", who_ok),
        (login, "/login", login_ok),
    ):
        if not confirmed or response is None or not response.final_url:
            continue
        parsed = urlsplit(response.final_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.path.endswith(suffix):
            continue
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path.removesuffix(suffix)}".rstrip("/")
    return base


def detect_record(ctx: Any) -> dict[str, Any]:
    client = _client(ctx, allow_cross_origin_redirects=True)
    return run_requests(detect_requests(ctx), lambda base, path: _get(client, base, path))


def detect_requests(ctx: Any) -> DetectionRequests:
    state = getattr(ctx, "lifecycle_state", None)
    if isinstance(state, JenkinsLifecycleState):
        state.discard_anonymous()
    probable = False
    transport_ok = False
    signals: list[str] = []
    for index, scheme in enumerate(_scheme_order(ctx)):
        base = _base(ctx, scheme)
        root = yield (base, "/")
        api = yield (base, "/api/json?tree=_class,jobs[name],mode,nodeDescription")
        api_data = _json_object(api)
        api_ok = _jenkins_api(api_data)
        version = next((text for item in (root, api) if _VERSION.fullmatch(text := _header(item, "X-Jenkins"))), None)
        # The API shape and version header already satisfy the existing
        # independent-signal rule. Only fetch further evidence when needed.
        who = None if api_ok and version else (yield (base, "/whoAmI/api/json"))
        who_data = _json_object(who) if who is not None else None
        who_ok = _whoami(who_data)
        login = None if api_ok and version else (yield (base, "/login"))
        responses = tuple(item for item in (root, api, who, login) if item is not None)
        transport_ok |= any(item.status > 0 for item in responses)
        version = next((text for item in responses if _VERSION.fullmatch(text := _header(item, "X-Jenkins"))), None)
        login_ok = _login(login) if login is not None else False
        current = [
            name
            for present, name in (
                (version is not None, "jenkins.version_header"),
                (api_ok, "jenkins.root_api"),
                (who_ok, "jenkins.whoami"),
                (login_ok, "jenkins.login_form"),
            )
            if present
        ]
        signals.extend(current)
        probable |= bool(current)
        if (api_ok and (version or who_ok or login_ok)) or (who_ok and login_ok) or (version and login_ok):
            header_context = _jenkins_header_context()
            anonymous_access = api_ok and header_context is None
            auth_required = (
                None if header_context else False if anonymous_access else True if _complete_denial(api) else None
            )
            confirmed_base = _confirmed_base(base, api, who, login, api_ok=api_ok, who_ok=who_ok, login_ok=login_ok)
            state = getattr(ctx, "lifecycle_state", None)
            if isinstance(state, JenkinsLifecycleState) and who is not None:
                state.remember_anonymous(confirmed_base, who)
            return {
                "host": ctx.host,
                "port": ctx.port,
                "service": "jenkins",
                "status": "open_no_auth" if anonymous_access else "auth_required" if auth_required else "detected",
                "is_jenkins": True,
                "detection_status": "confirmed",
                "detection_signals": list(dict.fromkeys(signals)),
                "auth_required": auth_required,
                "anonymous_jobs_access": None
                if header_context
                else False
                if _complete_denial(api)
                else True
                if anonymous_access
                else None,
                **(
                    {"http_auth_context": header_context, "request_capabilities": {"jobs": _jobs_observation(api)}}
                    if header_context
                    else {}
                ),
                "version": version,
                "api_endpoint": confirmed_base,
            }
        # A successful unrelated HTTP response is not a reason to probe a
        # second scheme. Only transport failures or canonical HTTPS errors are.
        if (
            index == 0
            and not all(item.status == 0 for item in responses)
            and not any(http_response_requires_https(item.status, item.body) for item in responses)
        ):
            break
    status = "probable" if probable else "not_service" if transport_ok else "transport_failure"
    return {
        "host": ctx.host,
        "port": ctx.port,
        "service": "jenkins",
        "status": status,
        "is_jenkins": False,
        "detection_status": status,
        "detection_signals": list(dict.fromkeys(signals)),
    }


_SYNC_DETECT_RECORD = detect_record


def _jenkins_header_context(basic: str | None = None) -> dict[str, Any] | None:
    context = http_auth_header_context({"Authorization": basic} if basic else None)
    if not context.custom_header_names:
        return None
    return {
        "source": "custom_headers",
        "custom_header_names": list(context.custom_header_names),
        "replaced_header_names": list(context.replaced_header_names),
        "matches_intended_credentials": context.matches_intended_credentials,
    }


def _jobs_observation(response: HttpResponse) -> dict[str, Any]:
    rows, partial = _collection_rows(_json_object(response), "jobs")
    return {
        "access": "allowed" if rows is not None else "denied" if _complete_denial(response) else "unknown",
        "count": len(rows) if rows is not None else None,
        "http_status": response.status,
        "partial": partial,
        "error_detail": _response_detail(response) if rows is None or partial else None,
    }


def _complete_denial(response: HttpResponse) -> bool:
    return response.status in {401, 403} and not response.error and not response.truncated


def _response_detail(response: HttpResponse) -> str:
    return "; ".join(
        str(value)
        for value in (
            response.error,
            "response truncated" if response.truncated else None,
            f"HTTP {response.status}",
            _header(response, "WWW-Authenticate"),
            response.text,
        )
        if value
    )


def _native_basic_rejection(response: HttpResponse) -> bool:
    return (
        response.status == 401
        and _complete_denial(response)
        and re.search(
            r'(?:^|,)\s*Basic\s+realm\s*=\s*"Jenkins"(?:\s*,|\s*$)',
            _header(response, "WWW-Authenticate"),
            re.I,
        )
        is not None
    )


def auth_record(ctx: Any, prior: dict[str, Any]) -> dict[str, Any]:
    result = dict(prior)
    credential = getattr(ctx, "credential", None)
    username = getattr(credential, "username", None)
    secret = getattr(credential, "password", None)
    if not username or secret is None:
        return result
    base = str(prior.get("api_endpoint") or "")
    client = _client(ctx)
    basic = _basic(username, secret)
    header_context = _jenkins_header_context(basic)
    for field in (
        "observed_identity",
        "authenticated_identity",
        "credential_jobs_access",
        "credential_jobs_count",
        "credential_jobs_partial",
        "credential_jobs_error_detail",
        "credential_stop_reason",
        "credential_control",
    ):
        result.pop(field, None)
    identity = _get(client, base, "/whoAmI/api/json", basic)
    evidence = identity
    safety_reason = _auth_stop_reason(identity)
    data = _json_object(identity)
    identity_observed = (
        _whoami(data) and data is not None and data.get("authenticated") is True and data.get("name") != "anonymous"
    )
    verified = False
    if identity_observed and data is not None and not safety_reason and header_context is None:
        state = getattr(ctx, "lifecycle_state", None)
        anonymous = state.anonymous_control(base) if isinstance(state, JenkinsLifecycleState) else None
        if anonymous is None:
            anonymous = _get(client, base, "/whoAmI/api/json")
            if isinstance(state, JenkinsLifecycleState):
                state.remember_anonymous(base, anonymous)
        if _auth_stop_reason(anonymous):
            evidence = anonymous
            safety_reason = _auth_stop_reason(anonymous)
        anonymous_data = _json_object(anonymous)
        verified = _complete_denial(anonymous) or (
            _whoami(anonymous_data)
            and anonymous_data is not None
            and (anonymous_data.get("authenticated") is False or anonymous_data.get("name") != data.get("name"))
        )
        if not verified:
            evidence = anonymous
        if verified and not safety_reason:
            control = _get(client, base, "/whoAmI/api/json", _basic(username, "redposture-control-" + uuid.uuid4().hex))
            control_data = _json_object(control)
            result["credential_control"] = {
                "http_status": control.status,
                "error_detail": _response_detail(control),
                "authenticated": control_data.get("authenticated")
                if _whoami(control_data) and control_data is not None
                else None,
            }
            safety_reason = _auth_stop_reason(control)
            verified = _complete_denial(control) or (
                _whoami(control_data) and control_data is not None and control_data.get("authenticated") is False
            )
            if not verified or safety_reason:
                evidence = control
    rejected = _native_basic_rejection(identity) and not safety_reason and header_context is None
    verified = verified and not safety_reason
    result["credential_state"] = "valid" if verified else "invalid" if rejected else "unknown"
    result["provided_credentials_ok"] = True if verified else False if rejected else None
    result["status"] = (
        "valid_credentials"
        if verified
        else "invalid_credentials"
        if rejected
        else safety_reason
        if safety_reason
        else "detected"
        if header_context
        else "auth_required"
    )
    result["auth_http_status"] = evidence.status
    result["auth_error_detail"] = None if verified else _response_detail(evidence)
    result["auth_response_body"] = evidence.text
    result["auth_retry_after"] = _header(evidence, "Retry-After") or None
    if safety_reason:
        result["credential_stop_reason"] = safety_reason
    result["credential_results"] = [{"username": username}]
    result["credential_password"] = secret
    result["credential_source"] = getattr(credential, "source", "provided")
    if identity_observed and data is not None:
        result["authenticated_identity" if verified else "observed_identity"] = data["name"]
    result["credential_verification_reason"] = (
        "Jenkins whoAmI authenticated identity"
        if verified
        else "Jenkins rejected Basic credentials"
        if rejected
        else f"{safety_reason}: HTTP {evidence.status}"
        + (f"; Retry-After={result['auth_retry_after']}" if result["auth_retry_after"] else "")
        if safety_reason
        else (
            "observed identity does not establish credential-specific access; "
            if identity_observed
            else "identity unavailable or native Basic rejection not established; "
        )
        + _response_detail(evidence)
    )
    if header_context is not None:
        result["http_auth_context"] = header_context
        result["auth_required"] = None
        result["anonymous_jobs_access"] = None
        result.pop("credential_jobs_access", None)
        result.pop("credential_jobs_count", None)
        reason = "Fixed custom authentication headers prevent an independent Basic credential control"
        detail = evidence.error or evidence.text
        result["credential_verification_reason"] = reason
        result["auth_error_detail"] = f"{reason}; whoAmI HTTP {evidence.status}; {detail}"
        jobs_response = identity if safety_reason else _get(client, base, "/api/json?tree=jobs[name]", basic)
        result["request_capabilities"] = {"jobs": _jobs_observation(jobs_response)}
    if verified:
        if not result.get("version") and _VERSION.fullmatch(version := _header(identity, "X-Jenkins")):
            result["version"] = version
        jobs_response = _get(client, base, "/api/json?tree=jobs[name]", _basic(username, secret))
        jobs_stop = _auth_stop_reason(jobs_response)
        if jobs_stop:
            result["credential_stop_reason"] = jobs_stop
            result["auth_retry_after"] = _header(jobs_response, "Retry-After") or None
            result["auth_error_detail"] = jobs_response.error
            result["auth_response_body"] = jobs_response.text
        jobs = _jobs_observation(jobs_response)
        result["credential_jobs_access"] = jobs["access"]
        result["credential_jobs_partial"] = jobs["partial"]
        result["credential_jobs_error_detail"] = jobs["error_detail"]
        if jobs["count"] is not None:
            result["credential_jobs_count"] = jobs["count"]
    return result


def _auth_stop_reason(response: HttpResponse) -> str | None:
    """Recognize explicit throttling/lockout evidence before judging a pair."""
    if response.status == 429:
        return "rate_limited"
    if response.status == 200 and not response.error and not response.truncated:
        data = _json_object(response)
        if _whoami(data) or _collection_rows(data, "jobs")[0] is not None:
            return None
    message = (str(response.error or "") + " " + response.text).lower()
    if any(
        marker in message
        for marker in (
            "account locked",
            "account has been locked",
            "account is locked",
            "locked out",
            "too many login attempts",
        )
    ):
        return "account_locked"
    if any(marker in message for marker in ("too many requests", "rate limit exceeded", "rate limited")):
        return "rate_limited"
    return None


def _limit(value: Any, default: int, cap: int) -> int:
    if isinstance(value, int) and not isinstance(value, bool):
        return min(max(value, 0), cap)
    return min(default, cap)


def _entries(data: dict[str, Any] | None, key: str) -> list[dict[str, Any]] | None:
    rows, partial = _collection_rows(data, key)
    return rows if not partial else None


def _valid_entry(item: Any, key: str) -> bool:
    if not isinstance(item, dict):
        return False
    field = {"jobs": "name", "plugins": "shortName", "computer": "displayName"}.get(key)
    if field is not None:
        return isinstance(item.get(field), str) and bool(item[field].strip())
    if key in {"items", "builds"}:
        value = item.get("id" if key == "items" else "number")
        return type(value) is int and value >= 0
    if key == "artifacts":
        return all(isinstance(item.get(field), str) and bool(item[field]) for field in ("fileName", "relativePath"))
    return True


def _collection_rows(data: dict[str, Any] | None, key: str) -> tuple[list[dict[str, Any]] | None, bool]:
    items = data.get(key) if data is not None else None
    if not isinstance(items, list):
        return None, False
    valid = [item for item in items if _valid_entry(item, key)]
    partial = len(valid) != len(items)
    return (valid if valid or not items else None), partial


def _discovery_jobs(
    client: HttpApiClient | ScopedHttpClient,
    base: str,
    path: str,
    basic: str | None,
    collector: DiscoveryCollector,
) -> tuple[list[dict[str, Any]] | None, HttpResponse | None]:
    """Retry an oversized Jenkins tree response in verified index ranges."""
    response = _get_discovery(client, base, path, basic, collector, allow_truncated=True)
    jobs, partial = _collection_rows(_json_object(response) if response is not None else None, "jobs")
    if partial:
        collector.partial(path, "invalid_job_row")
    if jobs is not None or response is None or response.status != 200 or response.error or not response.truncated:
        return _job_catalog(jobs) if jobs is not None else None, response
    page_size = 100
    offset = 0
    collected = SpoolingRecords()

    def retained_jobs() -> SpoolingRecords | None:
        collected.finish()
        return collected if collected else None

    with DiscoveryFrontier() as seen_pages:
        while collector.allowed():
            page_path = f"{path}{{{offset},{offset + page_size}}}"
            response = _get_discovery(client, base, page_path, basic, collector, allow_truncated=True)
            if response is None:
                return retained_jobs(), response
            if response.truncated:
                if page_size == 1:
                    collector.partial(page_path, "oversized_single_job")
                    return retained_jobs(), response
                page_size = max(1, page_size // 2)
                continue
            page_data = _json_object(response)
            page, partial = _collection_rows(page_data, "jobs")
            raw_page = page_data.get("jobs") if page_data is not None else None
            page_count = len(raw_page) if isinstance(raw_page, list) else 0
            if partial:
                collector.partial(page_path, "invalid_job_row")
            if page is None:
                collector.partial(page_path, "invalid_job_page")
                return retained_jobs(), response
            signature = json.dumps([str(item.get("name") or "") for item in page])
            if page and not seen_pages.claim(signature):
                collector.partial(page_path, "repeated_job_page")
                return retained_jobs(), response
            for item in page:
                collected.append(item, sort_key=str(item.get("name") or ""))
            if page_count < page_size:
                collected.finish()
                return collected, response
            offset += page_count
    collector.partial(path, "discover_time")
    return retained_jobs(), response


def _job_catalog(jobs: Iterable[dict[str, Any]]) -> SpoolingRecords:
    catalog = SpoolingRecords()
    for item in jobs:
        catalog.append(item, sort_key=str(item.get("name") or ""))
    catalog.finish()
    return catalog


def _select_discovery_jobs(jobs: Iterable[dict[str, Any]], limit: int) -> SpoolingRecords:
    """Keep last duplicate and name order without a second full in-memory catalog."""
    selected = SpoolingRecords()
    previous: dict[str, Any] | None = None
    for item in jobs:
        name = item.get("name")
        if not isinstance(name, str) or not name:
            continue
        if previous is not None and previous["name"] != name:
            selected.append(previous)
            if len(selected) >= limit:
                previous = None
                break
        previous = item
    if previous is not None and len(selected) < limit:
        selected.append(previous)
    selected.finish()
    return selected


def _iter_discovery_queue(pending: SpoolingRecords) -> Iterator[Mapping[str, Any]]:
    """Read one queued job while permitting nested folders to append more jobs."""
    ordinal = 0
    while True:
        with closing(pending.iter_appended(ordinal)) as records:
            item = next(records, None)
        if item is None:
            return
        ordinal += 1
        yield item


def _artifact_url(base: str, job_path: str, number: int, relative_path: str) -> str | None:
    parts = relative_path.split("/")
    if not parts or any(
        part in {"", ".", ".."} or "\\" in part or any(ord(char) < 32 for char in part) for part in parts
    ):
        return None
    return f"{base}{job_path}/{number}/artifact/" + "/".join(quote(part, safe="") for part in parts)


def _artifact_size(client: HttpApiClient | ScopedHttpClient, url: str, basic: str | None) -> int | None:
    headers = {"Authorization": basic} if basic else None
    response = client.request("HEAD", url, headers=headers)
    size = _header(response, "Content-Length")
    return int(size) if response.status == 200 and size.isdecimal() else None


def _busy_executors(node: dict[str, Any]) -> int | None:
    regular = node.get("executors")
    one_off = node.get("oneOffExecutors", [])
    if not isinstance(regular, list) or not isinstance(one_off, list):
        return None
    executors = regular + one_off
    if any(
        not isinstance(item, dict)
        or "currentExecutable" not in item
        or (item["currentExecutable"] is not None and not isinstance(item["currentExecutable"], dict))
        for item in executors
    ):
        return None
    return sum(item["currentExecutable"] is not None for item in executors)


def data_record(ctx: Any, prior: dict[str, Any]) -> dict[str, Any]:
    result = dict(prior)
    args = ctx.args
    discover = bool(getattr(args, "discover", False))
    collector = build_collector(ctx, prior) if discover else None
    source_manifest = SourceManifest()
    if discover:
        for kind in ("artifact_contents", "job_catalog", "job_configs", "build_logs", "build_envs"):
            source_manifest.declare("jenkins." + kind)
        assert collector is not None
        collector.source_manifest = source_manifest
    source_started: dict[str, int] = {}

    def checkpoint_source(kind: str, pending: bool) -> None:
        if isinstance(collector, CheckpointCollector):
            if pending:
                collector.pending.add(kind)
            else:
                collector.pending.discard(kind)
            collector.snapshot()

    def begin_source(kind: str, scope: str) -> None:
        source_manifest.request(kind, scope=scope)
        assert collector is not None
        checkpoint_source(kind, True)
        source_started[kind] = collector.partial_events

    def finish_source(kind: str, *, ok: bool, status: int | None = None, unsupported: bool = False) -> None:
        if ok:
            source_manifest.read(kind)
        source_manifest.finish(
            kind,
            complete=ok and collector is not None and collector.partial_events == source_started.get(kind),
            denied=status in {401, 403},
            unsupported=unsupported,
        )
        checkpoint_source(kind, False)

    def incomplete(reason: str, resource: str = "jobs", *, collector_reason: str | None = None) -> None:
        result[resource + "_partial"] = True
        result.setdefault(resource + "_errors", []).append(reason)
        if discover:
            result["job_discovery_partial"] = True
            result.setdefault("discovery_errors", []).append(reason)
            if collector is not None:
                collector.partial(resource, collector_reason or reason)

    show_artifacts = bool(getattr(args, "show_artifacts", False))
    show_builds = bool(getattr(args, "show_builds", False) or show_artifacts)
    show_jobs = bool(getattr(args, "show_jobs", False) or show_builds)
    show_plugins = bool(getattr(args, "show_plugins", False) or getattr(args, "enum_cve", False))
    show_nodes = bool(getattr(args, "show_nodes", False))
    show_queue = bool(getattr(args, "show_queue", False))
    if not (show_jobs or show_plugins or show_nodes or show_queue or discover):
        return result
    for field, requested in (
        ("jobs", show_jobs),
        ("builds", show_builds),
        ("artifacts", show_artifacts),
        ("plugins", show_plugins),
        ("nodes", show_nodes),
        ("queue", show_queue),
    ):
        if requested:
            for suffix in (
                "",
                "_count",
                "_access",
                "_partial",
                "_errors",
                "_error_detail",
                "_latest_access",
                "_observation_phase",
            ):
                result.pop(field + suffix, None)
    base = str(prior.get("api_endpoint") or "")
    client = _client(ctx)
    credential = getattr(ctx, "credential", None)
    authenticated = prior.get("provided_credentials_ok") is True or _jenkins_header_context() is not None
    basic = (
        _basic(credential.username, credential.password)
        if authenticated and credential is not None and credential.username and credential.password is not None
        else None
    )

    def resource_issue(field: str, response: HttpResponse | None) -> None:
        detail = _response_detail(response) if response is not None else "request unavailable or discover deadline"
        result[field + "_error_detail"] = detail
        debug = getattr(ctx, "debug_emit", None)
        if callable(debug):
            debug(f"jenkins {field} verification unavailable reason={detail}")

    def catalogue(response: HttpResponse, key: str, field: str) -> list[dict[str, Any]] | None:
        rows, partial = _collection_rows(_json_object(response), key)
        result[field + "_access"] = (
            "allowed" if rows is not None else "denied" if _complete_denial(response) else "unknown"
        )
        if rows is None or partial:
            resource_issue(field, response)
        if partial:
            incomplete(f"invalid {key} row in collection", field)
        return rows

    def stream_discovery_text(
        path: str,
        source: str,
        media_type: str = "",
        on_status: Callable[[int], None] | None = None,
    ) -> bool | None:
        if collector is None or not isinstance(client, ScopedHttpClient):
            return None
        pool = client.pool
        if not callable(getattr(pool, "request_stream", None)):
            return None
        headers = {"Accept": "text/plain, application/xml"}
        if basic:
            headers["Authorization"] = basic
        return collector.stream_http_content(
            pool,
            base + path,
            source,
            headers=headers,
            timeout=float(getattr(args, "timeout", 5.0) or 5.0),
            allow_cross_origin_redirects=False,
            prefer_specific=True,
            media_type=media_type,
            on_status=on_status,
        )

    def read_artifact(path: str, source: str, media_type: str) -> tuple[bool, int | None]:
        assert collector is not None
        statuses: list[int] = []
        streamed = stream_discovery_text(path, source, media_type, statuses.append)
        if streamed is not None:
            return streamed, statuses[-1] if statuses else None
        response = _get_discovery(client, base, path, basic, collector)
        if response is None or response.error or response.status != 200:
            collector.partial(
                source,
                "access_denied"
                if response is not None and response.status in {401, 403}
                else "artifact_content_unavailable",
            )
            return False, response.status if response is not None else None
        return collector.add(source, response.body, charge=False, prefer_specific=True), response.status

    if show_jobs:
        result["jobs_requested"] = show_jobs
        result["builds_requested"] = show_builds
        job_tree = (
            "jobs[name,url,color,_class,firstBuild[number],lastBuild[number,result]]"
            if discover
            else "jobs[name,url,color,lastBuild[number,result]]"
        )
        if collector is not None:
            begin_source("jenkins.job_catalog", "selected_jobs")
            catalog_events = collector.partial_events
            jobs, response = _discovery_jobs(client, base, "/api/json?tree=" + job_tree, basic, collector)
        else:
            response = _get(client, base, "/api/json?tree=" + job_tree, basic)
            jobs = catalogue(response, "jobs", "jobs")
        if discover and collector is not None and collector.partial_events != catalog_events:
            incomplete("job catalogue incomplete")
            resource_issue("jobs", response)
        if response is not None:
            result["jobs_latest_access"] = _jobs_observation(response)["access"]
        if jobs is None:
            if discover:
                source_manifest.finish(
                    "jenkins.job_catalog", complete=False, denied=response is not None and response.status in {401, 403}
                )
                checkpoint_source("jenkins.job_catalog", False)
            result["jobs_access"] = "denied" if response is not None and _complete_denial(response) else "unknown"
            resource_issue("jobs", response)
            incomplete(
                "jobs list unavailable",
                collector_reason="access_denied" if response is not None and response.status in {401, 403} else None,
            )
        else:
            if discover:
                source_manifest.read("jenkins.job_catalog", len(jobs))
                source_manifest.finish(
                    "jenkins.job_catalog",
                    complete=collector is not None
                    and collector.partial_events == catalog_events
                    and response is not None
                    and response.status == 200
                    and not response.error
                    and not response.truncated,
                    denied=response is not None and response.status in {401, 403},
                )
                checkpoint_source("jenkins.job_catalog", False)
            discovery_job_limit = (
                len(jobs)
                if discover and type(getattr(args, "show_jobs", None)) is not int
                else _limit(getattr(args, "show_jobs", None), _MAX_JOBS, _MAX_JOBS)
            )
            selected = (
                _select_discovery_jobs(jobs, discovery_job_limit)
                if discover
                else sorted(
                    {
                        str(item["name"]): item for item in jobs if isinstance(item.get("name"), str) and item["name"]
                    }.values(),
                    key=lambda item: str(item["name"]),
                )[:discovery_job_limit]
            )
            result["jobs"] = SpoolingRecords() if discover else []
            for item in selected:
                result["jobs"].append({"name": item["name"], "color": item.get("color")})
            result["jobs_access"] = "allowed"
            result["jobs_count"] = len(jobs)
            if discover:
                assert collector is not None
                collector.mark_accessible_source()
                if len(jobs) > len(selected):
                    incomplete("job discovery item limit reached")
                job_configs = SpoolingRecords()
                build_logs = SpoolingRecords()
                build_envs = SpoolingRecords()
                pending = SpoolingRecords()
                for item in selected:
                    pending.append(
                        {"name": str(item["name"]), "path": "/job/" + quote(str(item["name"]), safe=""), "item": item}
                    )
                visited = SpoolingFindings()
                for queued in _iter_discovery_queue(pending):
                    job_name, path, item = queued["name"], queued["path"], queued["item"]
                    if not visited.add({"path": path}, identity=("job", path)):
                        incomplete(f"{job_name}: duplicate job path")
                        continue
                    if not collector.allowed():
                        incomplete("discover budget exhausted")
                        break
                    config_source = f"job.{job_name}.config"
                    begin_source("jenkins.job_configs", "selected_jobs")
                    config_statuses: list[int] = []
                    config_streamed = stream_discovery_text(
                        path + "/config.xml", config_source, on_status=config_statuses.append
                    )
                    config_response = (
                        _get_discovery(client, base, path + "/config.xml", basic, collector)
                        if config_streamed is None
                        else None
                    )
                    if config_streamed is True:
                        finish_source("jenkins.job_configs", ok=True)
                    elif config_response is not None and config_response.status == 200 and not config_response.error:
                        job_configs.append({"job": job_name, "config": config_response.text})
                        collector.add(config_source, config_response.text, charge=False, prefer_specific=True)
                        finish_source("jenkins.job_configs", ok=True)
                    else:
                        finish_source(
                            "jenkins.job_configs",
                            ok=False,
                            status=config_response.status
                            if config_response is not None
                            else config_statuses[-1]
                            if config_statuses
                            else None,
                        )
                        incomplete(
                            f"{job_name}: config unavailable (HTTP {config_response.status if config_response else 'budget'})"
                        )
                    if not collector.allowed():
                        break
                    job_class = str(item.get("_class") or "").lower()
                    if "folder" in job_class or "multibranch" in job_class:
                        begin_source("jenkins.job_catalog", "selected_jobs_recursive")
                        child_catalog_events = collector.partial_events
                        children, children_response = _discovery_jobs(
                            client, base, path + "/api/json?tree=" + job_tree, basic, collector
                        )
                        if children is None:
                            source_manifest.finish(
                                "jenkins.job_catalog",
                                complete=False,
                                denied=children_response is not None and children_response.status in {401, 403},
                            )
                            checkpoint_source("jenkins.job_catalog", False)
                            incomplete(f"{job_name}: nested jobs unavailable")
                        else:
                            source_manifest.read("jenkins.job_catalog", len(children))
                            source_manifest.finish(
                                "jenkins.job_catalog",
                                complete=collector.partial_events == child_catalog_events
                                and children_response is not None
                                and children_response.status == 200
                                and not children_response.error
                                and not children_response.truncated,
                                denied=children_response is not None and children_response.status in {401, 403},
                            )
                            checkpoint_source("jenkins.job_catalog", False)
                            for child in children:
                                child_name = child.get("name")
                                if not isinstance(child_name, str) or not child_name:
                                    incomplete(f"{job_name}: invalid nested job")
                                    continue
                                full_name = job_name + "/" + child_name
                                pending.append(
                                    {
                                        "name": full_name,
                                        "path": path + "/job/" + quote(child_name, safe=""),
                                        "item": child,
                                    }
                                )
                                result["jobs"].append({"name": full_name, "color": child.get("color")})
                        continue
                    last = item.get("lastBuild")
                    last_number = last.get("number") if isinstance(last, dict) else None
                    first = item.get("firstBuild")
                    first_number = first.get("number") if isinstance(first, dict) else None
                    if not isinstance(last_number, int) or isinstance(last_number, bool):
                        continue
                    if not isinstance(first_number, int) or isinstance(first_number, bool):
                        incomplete(f"{job_name}: first build unavailable; older logs unverified")
                        first_number = last_number
                    if first_number < 1 or last_number < first_number:
                        incomplete(f"{job_name}: invalid build range")
                        continue
                    raw_build_limit = getattr(args, "show_builds", None)
                    explicit_build_limit = (
                        raw_build_limit
                        if type(raw_build_limit) is int and not bool(getattr(args, "_discover_implicit_builds", False))
                        else None
                    )
                    for build_index, number in enumerate(range(last_number, first_number - 1, -1)):
                        if explicit_build_limit is not None and build_index >= explicit_build_limit:
                            incomplete(f"{job_name}: build discovery item limit reached")
                            break
                        if not collector.allowed():
                            incomplete("discover budget exhausted")
                            break
                        log_source = f"job.{job_name}.build.{number}.log"
                        begin_source("jenkins.build_logs", "selected_jobs_builds")
                        log_statuses: list[int] = []
                        log_streamed = stream_discovery_text(
                            path + f"/{number}/consoleText", log_source, on_status=log_statuses.append
                        )
                        log_response = (
                            _get_discovery(client, base, path + f"/{number}/consoleText", basic, collector)
                            if log_streamed is None
                            else None
                        )
                        if log_streamed is True:
                            finish_source("jenkins.build_logs", ok=True)
                        elif log_response is not None and log_response.status == 200 and not log_response.error:
                            build_logs.append({"job": job_name, "build": number, "log": log_response.text})
                            collector.add(log_source, log_response.text, charge=False, prefer_specific=True)
                            finish_source("jenkins.build_logs", ok=True)
                        else:
                            finish_source(
                                "jenkins.build_logs",
                                ok=False,
                                status=log_response.status
                                if log_response is not None
                                else log_statuses[-1]
                                if log_statuses
                                else None,
                            )
                            incomplete(
                                f"{job_name}/{number}: console unavailable (HTTP {log_response.status if log_response else 'budget'})"
                            )
                        if not collector.allowed():
                            break
                        from .discover import scan_build_artifacts

                        artifact_count = getattr(args, "show_artifacts", None)

                        def build_artifact_path(
                            relative: str,
                            job_path: str = path,
                            build_number: int = number,
                        ) -> str | None:
                            return _artifact_url("", job_path, build_number, relative)

                        scan_build_artifacts(
                            collector,
                            build_path=path + f"/{number}",
                            source=f"job.{job_name}.build.{number}",
                            get_page=lambda artifact_page: _get_discovery(
                                client, base, artifact_page, basic, collector, allow_truncated=True
                            ),
                            artifact_path=build_artifact_path,
                            read_content=read_artifact,
                            manifest=source_manifest,
                            limit=artifact_count if type(artifact_count) is int else None,
                        )
                        env_path = path + f"/{number}/injectedEnvVars/api/json"
                        begin_source("jenkins.build_envs", "injected_env_plugin_selected_builds")
                        env_response = _get_discovery(client, base, env_path, basic, collector, allow_truncated=True)
                        if env_response is not None and env_response.truncated:
                            env_statuses = [env_response.status]
                            if isinstance(client, ScopedHttpClient) and collector.stream_json_scalars(
                                client.pool,
                                base + env_path,
                                f"job.{job_name}.build.{number}.env",
                                headers={"Accept": "application/json", **({"Authorization": basic} if basic else {})},
                                timeout=float(getattr(args, "timeout", 5.0) or 5.0),
                                root_kind="object",
                                on_status=env_statuses.append,
                                exclude=lambda source_path: not source_path or source_path[0] != "envMap",
                                required_containers={(): "object", ("envMap",): "object"},
                                prefer_specific=True,
                            ):
                                finish_source("jenkins.build_envs", ok=True)
                                continue
                            finish_source("jenkins.build_envs", ok=False, status=env_statuses[-1])
                            incomplete(f"{job_name}/{number}: environment stream unavailable")
                            continue
                        env_data = _json_object(env_response) if env_response is not None else None
                        if env_data is not None:
                            env_map = env_data.get("envMap")
                            if isinstance(env_map, dict):
                                build_envs.append({"job": job_name, "build": number, "env": env_map})
                                collector.add(
                                    f"job.{job_name}.build.{number}.env", env_map, charge=False, prefer_specific=True
                                )
                                finish_source("jenkins.build_envs", ok=True)
                            else:
                                finish_source("jenkins.build_envs", ok=False)
                                incomplete(f"{job_name}/{number}: invalid environment map")
                        elif env_response is None or env_response.status != 404:
                            finish_source(
                                "jenkins.build_envs",
                                ok=False,
                                status=env_response.status if env_response is not None else None,
                            )
                            incomplete(
                                f"{job_name}/{number}: environment unavailable (HTTP {env_response.status if env_response else 'budget'})"
                            )
                        else:
                            finish_source("jenkins.build_envs", ok=False, status=404, unsupported=True)
                result["jobs_count"] = len(result["jobs"])
                for spool in (result["jobs"], job_configs, build_logs, build_envs, pending, visited):
                    spool.finish()
                result["job_configs"] = job_configs
                result["build_logs"] = build_logs
                result["build_envs"] = build_envs
            if show_builds:
                builds: list[dict[str, Any]] = []
                artifacts: list[dict[str, Any]] = []
                build_catalog_read = False
                artifact_catalog_read = False
                all_build_requests_denied = True
                artifact_limit = _limit(getattr(args, "show_artifacts", None), _MAX_ARTIFACTS, _MAX_ARTIFACTS)
                per_job = _limit(getattr(args, "show_builds", None), _MAX_BUILDS, _MAX_BUILDS)
                for item in selected:
                    path = "/job/" + quote(str(item["name"]), safe="")
                    build_fields = (
                        "number,result,building,artifacts[fileName,relativePath]"
                        if show_artifacts
                        else "number,result,building"
                    )
                    detail = _get(client, base, path + f"/api/json?tree=builds[{build_fields}]{{0,{per_job}}}", basic)
                    all_build_requests_denied = all_build_requests_denied and _complete_denial(detail)
                    child_builds, builds_partial = _collection_rows(_json_object(detail), "builds")
                    if child_builds is not None:
                        build_catalog_read = True
                    if builds_partial:
                        incomplete(f"{item['name']}: invalid build row", "builds")
                        if show_artifacts:
                            incomplete(f"{item['name']}: invalid artifact build row", "artifacts")
                    if child_builds is None:
                        incomplete(f"{item['name']}: build list unavailable (HTTP {detail.status})", "builds")
                        resource_issue("builds", detail)
                        if show_artifacts:
                            incomplete(f"{item['name']}: artifact build list unavailable", "artifacts")
                            resource_issue("artifacts", detail)
                    for build in child_builds or []:
                        if isinstance(build.get("number"), int) and not isinstance(build.get("number"), bool):
                            builds.append(
                                {
                                    "job": item["name"],
                                    "number": build["number"],
                                    "result": build.get("result"),
                                    **({"building": build["building"]} if type(build.get("building")) is bool else {}),
                                }
                            )
                            if show_artifacts:
                                child_artifacts, artifacts_partial = _collection_rows(build, "artifacts")
                                if child_artifacts is not None:
                                    artifact_catalog_read = True
                                else:
                                    incomplete(
                                        f"{item['name']}/{build['number']}: artifact list unavailable", "artifacts"
                                    )
                                if artifacts_partial:
                                    incomplete(f"{item['name']}/{build['number']}: invalid artifact row", "artifacts")
                                for artifact in child_artifacts or []:
                                    if len(artifacts) >= artifact_limit:
                                        break
                                    name = artifact.get("fileName")
                                    relative_path = artifact.get("relativePath")
                                    if not isinstance(name, str) or not name or not isinstance(relative_path, str):
                                        continue
                                    url = _artifact_url(base, path, build["number"], relative_path)
                                    if url is None:
                                        incomplete(
                                            f"{item['name']}/{build['number']}: unsafe artifact path", "artifacts"
                                        )
                                        continue
                                    artifacts.append(
                                        {
                                            "job": item["name"],
                                            "build": build["number"],
                                            "name": name,
                                            "path": relative_path,
                                            "size_bytes": _artifact_size(client, url, basic),
                                        }
                                    )
                build_count_known = build_catalog_read or not selected
                result["builds"] = builds if build_count_known else None
                result["builds_count"] = len(builds) if build_count_known else None
                result["builds_access"] = (
                    "allowed"
                    if build_catalog_read
                    else "denied"
                    if selected and all_build_requests_denied
                    else "unknown"
                )
                result["builds_observation_phase"] = "data" if selected else "not_requested"
                if show_artifacts:
                    result["artifacts_requested"] = True
                    artifact_count_known = artifact_catalog_read or (build_count_known and not builds)
                    result["artifacts"] = artifacts if artifact_count_known else None
                    result["artifacts_count"] = len(artifacts) if artifact_count_known else None
                    result["artifacts_access"] = "allowed" if artifact_catalog_read else "unknown"
                    result["artifacts_observation_phase"] = "data" if builds else "not_requested"
        if jobs is None and show_artifacts:
            result["artifacts_requested"] = True
            result["artifacts_access"] = "unknown"
            result["artifacts_observation_phase"] = "not_requested"
            result["artifacts_error_detail"] = "job catalogue unavailable; artifact requests not attempted"
        if jobs is None and show_builds:
            result["builds_access"] = "unknown"
            result["builds_observation_phase"] = "not_requested"
            result["builds_error_detail"] = "job catalogue unavailable; build requests not attempted"
    if show_plugins:
        result["plugins_requested"] = bool(getattr(args, "show_plugins", False))
        response = _get(client, base, "/pluginManager/api/json?tree=plugins[shortName,version,active]", basic)
        plugins = catalogue(response, "plugins", "plugins")
        if plugins is None:
            result["plugins_access"] = "denied" if _complete_denial(response) else "unknown"
        else:
            valid = [
                {
                    "short_name": item["shortName"],
                    "version": item.get("version") if isinstance(item.get("version"), str) else None,
                    "active": item.get("active") if type(item.get("active")) is bool else None,
                }
                for item in plugins
            ]
            valid.sort(key=lambda item: item["short_name"])
            if bool(getattr(args, "enum_cve", False)):
                result["cve_plugin_inventory"] = {
                    "status": "partial" if result.get("plugins_partial") else "complete",
                    "components": valid,
                    "source": "/pluginManager/api/json",
                    "scope": "selected_controller_access_context",
                }
            result["plugins"] = valid[: _limit(getattr(args, "show_plugins", None), _MAX_PLUGINS, _MAX_PLUGINS)]
            result["plugins_access"] = "allowed"
            result["plugins_count"] = len(valid)
    if show_nodes:
        result["nodes_requested"] = True
        response = _get(
            client,
            base,
            "/computer/api/json?tree=computer[displayName,offline,temporarilyOffline,numExecutors,executors[currentExecutable[url]],oneOffExecutors[currentExecutable[url]]]",
            basic,
        )
        nodes = catalogue(response, "computer", "nodes")
        if nodes is None:
            result["nodes_access"] = "denied" if _complete_denial(response) else "unknown"
        else:
            selected_nodes = nodes[: _limit(getattr(args, "show_nodes", None), _MAX_NODES, _MAX_NODES)]
            result["nodes"] = [
                {
                    "name": item.get("displayName"),
                    "offline": item.get("offline") if type(item.get("offline")) is bool else None,
                    "executors": item.get("numExecutors")
                    if type(item.get("numExecutors")) is int and item["numExecutors"] >= 0
                    else None,
                    "busy": _busy_executors(item),
                }
                for item in selected_nodes
                if isinstance(item.get("displayName"), str)
            ]
            result["nodes_count"] = len(nodes)
            result["nodes_access"] = "allowed"
    if show_queue:
        result["queue_requested"] = True
        response = _get(client, base, "/queue/api/json?tree=items[id,task[name,url],why,inQueueSince]", basic)
        queue = catalogue(response, "items", "queue")
        if queue is None:
            result["queue_access"] = "denied" if _complete_denial(response) else "unknown"
        else:
            result["queue"] = [
                {
                    "id": item.get("id") if type(item.get("id")) is int else None,
                    "task": task.get("name")
                    if isinstance(task := item.get("task"), dict) and isinstance(task.get("name"), str)
                    else None,
                    "why": reason[:300] if isinstance(reason := item.get("why"), str) else None,
                }
                for item in queue[: _limit(getattr(args, "show_queue", None), _MAX_QUEUE, _MAX_QUEUE)]
            ]
            result["queue_count"] = len(queue)
            result["queue_access"] = "allowed"
    if collector is not None:
        if isinstance(collector, CheckpointCollector):
            collector.capsule.inventory(result)
        discover_agent_configs(ctx, prior, collector, client, base, basic)
        result["content_discovery"] = collector.result()
        result["content_discovery"]["sources"] = source_manifest.result()
    return result


__all__ = ["detect_record", "auth_record", "data_record"]
