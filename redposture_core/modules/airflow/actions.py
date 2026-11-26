"""Airflow detection, authentication and resource-access actions (REST API, read-only)."""

from __future__ import annotations

import re
from dataclasses import asdict, replace
from typing import Any
from urllib.parse import urlsplit

from ...auth_detection import detect_browser_sso
from ...clients.airflow_api import AirflowClient, AirflowResponse
from ...clients.http_api import (
    http_response_origin,
    http_response_requires_https,
    http_scheme_candidates,
    infer_http_base_path,
)
from ...clients.http_session import HttpSessionPool
from ...detection_io import DetectCall, run_sync
from ...discovery_options import DEFAULT_DISCOVER_MAX_BYTES, DEFAULT_DISCOVER_TIME, UNLIMITED_DISCOVER_BYTES
from ...discovery_rendering import format_discovery_finding_line
from ...discovery_values import DiskBackedText
from ...http_headers import http_auth_header_context, merge_custom_http_headers
from .discover import (
    DiscoverConfig,
    discover_task_logs,
    dump_airflow,
    list_connections,
    list_dag_ids,
    list_dag_sources,
    list_variable_keys,
)
from .types import (
    AirflowCapabilities,
    AirflowDetection,
    AnonymousResult,
    AuthResourceEvidence,
    CredentialResult,
    ResourceAccess,
)

# Модуль использует detect/auth хуки, а не монолитный host_stage; None корректно и
# удовлетворяет architecture-guard (наличие имени `host_stage = `).
host_stage = None

# Per-generation endpoint map. `/version` and `/health` are Public (no auth), so
# detection + version + generation come from one unauthenticated probe.
_ENDPOINTS = {
    "v1": {  # Airflow 2.x
        "version": "/api/v1/version",
        "health": "/api/v1/health",
        "dags": "/api/v1/dags",
        "keys": "/api/v1/variables",
        "connections": "/api/v1/connections",
    },
    "v2": {  # Airflow 3.x
        "version": "/api/v2/version",
        "health": "/api/v2/monitor/health",
        "dags": "/api/v2/dags",
        "keys": "/api/v2/variables",
        "connections": "/api/v2/connections",
    },
}
_AUTH_TOKEN_PATH = "/auth/token"  # Airflow 3.x JWT exchange
_TARGET_API_PREFIXES = ("/api/v1/", "/api/v2/", "/auth/token", "/login", "/home")
_AIRFLOW_VERSION_RE = re.compile(
    r"^[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[._+-]?(?:a|b|rc|dev|post)?[0-9A-Za-z][0-9A-Za-z._+-]*)?$",
    re.IGNORECASE,
)
_AIRFLOW_HEALTH_COMPONENTS = frozenset({"metadatabase", "scheduler", "triggerer", "dag_processor"})
_AIRFLOW_HEALTH_STATUSES = frozenset({"healthy", "unhealthy"})

_DEFAULT_CREDENTIALS: tuple[tuple[str, str], ...] = (
    ("airflow", "airflow"),  # real Airflow default
    ("admin", "admin"),
    ("admin", "airflow"),
    ("airflow", "admin"),
    ("airflow", "password"),
    ("airflow", "changeme"),
    ("airflow", "airflow123"),
    ("admin", "password"),
    ("admin", "changeme"),
    ("admin", "airflow123"),
    ("admin", "12345678"),
    ("root", "root"),
    ("root", "password"),
    ("user", "user"),
    ("user", "password"),
    ("test", "test"),
    ("dev", "dev"),
    ("service", "service"),
    ("guest", "guest"),
)


# --- detection -------------------------------------------------------------


def detect_airflow(client: AirflowClient, *, prefetched_v2: AirflowResponse | None = None) -> AirflowDetection:
    return run_sync(_detect_detect_airflow_steps(client, prefetched_v2=prefetched_v2))


def _detect_detect_airflow_steps(client: AirflowClient, *, prefetched_v2: AirflowResponse | None = None) -> Any:
    """Probe the public version endpoint (v2 then v1) to confirm Airflow, capture the
    version, and pin the API generation used for later auth."""
    evidence: dict[str, Any] = {}
    api_endpoint = f"{client.base_url}{getattr(client, 'base_path', '')}"
    transport_failures = 0
    version_candidates: list[tuple[str, str, dict[str, Any]]] = []
    for generation in ("v2", "v1"):
        resp = (
            prefetched_v2
            if generation == "v2" and prefetched_v2 is not None
            else (yield DetectCall(client.get, (_ENDPOINTS[generation]["version"],), {"authed": False}))
        )
        if resp.transport_error:
            transport_failures += 1
            evidence[f"{generation}_transport_error"] = resp.transport_error
            continue
        evidence[f"{generation}_version_status"] = resp.http_status
        data = resp.json()
        version = _airflow_version(data)
        if resp.http_status == 200 and version is not None:
            git_version = data.get("git_version") if isinstance(data, dict) else None
            candidate_evidence = {**evidence, "git_version": git_version}
            if isinstance(git_version, str) and bool(git_version.strip()):
                return AirflowDetection(
                    status="confirmed",
                    api_generation=generation,
                    version=version,
                    api_endpoint=api_endpoint,
                    evidence=candidate_evidence,
                )
            version_candidates.append((generation, version, candidate_evidence))
    if transport_failures == 2:
        return AirflowDetection(status="transport_failure", api_endpoint=api_endpoint, evidence=evidence)
    # A version-only JSON document is easy for an unrelated API to imitate.  It
    # becomes conclusive only when the same API generation supplies a second,
    # independently validated Airflow response.
    corroboration = {}
    for generation, version, candidate_evidence in version_candidates:
        corroborated, detail = yield DetectCall(_corroborate_airflow, (client, generation), {})
        corroboration[generation] = (corroborated, detail)
        evidence.update(detail)
        if corroborated:
            return AirflowDetection(
                status="confirmed",
                api_generation=generation,
                version=version,
                api_endpoint=api_endpoint,
                evidence={**candidate_evidence, **detail},
            )

    # A strict health or DAG shape without a validated version is useful
    # diagnostic evidence, but remains probable and cannot start auth/CVE/data.
    for generation in ("v2", "v1"):
        if generation not in corroboration:
            corroboration[generation] = yield DetectCall(_corroborate_airflow, (client, generation), {})
        corroborated, detail = corroboration[generation]
        evidence.update(detail)
        if corroborated:
            return AirflowDetection(
                status="probable",
                api_generation=generation,
                api_endpoint=api_endpoint,
                evidence=evidence,
            )
    return AirflowDetection(status="not_airflow", api_endpoint=api_endpoint, evidence=evidence)


def _looks_like_health(resp: AirflowResponse) -> bool:
    data = resp.json()
    if not isinstance(data, dict):
        return False
    components = [data.get(name) for name in _AIRFLOW_HEALTH_COMPONENTS if name in data]
    if len(components) < 2:
        return False
    return all(
        isinstance(component, dict)
        and isinstance(component.get("status"), str)
        and component["status"].strip().lower() in _AIRFLOW_HEALTH_STATUSES
        for component in components
    )


def _airflow_version(data: Any) -> str | None:
    if not isinstance(data, dict):
        return None
    value = data.get("version")
    if not isinstance(value, str):
        return None
    normalized = value.strip()
    if not normalized or len(normalized) > 128 or _AIRFLOW_VERSION_RE.fullmatch(normalized) is None:
        return None
    return normalized


def _corroborate_airflow(client: AirflowClient, generation: str) -> tuple[bool, dict[str, Any]]:
    return run_sync(_detect_corroborate_airflow_steps(client, generation))


def _detect_corroborate_airflow_steps(client: AirflowClient, generation: str) -> Any:
    detail: dict[str, Any] = {}
    health = yield DetectCall(client.get, (_ENDPOINTS[generation]["health"],), {"authed": False})
    health_valid = not health.transport_error and health.http_status == 200 and _looks_like_health(health)
    detail[f"{generation}_health"] = health_valid
    if health_valid:
        return True, detail
    dags = yield DetectCall(client.get, (_ENDPOINTS[generation]["dags"],), {"authed": False})
    dags_valid = not dags.transport_error and dags.http_status == 200 and _looks_like_dag_collection(dags)
    problem_valid = (
        not dags.transport_error
        and dags.http_status in {401, 403}
        and _looks_like_airflow_problem(dags, int(dags.http_status), require_product_type=True)
    )
    detail[f"{generation}_dags"] = dags_valid
    detail[f"{generation}_problem"] = problem_valid
    return dags_valid or problem_valid, detail


def _looks_like_dag_collection(resp: AirflowResponse) -> bool:
    data = resp.json()
    if not isinstance(data, dict) or not isinstance(data.get("dags"), list):
        return False
    dags = data["dags"]
    total_entries = data.get("total_entries")
    return (
        _collection_rows_valid(dags, "dags")
        and isinstance(total_entries, int)
        and not isinstance(total_entries, bool)
        and total_entries >= len(dags)
    )


def _collection_rows_valid(items: Any, collection_key: str) -> bool:
    field = {"dags": "dag_id", "variables": "key", "connections": "connection_id"}.get(collection_key)
    return (
        field is not None
        and isinstance(items, list)
        and all(isinstance(item, dict) and isinstance(item.get(field), str) and item[field] != "" for item in items)
    )


def _looks_like_airflow_problem(resp: AirflowResponse, status: int, *, require_product_type: bool = False) -> bool:
    data = resp.json()
    if not isinstance(data, dict):
        return False
    response_status = data.get("status")
    problem_type = data.get("type")
    airflow_problem_type = False
    if isinstance(problem_type, str):
        try:
            parsed_type = urlsplit(problem_type)
            airflow_problem_type = (
                parsed_type.scheme == "https"
                and parsed_type.hostname == "airflow.apache.org"
                and parsed_type.path.startswith("/docs/apache-airflow/")
                and "rest-api-ref" in parsed_type.path
                and parsed_type.fragment.startswith("section/Errors/")
            )
        except ValueError:
            pass
    detail = data.get("detail")
    return (
        isinstance(response_status, int)
        and not isinstance(response_status, bool)
        and response_status == status
        and (airflow_problem_type or (isinstance(detail, str) and bool(detail.strip())))
        and (not require_product_type or airflow_problem_type)
        and isinstance(data.get("title"), str)
        and bool(str(data.get("title") or "").strip())
    )


def _looks_like_airflow_token_rejection(resp: AirflowResponse) -> bool:
    """A proxy's bare 401 is not evidence that Airflow checked the pair."""

    data = resp.json()
    return (
        isinstance(data, dict) and data.get("detail") == "Invalid credentials" and set(data) == {"detail"}
    ) or _looks_like_airflow_problem(resp, 401, require_product_type=True)


# --- anonymous access ------------------------------------------------------


def classify_anonymous(client: AirflowClient, generation: str) -> AnonymousResult:
    return run_sync(_detect_classify_anonymous_steps(client, generation))


def _detect_classify_anonymous_steps(client: AirflowClient, generation: str) -> Any:
    """Probe three collections without credentials, validating successful bodies."""
    endpoints = _ENDPOINTS.get(generation, _ENDPOINTS["v1"])
    viewer = yield DetectCall(client.get, (endpoints["dags"],), {"authed": False})
    sso = detect_browser_sso(
        final_url=viewer.final_url,
        redirect_history=viewer.redirect_history,
        headers=viewer.headers,
        body=viewer.body,
    )
    if sso is not None:
        return AnonymousResult(
            reachable=True,
            auth_required=True,
            dags_allowed=False,
            auth_method="sso",
            sso_provider=sso.provider,
            sso_protocol=sso.protocol,
            sso_evidence=sso.evidence,
        )
    if viewer.transport_error:
        return AnonymousResult(reachable=False, resource_errors={"dags": _response_reason(viewer)})
    keys_access = yield DetectCall(_resource_access, (client, endpoints["keys"], "variables"), {"authed": False})
    connections_access = yield DetectCall(
        _resource_access, (client, endpoints["connections"], "connections"), {"authed": False}
    )
    keys_allowed = True if keys_access.status == "allowed" else False if keys_access.status == "denied" else None
    connections_allowed = (
        True if connections_access.status == "allowed" else False if connections_access.status == "denied" else None
    )
    dags_access = _resource_access_from_response(viewer, "dags", max_items=None)
    resource_errors = {
        name: access.error_detail or str(access.error)
        for name, access in (("dags", dags_access), ("keys", keys_access), ("connections", connections_access))
        if access.status == "unknown"
    }
    if dags_access.status == "denied":
        return AnonymousResult(
            reachable=True,
            auth_required=True,
            dags_allowed=False,
            keys_allowed=keys_allowed,
            connections_allowed=connections_allowed,
            auth_method="native",
            resource_errors=resource_errors,
        )
    if dags_access.status != "allowed":
        return AnonymousResult(
            reachable=True,
            keys_allowed=keys_allowed,
            connections_allowed=connections_allowed,
            resource_errors=resource_errors,
        )
    return AnonymousResult(
        reachable=True,
        auth_required=False,
        dags_allowed=True,
        keys_allowed=keys_allowed,
        connections_allowed=connections_allowed,
        auth_method="anonymous",
        resource_errors=resource_errors,
    )


# --- credentials -----------------------------------------------------------


def _header_context() -> dict[str, Any] | None:
    context = http_auth_header_context()
    if not context.custom_header_names:
        return None
    return {
        "source": "custom_headers",
        "custom_header_names": list(context.custom_header_names),
        "reason": "custom HTTP authentication headers do not independently verify the supplied pair",
    }


def _request_headers() -> tuple[tuple[str, str], ...]:
    # Internal handoff key only. Never serialize operator authentication values.
    return tuple(sorted((name.lower(), value) for name, value in merge_custom_http_headers(None).items()))


def _response_reason(resp: AirflowResponse) -> str:
    return "; ".join(
        part
        for part in (
            f"status={resp.http_status}",
            resp.transport_error or "",
            "response_truncated" if resp.truncated else "",
            resp.body.decode("utf-8", "replace"),
        )
        if part
    )


def verify_credential(pool_client_factory: Any, generation: str, username: str, password: str) -> CredentialResult:
    result = _verify_credential(pool_client_factory, generation, username, password)
    context = _header_context()
    if context is not None:
        # The response and its completed resource proof still describe the real
        # HTTP request. Neither fixed Basic/Cookie nor a custom token manager
        # can independently prove that it validated the body/input pair.
        reason = str(context["reason"])
        if result.reason:
            reason += "; " + result.reason
        return replace(result, state="verification_unavailable", reason=reason)
    return result


def _verify_credential(pool_client_factory: Any, generation: str, username: str, password: str) -> CredentialResult:
    """Verify one credential for the pinned generation.

    2.x: HTTP Basic against the DAG collection (200 valid / 401 invalid / 403
    needs independent identity proof). 3.x: POST /auth/token (200/201 + access_token valid / 401
    invalid); the issued JWT is kept for the resource-access probes.
    """
    if generation == "v2":
        client = pool_client_factory()
        resp = client.post_json(_AUTH_TOKEN_PATH, {"username": username, "password": password})
        if resp.transport_error:
            return CredentialResult(state="transient_failure", username=username, reason=_response_reason(resp))
        if resp.truncated:
            return CredentialResult(state="verification_unavailable", username=username, reason=_response_reason(resp))
        if resp.http_status == 401:
            return CredentialResult(
                state="invalid" if _looks_like_airflow_token_rejection(resp) else "verification_unavailable",
                username=username,
                error_code=str(resp.http_status),
                reason=_response_reason(resp),
            )
        if resp.http_status == 403:
            return CredentialResult(
                state="verification_unavailable", username=username, error_code="403", reason=_response_reason(resp)
            )
        data = resp.json()
        token = data.get("access_token") if isinstance(data, dict) else None
        if resp.http_status in {200, 201} and isinstance(token, str) and token:
            return CredentialResult(state="valid", username=username, bearer_token=str(token))
        return CredentialResult(
            state="transient_failure",
            username=username,
            error_code=str(resp.http_status),
            reason=_response_reason(resp),
        )

    client = pool_client_factory(basic_user=username, basic_password=password)
    resp = client.get(_ENDPOINTS["v1"]["dags"], authed=True)
    if resp.transport_error:
        return CredentialResult(state="transient_failure", username=username, reason=_response_reason(resp))
    if resp.http_status == 401 and _looks_like_airflow_problem(resp, 401):
        return CredentialResult(state="invalid", username=username, error_code="401", reason=_response_reason(resp))
    if resp.http_status in {401, 403}:
        if resp.http_status == 403 and _looks_like_airflow_problem(resp, 403):
            for path, collection in (
                (_ENDPOINTS["v1"]["keys"], "variables"),
                (_ENDPOINTS["v1"]["connections"], "connections"),
            ):
                sample_path = f"{path}?limit=1&offset=0"
                authenticated_response = client.get(sample_path, authed=True)
                authenticated = _resource_access_from_response(authenticated_response, collection)
                if authenticated.status != "allowed":
                    continue
                anonymous = _resource_access(pool_client_factory(), path, collection, authed=False)
                if anonymous.status == "denied":
                    return CredentialResult(
                        state="valid_but_restricted",
                        username=username,
                        error_code="403",
                        resource_evidence=_auth_resource_evidence(
                            client,
                            generation,
                            username,
                            password,
                            (
                                (
                                    "dags",
                                    _ENDPOINTS["v1"]["dags"],
                                    resp,
                                    ResourceAccess(status="denied", http_status=403),
                                ),
                                (
                                    "keys" if collection == "variables" else "connections",
                                    sample_path,
                                    authenticated_response,
                                    authenticated,
                                ),
                            ),
                        ),
                    )
        fab_login = getattr(client, "verify_fab_login", None)
        if callable(fab_login):
            fab_verdict = fab_login(username, password)
            if fab_verdict == "valid":
                return CredentialResult(
                    state="valid_but_restricted",
                    username=username,
                    error_code=str(resp.http_status),
                    proof_surface="web",
                )
            if fab_verdict == "invalid":
                return CredentialResult(
                    state="invalid", username=username, error_code=str(resp.http_status), proof_surface="web"
                )
        return CredentialResult(
            state="verification_unavailable",
            username=username,
            error_code=str(resp.http_status),
            reason=_response_reason(resp),
        )
    dag_access = _resource_access_from_response(resp, "dags", max_items=None)
    if resp.http_status == 200 and dag_access.status == "allowed":
        return CredentialResult(
            state="valid",
            username=username,
            resource_evidence=_auth_resource_evidence(
                client,
                generation,
                username,
                password,
                (
                    (
                        "dags",
                        _ENDPOINTS["v1"]["dags"],
                        resp,
                        dag_access,
                    ),
                ),
            ),
        )
    return CredentialResult(
        state="verification_unavailable",
        username=username,
        error_code=str(resp.http_status),
        reason=_response_reason(resp),
    )


# --- authenticated resource access ----------------------------------------


def _resource_access(client: AirflowClient, path: str, collection_key: str, *, authed: bool = True) -> ResourceAccess:
    return run_sync(_detect_resource_access_steps(client, path, collection_key, authed=authed))


def _detect_resource_access_steps(client: AirflowClient, path: str, collection_key: str, *, authed: bool = True) -> Any:
    """Return an exact collection count only for a validated Airflow response."""

    resp = yield DetectCall(client.get, (f"{path}?limit=1&offset=0",), {"authed": authed})
    return _resource_access_from_response(resp, collection_key)


def _resource_access_from_response(
    resp: AirflowResponse, collection_key: str, *, max_items: int | None = 1
) -> ResourceAccess:
    if resp.transport_error:
        return ResourceAccess(
            status="unknown", http_status=resp.http_status, error="transport_error", error_detail=_response_reason(resp)
        )
    if resp.truncated:
        return ResourceAccess(
            status="unknown",
            http_status=resp.http_status,
            error="response_truncated",
            error_detail=_response_reason(resp),
        )
    if resp.http_status in {401, 403}:
        return ResourceAccess(status="denied", http_status=resp.http_status, error_detail=_response_reason(resp))
    if resp.http_status != 200:
        return ResourceAccess(
            status="unknown",
            http_status=resp.http_status,
            error=f"http_{resp.http_status}",
            error_detail=_response_reason(resp),
        )
    payload = resp.json()
    if not isinstance(payload, dict):
        return ResourceAccess(
            status="unknown", http_status=200, error="invalid_collection", error_detail=_response_reason(resp)
        )
    items = payload.get(collection_key)
    total = payload.get("total_entries")
    if (
        not isinstance(items, list)
        or not _collection_rows_valid(items, collection_key)
        or not isinstance(total, int)
        or isinstance(total, bool)
        or total < 0
        or (max_items is not None and len(items) > max_items)
        or len(items) > total
    ):
        return ResourceAccess(
            status="unknown", http_status=200, error="invalid_collection", error_detail=_response_reason(resp)
        )
    return ResourceAccess(status="allowed", count=total, http_status=200)


def _auth_resource_evidence(
    client: AirflowClient,
    generation: str,
    username: str,
    password: str,
    resources: tuple[tuple[str, str, AirflowResponse, ResourceAccess], ...],
) -> AuthResourceEvidence | None:
    """Keep completed same-endpoint proof only; no response bodies survive."""
    base, prefix = getattr(client, "base_url", None), getattr(client, "base_path", "")
    if generation != "v1" or not isinstance(base, str) or not isinstance(prefix, str):
        return None
    endpoint = base + prefix
    observed = tuple(
        (name, access)
        for name, path, response, access in resources
        if not response.transport_error
        and not response.truncated
        and response.request_url == response.final_url == endpoint + path
        and access.status in {"allowed", "denied"}
    )
    return AuthResourceEvidence(endpoint, username, password, observed, _request_headers()) if observed else None


def classify_capabilities(client: AirflowClient, generation: str) -> AirflowCapabilities:
    """Measure authenticated read access without inferring an Airflow role."""

    endpoints = _ENDPOINTS.get(generation, _ENDPOINTS["v1"])
    return AirflowCapabilities(
        dags=_resource_access(client, endpoints["dags"], "dags"),
        keys=_resource_access(client, endpoints["keys"], "variables"),
        connections=_resource_access(client, endpoints["connections"], "connections"),
    )


# --- lifecycle + client ----------------------------------------------------


class AirflowLifecycleState:
    """One HttpSessionPool per target (pool reuse) + the transport scheme resolved
    for the target and the JWT held for a 3.x credential. Certificates are always
    accepted: this audits exposure, not trust."""

    def __init__(self, args: Any, host: str, port: int, *, scheme: str | None = None, base_path: str = "") -> None:
        self.host = str(host)
        self.port = int(port)
        self.base_path = infer_http_base_path(base_path, _TARGET_API_PREFIXES)
        if scheme not in {None, "http", "https"}:
            raise ValueError("airflow supports HTTP/HTTPS targets only")
        self.preferred_scheme: str | None = scheme
        self.resolved_scheme: str | None = None
        self.version_probe: AirflowResponse | None = None
        self.bearer_token: str | None = None
        self.bearer_tokens: dict[tuple[str, str], str] = {}
        self.pool = HttpSessionPool(
            timeout=float(getattr(args, "timeout", 5.0) or 5.0),
            insecure=True,
            retries=int(getattr(args, "retries", 0) or 0),
        )

    def _probe_scheme(self, scheme: str) -> AirflowResponse:
        return run_sync(AirflowLifecycleState._detect_probe_scheme_steps(self, scheme))

    def _detect_probe_scheme_steps(self, scheme: str) -> Any:
        client = AirflowClient(self.pool, scheme=scheme, host=self.host, port=self.port, base_path=self.base_path)
        return (yield DetectCall(client.get, (_ENDPOINTS["v2"]["version"],), {"authed": False}))

    def resolve_scheme(self) -> str:
        return run_sync(AirflowLifecycleState._detect_resolve_scheme_steps(self))

    def _detect_resolve_scheme_steps(self) -> Any:
        """Resolve and retain the effective origin used by the Airflow API."""
        if self.resolved_scheme is not None:
            return self.resolved_scheme
        candidates = http_scheme_candidates(self.preferred_scheme, self.port, tls_ports=frozenset({443, 8443}))
        selected = candidates[0]
        for index, candidate in enumerate(candidates):
            resp = yield DetectCall(self._probe_scheme, (candidate,), {})
            # A reverse proxy may move the API to a different mount. Keep the
            # candidate path only when the redirect still ends at the exact
            # endpoint we requested; an IdP/login redirect cannot pin it.
            endpoint = _ENDPOINTS["v2"]["version"]
            final_path = urlsplit(str(resp.final_url or "")).path
            if resp.redirect_history and final_path.endswith(endpoint):
                self.base_path = final_path[: -len(endpoint)].rstrip("/")
            mismatch = bool(resp.transport_error and _transport_mismatch(candidate, resp.transport_error))
            tls_required = candidate == "http" and http_response_requires_https(resp.http_status, resp.body)
            selected = candidate
            if resp.transport_error and not mismatch and index == 0:
                continue
            if mismatch or tls_required:
                continue
            selected, self.host, self.port = http_response_origin(
                resp,
                fallback_scheme=candidate,
                fallback_host=self.host,
                fallback_port=self.port,
            )
            break
        self.resolved_scheme = selected
        if not resp.transport_error and resp.final_url:
            final = urlsplit(resp.final_url)
            expected_path = f"{self.base_path}{_ENDPOINTS['v2']['version']}"
            if (
                final.scheme == selected
                and final.hostname == self.host
                and (final.port or (443 if selected == "https" else 80)) == self.port
                and final.path == expected_path
                and not final.query
            ):
                self.version_probe = resp
        return selected

    def close(self) -> None:
        self.bearer_tokens.clear()
        self.bearer_token = None
        self.version_probe = None
        self.pool.close()


_HTTPS_ON_PLAINTEXT = ("wrong_version_number", "record layer", "unknown protocol", "sslv3_alert", "http_request")
_HTTP_ON_TLS = ("badstatusline", "remotedisconnected", "connectionreset", "connection reset", "reset by peer")


def _transport_mismatch(scheme: str, transport_error: str) -> bool:
    err = transport_error.lower()
    markers = _HTTPS_ON_PLAINTEXT if scheme == "https" else _HTTP_ON_TLS
    return any(marker in err for marker in markers)


def airflow_lifecycle_state_factory(ctx: Any) -> AirflowLifecycleState:
    target = getattr(ctx, "target", None)
    scheme = getattr(target, "scheme", None)
    return AirflowLifecycleState(
        ctx.args, ctx.host, ctx.port, scheme=scheme, base_path=str(getattr(target, "path", "") or "")
    )


def _client_for(
    ctx: Any, *, basic_user: str | None = None, basic_password: str | None = None, bearer_token: str | None = None
) -> AirflowClient:
    return run_sync(
        _detect_client_for_steps(ctx, basic_user=basic_user, basic_password=basic_password, bearer_token=bearer_token)
    )


def _detect_client_for_steps(
    ctx: Any, *, basic_user: str | None = None, basic_password: str | None = None, bearer_token: str | None = None
) -> Any:
    state = getattr(ctx, "lifecycle_state", None)
    if isinstance(state, AirflowLifecycleState):
        scheme = yield DetectCall(state.resolve_scheme, (), {})
        pool = state.pool
        host = state.host
        port = state.port
        base_path = state.base_path
    else:
        scheme = "https" if int(ctx.port) in {443, 8443} else "http"
        pool = HttpSessionPool(timeout=float(getattr(ctx.args, "timeout", 5.0) or 5.0), insecure=True)
        host = str(ctx.host)
        port = int(ctx.port)
        base_path = infer_http_base_path(
            str(getattr(getattr(ctx, "target", None), "path", "") or ""), _TARGET_API_PREFIXES
        )
    return AirflowClient(
        pool,
        scheme=scheme,
        host=host,
        port=port,
        base_path=base_path,
        basic_user=basic_user,
        basic_password=basic_password,
        bearer_token=bearer_token,
    )


# --- hooks -----------------------------------------------------------------


def detect_record(ctx: Any) -> dict[str, Any]:
    return run_sync(_detect_detect_record_steps(ctx))


def _detect_detect_record_steps(ctx: Any) -> Any:
    client = yield DetectCall(_client_for, (ctx,), {})
    state = getattr(ctx, "lifecycle_state", None)
    prefetched = state.version_probe if isinstance(state, AirflowLifecycleState) else None
    detection = yield DetectCall(detect_airflow, (client,), {"prefetched_v2": prefetched})
    status_word = {
        "confirmed": "detected",
        "probable": "probable",
        "not_airflow": "not_service",
        "transport_failure": "fail",
    }[detection.status]
    record: dict[str, Any] = {
        "host": str(ctx.host),
        "port": int(ctx.port),
        "is_airflow": detection.status == "confirmed",
        "status": status_word,
        "detection_status": detection.status,
        "api_generation": detection.api_generation,
        "api_endpoint": detection.api_endpoint,
        "detection": detection.evidence,
        "credential_verification_status": "available" if detection.status == "confirmed" else "unavailable",
    }
    if detection.version:
        record["version"] = detection.version
    if detection.status == "confirmed" and detection.api_generation:
        anon = yield DetectCall(classify_anonymous, (client, detection.api_generation), {})
        context = _header_context()
        if context is not None:
            record["http_auth_context"] = context
            record["auth_inference_reason"] = context["reason"]
            record["request_dags_allowed"] = anon.dags_allowed
            record["request_keys_allowed"] = anon.keys_allowed
            record["request_connections_allowed"] = anon.connections_allowed
            record["request_auth_method"] = anon.auth_method
            anon = replace(
                anon,
                auth_required=None,
                dags_allowed=None,
                keys_allowed=None,
                connections_allowed=None,
                auth_method="custom_headers",
            )
        record["auth_required"] = anon.auth_required
        record["dags_allowed"] = anon.dags_allowed
        record["anonymous_dags_allowed"] = anon.dags_allowed
        record["keys_allowed"] = anon.keys_allowed
        record["connections_allowed"] = anon.connections_allowed
        record["auth_method"] = anon.auth_method
        if anon.resource_errors:
            record["anonymous_resource_errors"] = dict(anon.resource_errors)
            debug = getattr(ctx, "debug_emit", None)
            if callable(debug):
                for resource, reason in anon.resource_errors.items():
                    debug(f"airflow anonymous {resource} verification unavailable reason={reason}")
        if anon.auth_required is False:
            # A public DAG endpoint returns the same successful response with
            # or without Basic credentials.  Treating that response as proof of
            # a password would create false positives for every --defcreds pair.
            record["status"] = "open_no_auth"
            record["credential_verification_status"] = "unavailable"
        if anon.sso_provider:
            record["sso_provider"] = anon.sso_provider
            record["sso_protocol"] = anon.sso_protocol
            record["sso_evidence"] = list(anon.sso_evidence)
            # A default Basic/JWT catalog cannot verify a browser SSO flow.
            # Explicit credentials remain available for installations that
            # expose native API auth alongside the browser login.
            args = getattr(ctx, "args", None)
            explicit_auth = bool(
                getattr(args, "username", None) is not None or getattr(args, "password", None) is not None
            )
            if not explicit_auth:
                record["credential_verification_status"] = "unavailable"
    if bool(getattr(getattr(ctx, "args", None), "discover", False)):
        record["discover_requested"] = True
        if detection.status != "confirmed":
            record["discover_report"] = {
                "status": "unavailable",
                "finding_count": 0,
                "findings": [],
                "partial_reasons": ["api_generation_unconfirmed"],
            }
    if bool(getattr(getattr(ctx, "args", None), "show_keys", False)):
        record["show_keys_requested"] = True
        if detection.status != "confirmed":
            record["variable_keys_error"] = "api_generation_unconfirmed"
    if bool(getattr(getattr(ctx, "args", None), "show_connections", False)):
        record["show_connections_requested"] = True
        if detection.status != "confirmed":
            record["connections_error"] = "api_generation_unconfirmed"
    return record


def auth_record(ctx: Any, prior: dict[str, Any]) -> dict[str, Any]:
    credential = ctx.credential
    username = getattr(credential, "username", None)
    password = getattr(credential, "password", None)
    if not (username and password is not None):
        return dict(prior)
    generation = str(prior.get("api_generation") or "v1")
    merged = dict(prior)
    for name in tuple(merged):
        if name.startswith("authenticated_") or name in {
            "credential_capabilities",
            "request_capabilities",
            "credential_proof_surface",
            "credential_verification_reason",
        }:
            merged.pop(name, None)

    def factory(basic_user: str | None = None, basic_password: str | None = None) -> AirflowClient:
        return _client_for(ctx, basic_user=basic_user, basic_password=basic_password)

    result = verify_credential(factory, generation, str(username), str(password))
    state = getattr(ctx, "lifecycle_state", None)
    if result.bearer_token and isinstance(state, AirflowLifecycleState):
        state.bearer_token = result.bearer_token
        state.bearer_tokens[(str(username), str(password))] = result.bearer_token
    anonymous_open = prior.get("auth_required") is False
    credential_state = result.state
    error_code = result.error_code
    if anonymous_open and credential_state in {"valid", "valid_but_restricted"}:
        credential_state = "verification_unavailable"
        error_code = "anonymous_access_already_succeeded"
    merged["credential_state"] = credential_state
    context = _header_context()
    if context is not None:
        merged["http_auth_context"] = context
    if result.reason:
        merged["credential_verification_reason"] = result.reason
        debug = getattr(ctx, "debug", None)
        if callable(debug):
            debug("Airflow credential verification: " + result.reason)
    if result.proof_surface:
        merged["credential_proof_surface"] = result.proof_surface
    merged["credential_results"] = [{"username": result.username, "state": credential_state, "error_code": error_code}]
    merged["_credential_capabilities_pending"] = (
        credential_state in {"valid", "valid_but_restricted"} and result.proof_surface != "web"
    )
    # Used only by TXT renderers; the stage spec redacts it from JSON output.
    merged["credential_password"] = str(password)
    merged["provided_credentials_ok"] = (
        True
        if credential_state in {"valid", "valid_but_restricted"}
        else False
        if credential_state == "invalid"
        else None
    )
    merged["default_credentials"] = getattr(credential, "source", "") == "default" and merged["provided_credentials_ok"]
    if merged["provided_credentials_ok"] or context is not None:
        try:
            merged = (
                capabilities_record(ctx, merged, auth_evidence=result.resource_evidence)
                if result.resource_evidence is not None
                else capabilities_record(ctx, merged)
            )
        except Exception as exc:
            # Identity proof remains valid even when a resource probe fails.
            merged["credential_capabilities"] = {"capability_error": str(exc)}
            merged.pop("_credential_capabilities_pending", None)
    return merged


def capabilities_record(
    ctx: Any, prior: dict[str, Any], *, auth_evidence: AuthResourceEvidence | None = None
) -> dict[str, Any]:
    merged = dict(prior)
    context = _header_context()
    if context is not None:
        generation = str(prior.get("api_generation") or "v1")
        credential = ctx.credential
        state = getattr(ctx, "lifecycle_state", None)
        token = (
            state.bearer_tokens.get((str(credential.username), str(credential.password)))
            if isinstance(state, AirflowLifecycleState)
            else None
        )
        client = (
            _client_for(ctx, bearer_token=token)
            if generation == "v2"
            else _client_for(
                ctx,
                basic_user=getattr(credential, "username", None),
                basic_password=getattr(credential, "password", None),
            )
        )
        observed = (
            dict(auth_evidence.resources)
            if (
                auth_evidence is not None
                and auth_evidence.username == getattr(credential, "username", None)
                and auth_evidence.password == getattr(credential, "password", None)
                and auth_evidence.endpoint
                == str(getattr(client, "base_url", "")) + str(getattr(client, "base_path", ""))
                and auth_evidence.request_headers == _request_headers()
            )
            else {}
        )
        endpoints = _ENDPOINTS[generation]
        merged["http_auth_context"] = context
        merged["request_capabilities"] = {
            name: asdict(observed.get(name) or _resource_access(client, endpoints[name], collection))
            for name, collection in (("dags", "dags"), ("keys", "variables"), ("connections", "connections"))
        }
        merged.pop("_credential_capabilities_pending", None)
        return merged
    if isinstance(prior.get("credential_capabilities"), dict):
        return merged
    if prior.get("credential_proof_surface") == "web" or str(prior.get("credential_state") or "") not in {
        "valid",
        "valid_but_restricted",
    }:
        merged.pop("_credential_capabilities_pending", None)
        return merged
    generation = str(prior.get("api_generation") or "v1")
    credential = ctx.credential
    if generation == "v2":
        state = getattr(ctx, "lifecycle_state", None)
        token = (
            state.bearer_tokens.get((str(credential.username), str(credential.password)))
            if isinstance(state, AirflowLifecycleState)
            else None
        )
        if token is None:
            for name in ("dags", "keys", "connections"):
                merged[f"authenticated_{name}_access"] = "unknown"
                merged[f"authenticated_{name}_count"] = None
                merged[f"authenticated_{name}_error"] = "selected credential bearer token unavailable"
            merged["credential_capabilities"] = {
                key: value for key, value in merged.items() if key.startswith("authenticated_")
            }
            merged.pop("_credential_capabilities_pending", None)
            return merged
        client = _client_for(ctx, bearer_token=token)
    else:
        client = _client_for(
            ctx, basic_user=getattr(credential, "username", None), basic_password=getattr(credential, "password", None)
        )
    if (
        auth_evidence is not None
        and generation == "v1"
        and isinstance(getattr(credential, "username", None), str)
        and isinstance(getattr(credential, "password", None), str)
        and auth_evidence.username == credential.username
        and auth_evidence.password == credential.password
        and auth_evidence.request_headers == _request_headers()
        and auth_evidence.endpoint == str(getattr(client, "base_url", "")) + str(getattr(client, "base_path", ""))
    ):
        observed = dict(auth_evidence.resources)
        endpoints = _ENDPOINTS["v1"]
        capabilities = AirflowCapabilities(
            dags=observed.get("dags") or _resource_access(client, endpoints["dags"], "dags"),
            keys=observed.get("keys") or _resource_access(client, endpoints["keys"], "variables"),
            connections=observed.get("connections")
            or _resource_access(client, endpoints["connections"], "connections"),
        )
    else:
        capabilities = classify_capabilities(client, generation)
    for name, access in (
        ("dags", capabilities.dags),
        ("keys", capabilities.keys),
        ("connections", capabilities.connections),
    ):
        merged[f"authenticated_{name}_access"] = access.status
        merged[f"authenticated_{name}_count"] = access.count
        merged[f"authenticated_{name}_http_status"] = access.http_status
        if access.error:
            merged[f"authenticated_{name}_error"] = access.error
        if access.error_detail:
            merged[f"authenticated_{name}_error_detail"] = access.error_detail
    merged.pop("_credential_capabilities_pending", None)
    merged["credential_capabilities"] = {
        key: value for key, value in merged.items() if key.startswith("authenticated_")
    }
    return merged


def discover_record(ctx: Any, prior: dict[str, Any]) -> dict[str, Any]:
    merged = dict(prior)
    if _header_context() is not None and not isinstance(merged.get("request_capabilities"), dict):
        merged = capabilities_record(ctx, merged)
    discover_requested = bool(getattr(ctx.args, "discover", False))
    dump_requested = bool(getattr(ctx.args, "dump", False))
    show_dags_value = getattr(ctx.args, "show_dags", False)
    show_dags_requested = bool(show_dags_value)
    show_dagsources_requested = bool(getattr(ctx.args, "show_dagsources", False))
    show_keys_value = getattr(ctx.args, "show_keys", False)
    show_keys_requested = bool(show_keys_value)
    show_connections_value = getattr(ctx.args, "show_connections", False)
    show_connections_requested = bool(show_connections_value)
    if not any(
        (
            discover_requested,
            dump_requested,
            show_dags_requested,
            show_dagsources_requested,
            show_keys_requested,
            show_connections_requested,
        )
    ):
        return merged
    if discover_requested:
        merged["discover_requested"] = True
    if dump_requested:
        merged["dump_requested"] = True
    if show_dags_requested:
        merged["show_dags_requested"] = True
    if show_dagsources_requested:
        merged["show_dagsources_requested"] = True
    if show_keys_requested:
        merged["show_keys_requested"] = True
    if show_connections_requested:
        merged["show_connections_requested"] = True
    generation = str(prior.get("api_generation") or "")
    if prior.get("detection_status") != "confirmed" or generation not in {"v1", "v2"}:
        return merged
    if (
        prior.get("credential_proof_surface") == "web"
        and prior.get("auth_required") is True
        and _header_context() is None
    ):
        if show_dags_requested:
            merged["dag_ids_error"] = "api_credentials_unverified"
        if show_dagsources_requested:
            merged["dag_sources_error"] = "api_credentials_unverified"
        if show_keys_requested:
            merged["variable_keys_error"] = "api_credentials_unverified"
        if show_connections_requested:
            merged["connections_error"] = "api_credentials_unverified"
        if discover_requested:
            merged["discover_report"] = {
                "status": "unavailable",
                "finding_count": 0,
                "findings": [],
                "partial_reasons": ["api_credentials_unverified"],
            }
        if dump_requested:
            merged["dump_report"] = {
                "status": "unavailable",
                "count": 0,
                "records": [],
                "partial_reasons": ["api_credentials_unverified"],
            }
        return merged
    credential = ctx.credential
    credential_ok = prior.get("provided_credentials_ok") is True
    actual_header_read = _header_context() is not None
    if generation == "v2":
        state = getattr(ctx, "lifecycle_state", None)
        token = (
            state.bearer_tokens.get((str(credential.username), str(credential.password)))
            if isinstance(state, AirflowLifecycleState) and (credential_ok or actual_header_read)
            else None
        )
        if credential_ok and token is None and _header_context() is None:
            if show_dagsources_requested:
                merged["dag_sources_error"] = "bearer_token_unavailable"
            if discover_requested:
                merged["discover_report"] = {
                    "status": "unavailable",
                    "finding_count": 0,
                    "findings": [],
                    "partial_reasons": ["bearer_token_unavailable"],
                }
            if dump_requested:
                merged["dump_report"] = {
                    "status": "unavailable",
                    "count": 0,
                    "records": [],
                    "partial_reasons": ["bearer_token_unavailable"],
                }
            return merged
        client = _client_for(ctx, bearer_token=token)
    else:
        client = _client_for(
            ctx,
            basic_user=str(credential.username)
            if (credential_ok or actual_header_read) and credential.username is not None
            else None,
            basic_password=str(credential.password)
            if (credential_ok or actual_header_read) and credential.password is not None
            else None,
        )

    show_dags_limit = (
        int(show_dags_value) if isinstance(show_dags_value, int) and not isinstance(show_dags_value, bool) else None
    )
    show_keys_limit = (
        int(show_keys_value) if isinstance(show_keys_value, int) and not isinstance(show_keys_value, bool) else None
    )
    show_connections_limit = (
        int(show_connections_value)
        if isinstance(show_connections_value, int) and not isinstance(show_connections_value, bool)
        else None
    )
    # These read-only sections precede discovery in both the final renderer and
    # the live output. Do not issue their requests when an authenticated API is
    # known to be closed and no credential has been verified.
    can_read = credential_ok or prior.get("auth_required") is not True or _header_context() is not None
    if show_dags_requested:
        if can_read:
            dags = list_dag_ids(client, generation, limit=show_dags_limit)
            merged["dag_ids"] = dags["dags"]
            merged["dag_ids_count"] = dags["count"]
            merged["dag_ids_total"] = dags["total"]
            merged["dag_ids_truncated"] = dags["truncated"]
            if dags.get("error"):
                merged["dag_ids_error"] = dags["error"]
        elif prior.get("auth_required") is True:
            merged["dag_ids_error"] = "authentication_required"
    source_inventory = None
    if show_dagsources_requested:
        if can_read:
            nested_scheduler = getattr(ctx, "nested_scheduler", None)
            source_inventory = list_dag_sources(
                client,
                generation,
                source_ids=getattr(ctx.args, "dagsource", None),
                max_seconds=float(getattr(ctx.args, "discover_time", None) or DEFAULT_DISCOVER_TIME),
                cancelled=(lambda: bool(getattr(nested_scheduler, "cancelled", False)))
                if nested_scheduler is not None
                else None,
            )
            merged["dag_sources"] = source_inventory["sources"]
            merged["dag_sources_count"] = source_inventory["count"]
            merged["dag_sources_partial"] = source_inventory["status"] != "complete"
            if source_inventory["partial_reasons"]:
                merged["dag_sources_error"] = "; ".join(source_inventory["partial_reasons"])
        else:
            merged["dag_sources_error"] = "authentication_required"
    if show_keys_requested:
        if can_read:
            keys = list_variable_keys(client, generation, limit=show_keys_limit)
            merged["variable_keys"] = keys["keys"]
            merged["variable_keys_count"] = keys["count"]
            merged["variable_keys_total"] = keys["total"]
            merged["variable_keys_truncated"] = keys["truncated"]
            if keys.get("error"):
                merged["variable_keys_error"] = keys["error"]
        elif prior.get("auth_required") is True:
            merged["variable_keys_error"] = "authentication_required"
    if show_connections_requested:
        if can_read:
            connections = list_connections(client, generation, limit=show_connections_limit)
            merged["airflow_connections"] = connections["connections"]
            merged["airflow_connections_count"] = connections["count"]
            merged["airflow_connections_total"] = connections["total"]
            merged["airflow_connections_truncated"] = connections["truncated"]
            if connections.get("error"):
                merged["connections_error"] = connections["error"]
        elif prior.get("auth_required") is True:
            merged["connections_error"] = "authentication_required"
    if dump_requested:
        if can_read or getattr(ctx.args, "dagsource", None):
            nested_scheduler = getattr(ctx, "nested_scheduler", None)
            merged["dump_report"] = dump_airflow(
                client,
                generation,
                dags=getattr(ctx.args, "dag", None),
                keys=getattr(ctx.args, "key", None),
                connections=getattr(ctx.args, "connection", None),
                sources=getattr(ctx.args, "dagsource", None),
                all_sources=show_dagsources_requested,
                source_inventory=source_inventory,
                max_bytes=int(getattr(ctx.args, "discover_max_bytes", DEFAULT_DISCOVER_MAX_BYTES)),
                max_seconds=float(getattr(ctx.args, "discover_time", None) or DEFAULT_DISCOVER_TIME),
                cancelled=(lambda: bool(getattr(nested_scheduler, "cancelled", False)))
                if nested_scheduler is not None
                else None,
            )
        else:
            merged["dump_report"] = {
                "status": "unavailable",
                "count": 0,
                "records": [],
                "partial_reasons": ["authentication_required"],
            }
    if not discover_requested:
        return merged

    config = DiscoverConfig(
        max_bytes=int(getattr(ctx.args, "discover_max_bytes", UNLIMITED_DISCOVER_BYTES)),
        max_seconds=float(getattr(ctx.args, "discover_time", None) or DEFAULT_DISCOVER_TIME),
        include_dag_sources=True,
        include_variables=True,
        include_connections=True,
        include_server_config=can_read
        and not any(getattr(ctx.args, name, None) for name in ("dag", "dagsource", "key", "connection"))
        and not (dump_requested and show_dagsources_requested),
    )
    live_emit = getattr(ctx, "live_emit", None)
    checkpoint = None

    if discover_requested and callable(live_emit):
        from . import render

        inventory_lines = render._format_grouped_inventory_records(merged, "txt")
        if inventory_lines:
            live_emit(inventory_lines)
            merged["_inventory_streamed"] = True
            merged["_show_keys_streamed"] = bool(show_keys_requested)
            merged["_show_connections_streamed"] = bool(show_connections_requested)
        live_emit([f"AIRFLOW\t{ctx.host}\t{int(ctx.port)}\t [*] Discover Secrets"])

    def _on_finding(finding: dict[str, Any]) -> bool:
        if not callable(live_emit):
            return False
        place = finding.get("place") or _legacy_discovery_place(finding)
        value = finding.get("value")
        if isinstance(value, DiskBackedText):
            disk_emit = getattr(ctx, "live_discovery_value", None)
            if not callable(disk_emit):
                return False
            if checkpoint is not None:
                disk_ack = getattr(ctx, "live_discovery_value_ack", None)
                return (
                    checkpoint.emit(
                        lambda: disk_ack(
                            "AIRFLOW", ctx.host, ctx.port, finding_type=finding.get("type"), value=value, place=place
                        )
                    )
                    if callable(disk_ack)
                    else False
                )
            disk_emit("AIRFLOW", ctx.host, ctx.port, finding_type=finding.get("type"), value=value, place=place)
            return True
        finding_lines = [
            format_discovery_finding_line(
                "AIRFLOW",
                ctx.host,
                ctx.port,
                severity=finding.get("confidence"),
                finding_type=finding.get("type"),
                value=value,
                place=place,
            )
        ]
        if checkpoint is not None:
            ack = getattr(ctx, "live_emit_ack", None)
            return checkpoint.emit(lambda: ack(finding_lines)) if callable(ack) else False
        live_emit(finding_lines)
        return True

    nested_scheduler = getattr(ctx, "nested_scheduler", None)
    discover_kwargs: dict[str, Any] = {}
    if nested_scheduler is not None:
        discover_kwargs["cancelled"] = lambda: bool(getattr(nested_scheduler, "cancelled", False))
    if callable(live_emit):
        discover_kwargs["on_finding"] = _on_finding
    discovery_started_at = getattr(ctx, "discovery_started_at", None)
    if discovery_started_at is not None:
        discover_kwargs["started_at"] = discovery_started_at
    from .completed_discovery import open_checkpoint

    checkpoint = open_checkpoint(ctx, merged, client, generation)
    if checkpoint is not None:
        discover_kwargs["_completed_checkpoint"] = checkpoint
        previous_cancelled = discover_kwargs.get("cancelled")
        discover_kwargs["cancelled"] = lambda: checkpoint.stopped() or bool(previous_cancelled and previous_cancelled())
    report = discover_task_logs(client, generation, config, **discover_kwargs)
    merged["discover_report"] = report
    if callable(live_emit):
        merged["_discover_findings_streamed"] = True
    return merged


def _legacy_discovery_place(finding: dict[str, Any]) -> str:
    return (
        f"{finding.get('dag_id', '?')}/{finding.get('dag_run_id', '?')}/"
        f"{finding.get('task_id', '?')}/try:{finding.get('try_number', '?')}"
        f"/map:{finding.get('map_index', -1)}{finding.get('object_path', '$')}"
    )


def _build_credential_candidates(
    username: str | None, password: str | None, defcreds: bool
) -> list[tuple[str, str, str]]:
    candidates: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    if password is not None:
        user = (username or "").strip()
        candidates.append((user, password, "provided"))
        seen.add((user, password))
    if defcreds:
        for user, pw in _DEFAULT_CREDENTIALS:
            if (user, pw) in seen:
                continue
            seen.add((user, pw))
            candidates.append((user, pw, "default"))
    return candidates


__all__ = [
    "detect_airflow",
    "classify_anonymous",
    "verify_credential",
    "classify_capabilities",
    "detect_record",
    "auth_record",
    "capabilities_record",
    "discover_record",
    "AirflowLifecycleState",
    "airflow_lifecycle_state_factory",
    "host_stage",
]


_ASYNC_DETECT_STEPS = {
    AirflowClient._request: AirflowClient._detect_request_steps,
    AirflowClient.get: AirflowClient._detect_get_steps,
    detect_record: _detect_detect_record_steps,
    _client_for: _detect_client_for_steps,
    detect_airflow: _detect_detect_airflow_steps,
    _corroborate_airflow: _detect_corroborate_airflow_steps,
    classify_anonymous: _detect_classify_anonymous_steps,
    _resource_access: _detect_resource_access_steps,
    AirflowLifecycleState.resolve_scheme: AirflowLifecycleState._detect_resolve_scheme_steps,
    AirflowLifecycleState._probe_scheme: AirflowLifecycleState._detect_probe_scheme_steps,
}
