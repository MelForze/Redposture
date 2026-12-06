"""Bounded, read-only Nexus permission decisions for the selected Basic actor."""

from __future__ import annotations

import base64
import json
import time
from typing import Any
from urllib.parse import urlsplit

from .clients.http_api import build_http_target_url, http_target_context
from .clients.http_session import HttpSessionPool
from .scheduler import NestedSchedulerCancelled

_MAX_SWAGGER_BYTES = 2 * 1024 * 1024
_MAX_RESULT_BYTES = 64 * 1024
_MAX_TOTAL_SECONDS = 20.0
_ACCESS_PATH = "/service/rest/internal/ui/security/access-check"
_CHECKS = (
    (
        "nexus.nx_licensing_create_permission",
        "/service/rest/v1/system/license",
        "nexus:licensing:create,read",
    ),
    (
        "nexus.script_run_permission",
        "/service/rest/v1/script/redposture-permission-probe-never-run/run",
        "nexus:script:*:run",
    ),
)


def _resolve_ref(spec: dict[str, Any], schema: Any) -> dict[str, Any] | None:
    if not isinstance(schema, dict):
        return None
    ref = schema.get("$ref")
    if not isinstance(ref, str) or not ref.startswith("#/components/schemas/"):
        return None
    name = ref.removeprefix("#/components/schemas/")
    if not name or "/" in name:
        return None
    components = spec.get("components")
    schemas = components.get("schemas") if isinstance(components, dict) else None
    value = schemas.get(name) if isinstance(schemas, dict) else None
    return value if isinstance(value, dict) else None


def _vendor_contract_is_supported(spec: Any) -> bool:
    """Validate only the primary OAS contract needed for safe current-user checks."""
    if not isinstance(spec, dict) or not str(spec.get("openapi", "")).startswith("3."):
        return False
    info = spec.get("info")
    if (
        not isinstance(info, dict)
        or info.get("title") != "Nexus Repository Manager REST API"
        or not isinstance(info.get("version"), str)
    ):
        return False
    servers = spec.get("servers")
    if not isinstance(servers, list) or not any(
        isinstance(item, dict) and item.get("url") == "/service/rest" for item in servers
    ):
        return False
    paths = spec.get("paths")
    path_spec = paths.get("/internal/ui/security/access-check") if isinstance(paths, dict) else None
    operation = path_spec.get("post") if isinstance(path_spec, dict) else None
    if (
        not isinstance(operation, dict)
        or operation.get("operationId") != "createInternalUiSecurityAccessCheck"
        or operation.get("summary") != "Check if a user or role has access to an API endpoint"
    ):
        return False
    body = operation.get("requestBody")
    content = body.get("content") if isinstance(body, dict) and body.get("required") is True else None
    request_media = content.get("application/json") if isinstance(content, dict) else None
    request_ref = request_media.get("schema") if isinstance(request_media, dict) else None
    if not isinstance(request_ref, dict) or request_ref.get("$ref") != "#/components/schemas/ApiAccessCheckXo":
        return False
    request_schema = _resolve_ref(spec, request_ref)
    if not isinstance(request_schema, dict) or request_schema.get("type") != "object":
        return False
    required = request_schema.get("required")
    properties = request_schema.get("properties")
    if (
        not isinstance(required, list)
        or not {"endpoint", "method"}.issubset(required)
        or not isinstance(properties, dict)
    ):
        return False
    if any(
        not isinstance(properties.get(name), dict) or properties[name].get("type") != "string"
        for name in ("endpoint", "method")
    ):
        return False
    if any(
        not isinstance(properties.get(name), dict) or properties[name].get("type") != "string"
        for name in ("userId", "roleId")
    ):
        return False
    user_desc = properties["userId"].get("description")
    role_desc = properties["roleId"].get("description")
    if not (
        isinstance(user_desc, str)
        and "omitted" in user_desc.casefold()
        and "current user" in user_desc.casefold()
        and isinstance(role_desc, str)
        and "mutually exclusive" in role_desc.casefold()
    ):
        return False
    responses = operation.get("responses")
    ok_response = responses.get("200") if isinstance(responses, dict) else None
    response_content = ok_response.get("content") if isinstance(ok_response, dict) else None
    response_media = response_content.get("application/json") if isinstance(response_content, dict) else None
    response_ref = response_media.get("schema") if isinstance(response_media, dict) else None
    if not isinstance(response_ref, dict) or response_ref.get("$ref") != "#/components/schemas/ApiAccessResultXo":
        return False
    response_schema = _resolve_ref(spec, response_ref)
    if not isinstance(response_schema, dict) or response_schema.get("type") != "object":
        return False
    response_required = response_schema.get("required")
    response_properties = response_schema.get("properties")
    return (
        isinstance(response_required, list)
        and "hasAccess" in response_required
        and isinstance(response_properties, dict)
        and isinstance(response_properties.get("hasAccess"), dict)
        and response_properties["hasAccess"].get("type") == "boolean"
        and isinstance(response_properties.get("requiredPermission"), dict)
        and response_properties["requiredPermission"].get("type") == "string"
    )


def _response_is_complete(response: Any, *, expected_url: str, cap: int) -> bool:
    if (
        response is None
        or getattr(response, "error", None)
        or getattr(response, "status", None) != 200
        or bool(getattr(response, "truncated", False))
        or bool(getattr(response, "redirected", False))
    ):
        return False
    request_url = getattr(response, "request_url", None)
    final_url = getattr(response, "final_url", None)
    if request_url != expected_url or final_url != expected_url:
        return False
    body = getattr(response, "body", None)
    return isinstance(body, bytes) and len(body) <= cap


def _selected_basic_headers(ctx: Any, payload: dict[str, Any]) -> dict[str, str] | None:
    from .http_headers import http_auth_header_context

    credential = getattr(ctx, "credential", None)
    username = getattr(credential, "username", None)
    password = getattr(credential, "password", None)
    verified = payload.get("_cve_credentials_verified") is True or payload.get("provided_credentials_ok") is True
    if (
        not verified
        or not isinstance(username, str)
        or not username.strip()
        or not isinstance(password, str)
        or getattr(credential, "token", None) is not None
    ):
        return None
    encoded = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    headers = {"Authorization": f"Basic {encoded}", "Accept": "application/json"}
    if http_auth_header_context(headers).custom_header_names:
        return None
    return headers


def _target_scope(ctx: Any, state: Any) -> tuple[str, str] | None:
    target = getattr(ctx, "target", None)
    if target is None:
        return None
    target_host = str(getattr(target, "host", "") or "").strip().strip("[]").casefold()
    ctx_host = str(getattr(ctx, "host", "") or "").strip().strip("[]").casefold()
    state_host = str(getattr(state, "host", "") or "").strip().strip("[]").casefold()
    try:
        port = int(ctx.port)
        if int(getattr(state, "port", 0)) != port:
            return None
        explicit_port = getattr(target, "explicit_port", None)
        if explicit_port is not None and int(explicit_port) != port:
            return None
    except (TypeError, ValueError):
        return None
    if not target_host or target_host != ctx_host or state_host != ctx_host:
        return None
    if getattr(target, "query", "") or getattr(target, "fragment", ""):
        return None
    target_scheme = str(getattr(target, "scheme", "") or "").casefold()
    state_scheme = str(getattr(state, "scheme", "") or "").casefold()
    if target_scheme and target_scheme not in {"http", "https"}:
        return None
    if state_scheme and state_scheme not in {"http", "https"}:
        return None
    if target_scheme and state_scheme and target_scheme != state_scheme:
        return None
    target_path = str(getattr(target, "path", "") or "")
    raw_target = str(getattr(target, "raw", "") or "")
    if raw_target:
        parsed_raw_target = urlsplit(raw_target)
        if parsed_raw_target.username is not None or parsed_raw_target.password is not None:
            return None
        if parsed_raw_target.query or parsed_raw_target.fragment:
            return None
        if parsed_raw_target.netloc:
            raw_host = str(parsed_raw_target.hostname or "").strip("[]").casefold()
            try:
                raw_port = parsed_raw_target.port
            except ValueError:
                return None
            if raw_host != ctx_host or (raw_port is not None and raw_port != port):
                return None
            raw_scheme = parsed_raw_target.scheme.casefold()
            if raw_scheme and raw_scheme != (
                target_scheme or state_scheme or ("https" if port in {443, 8443} else "http")
            ):
                return None
    parsed_target_path = urlsplit(target_path)
    if (
        parsed_target_path.scheme
        or parsed_target_path.netloc
        or parsed_target_path.query
        or parsed_target_path.fragment
    ):
        return None
    if ".." in parsed_target_path.path.split("/"):
        return None
    if parsed_target_path.path and not parsed_target_path.path.startswith("/"):
        return None
    return (target_scheme or state_scheme or ("https" if port in {443, 8443} else "http"), target_host)


def collect_nexus_permission_cves(ctx: Any, record: Any) -> dict[str, Any]:
    """Probe only Nexus's documented read-only access-check operation.

    The request body describes a route to authorize; neither license upload nor
    script execution is sent. Current-identity checks omit userId and roleId.
    """
    try:
        payload = record.to_dict()
    except (AttributeError, TypeError, ValueError):
        return {}
    if (
        payload.get("is_nexus") is not True
        or payload.get("is_registry") is not True
        or not bool(getattr(getattr(ctx, "args", None), "enum_cve", False))
    ):
        return {}
    try:
        if str(payload.get("host") or "").casefold() != str(ctx.host).casefold() or int(
            payload.get("port") or 0
        ) != int(ctx.port):
            return {}
    except (TypeError, ValueError):
        return {}
    from .modules.registry import actions as registry_actions

    state = getattr(ctx, "lifecycle_state", None)
    if not isinstance(state, registry_actions.RegistryLifecycleState):
        return {}
    pool = getattr(state, "http", None)
    if not isinstance(pool, HttpSessionPool):
        return {}
    scoped = _target_scope(ctx, state)
    headers = _selected_basic_headers(ctx, payload)
    try:
        configured_timeout = float(getattr(ctx.args, "timeout", 5.0))
    except (TypeError, ValueError):
        return {}
    if configured_timeout <= 0 or scoped is None or headers is None:
        return {}
    scheme, host = scoped
    port = int(ctx.port)
    deadline = time.monotonic() + min(configured_timeout, _MAX_TOTAL_SECONDS)
    observations: dict[str, Any] = {}

    def request(method: str, path: str, body: bytes | None, cap: int) -> tuple[str, Any] | None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        url = build_http_target_url(host, port, path, default_scheme=scheme, override_bound_scheme=True)
        request_headers = dict(headers)
        if body is not None:
            request_headers["Content-Type"] = "application/json"
        response = pool.request_once(
            method,
            url,
            headers=request_headers,
            body=body,
            timeout=min(remaining, _MAX_TOTAL_SECONDS),
            response_size_cap=cap,
        )
        return url, response

    previous = getattr(registry_actions._THREAD_LOCAL_HTTP, "state", None)
    registry_actions._activate_registry_transport(state)
    try:
        with http_target_context(ctx.target, route_state=state, api_prefixes=("/service/rest",)):
            try:
                swagger_request = request("GET", "/service/rest/swagger.json", None, _MAX_SWAGGER_BYTES)
            except NestedSchedulerCancelled:
                raise
            except (TimeoutError, OSError):
                return {}
            if swagger_request is None:
                return {}
            swagger_url, swagger_response = swagger_request
            if not _response_is_complete(swagger_response, expected_url=swagger_url, cap=_MAX_SWAGGER_BYTES):
                return {}
            try:
                spec = json.loads(swagger_response.body.decode("utf-8"))
            except (UnicodeError, ValueError, TypeError):
                return {}
            if not _vendor_contract_is_supported(spec):
                return {}
            for condition, endpoint, expected_permission in _CHECKS:
                request_body = json.dumps({"endpoint": endpoint, "method": "POST"}, separators=(",", ":")).encode(
                    "utf-8"
                )
                try:
                    access_request = request("POST", _ACCESS_PATH, request_body, _MAX_RESULT_BYTES)
                except NestedSchedulerCancelled:
                    raise
                except (TimeoutError, OSError):
                    continue
                if access_request is None:
                    continue
                access_url, response = access_request
                if not _response_is_complete(response, expected_url=access_url, cap=_MAX_RESULT_BYTES):
                    continue
                try:
                    result = json.loads(response.body.decode("utf-8"))
                except (UnicodeError, ValueError, TypeError):
                    continue
                if (
                    not isinstance(result, dict)
                    or type(result.get("hasAccess")) is not bool
                    or result.get("requiredPermission") != expected_permission
                ):
                    continue
                observations[condition] = {
                    "value": result["hasAccess"],
                    "source": "POST /service/rest/internal/ui/security/access-check",
                    "module": "nexus",
                    "host": str(ctx.host),
                    "port": port,
                    "scope": "selected_nexus_basic_identity_exact_required_permission",
                }
    finally:
        if previous is None:
            try:
                del registry_actions._THREAD_LOCAL_HTTP.state
            except AttributeError:
                pass
        else:
            registry_actions._THREAD_LOCAL_HTTP.state = previous
    return {"cve_condition_observations": observations} if observations else {}


__all__ = ["collect_nexus_permission_cves"]
