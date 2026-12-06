"""Read-only identity verification for a Wazuh Dashboard endpoint.

The login and account routes are implemented by the OpenSearch Dashboards
Security Dashboards plugin shipped with Wazuh. Wazuh product identity is
reported only when the Dashboard status response exposes a Wazuh plugin entry.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from .clients.http_session import HttpSessionPool
from .inventory_adapters.common import observe_anonymous_access
from .wazuh_http import basic_auth, read_object

_CAP = 512 * 1024
_VERSION = re.compile(r"\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9.-]+)?\Z")


def _cookies(response: Any, request_url: str, *, also_for: tuple[str, ...] = ()) -> list[str]:
    """Return cookies valid for every same-origin URL where they are reused."""
    raw = response.headers.get("Set-Cookie", response.headers.get("set-cookie", ""))
    values: list[str] = []
    urls = (request_url, *also_for)
    parsed_urls = [urlsplit(value) for value in urls]
    parsed = parsed_urls[0]
    host = (parsed.hostname or "").lower()
    request_paths = [item.path or "/" for item in parsed_urls]
    origin = (parsed.scheme.lower(), host, parsed.port or (443 if parsed.scheme == "https" else 80))
    if any(
        (item.scheme.lower(), (item.hostname or "").lower(), item.port or (443 if item.scheme == "https" else 80))
        != origin
        for item in parsed_urls[1:]
    ):
        return []
    secure_request = parsed.scheme.lower() == "https"
    for line in str(raw).splitlines():
        parts = [part.strip() for part in line.split(";")]
        pair = parts[0] if parts else ""
        if "=" not in pair or pair.startswith("="):
            continue
        attrs: dict[str, str | None] = {}
        for part in parts[1:]:
            key, sep, value = part.partition("=")
            attrs[key.lower()] = value.strip() if sep else None
        domain = attrs.get("domain")
        if isinstance(domain, str) and not (
            host == domain.lstrip(".").lower() or host.endswith("." + domain.lstrip(".").lower())
        ):
            continue
        cookie_path = attrs.get("path") or request_paths[0].rsplit("/", 1)[0] or "/"
        if isinstance(cookie_path, str) and not all(
            path == cookie_path or path.startswith(cookie_path.rstrip("/") + "/") for path in request_paths
        ):
            continue
        if "secure" in attrs and not secure_request:
            continue
        if attrs.get("max-age") == "0":
            continue
        values.append(pair)
    return values


def _plugin_marker(doc: Any) -> Mapping[str, Any] | None:
    """Accept explicit Wazuh plugin keys, not generic status text mentioning it."""
    if not isinstance(doc, Mapping):
        return None
    candidates: list[Any] = [
        doc.get("wazuh"),
        doc.get("plugins", {}).get("wazuh") if isinstance(doc.get("plugins"), Mapping) else None,
    ]
    for candidate in candidates:
        if isinstance(candidate, Mapping):
            return candidate
    # Some status versions represent plugins as a list of named entries.
    plugins = doc.get("plugins")
    if isinstance(plugins, list):
        for row in plugins:
            if isinstance(row, Mapping) and str(row.get("id", row.get("name", ""))).lower() in {
                "wazuh",
                "wazuhapp",
                "wazuh-main",
            }:
                return row
    # OpenSearch Dashboards' /api/status represents loaded plugins as statuses
    # whose IDs are `plugin:<plugin-id>@<version>`.
    status = doc.get("status")
    statuses = doc.get("statuses")
    if not isinstance(statuses, list) and isinstance(status, Mapping):
        statuses = status.get("statuses")
    if isinstance(statuses, list):
        for row in statuses:
            if isinstance(row, Mapping) and re.fullmatch(
                r"plugin:wazuh@[0-9A-Za-z.+_-]+", str(row.get("id", "")), re.I
            ):
                return row
    return None


def _auth_identity(doc: Any) -> Mapping[str, Any] | None:
    if not isinstance(doc, Mapping):
        return None
    if "error" in doc and doc["error"] not in (None, 0, False):
        return None
    for value in (doc, doc.get("data"), doc.get("user")):
        if isinstance(value, Mapping):
            name = value.get("user_name", value.get("username", value.get("user")))
            if isinstance(name, str) and name:
                return {"principal": name, "roles": value.get("roles"), "backend_roles": value.get("backend_roles")}
    return None


def _plugin_version(marker: Mapping[str, Any]) -> str | None:
    # The OpenSearch Dashboards status `plugin:<id>@<version>` suffix is the
    # host Dashboards version, not the Wazuh plugin's package version.
    version = marker.get("wazuh_package_version", marker.get("package_version"))
    return version if isinstance(version, str) and _VERSION.fullmatch(version) else None


def read_dashboard(
    base: str,
    pool: HttpSessionPool,
    username: str | None,
    password: str | None,
    *,
    discover: bool = False,
    discover_time: float = 900.0,
    show_inventory: bool = False,
) -> dict[str, Any]:
    status_url = base + "/api/status"
    auth_url = base + "/api/v1/auth/authinfo"
    logout_url = base + "/auth/logout"
    status_response = pool.request_once("GET", status_url, response_size_cap=_CAP)
    doc = read_object(status_response)
    marker = _plugin_marker(doc)
    result: dict[str, Any] = {
        "surface": "dashboard",
        "status": "unverified",
        "auth": {"status": "unknown"},
        "auth_required": None,
        "http_status": status_response.status,
    }
    auth = result["auth"]

    def identify(status_doc: Mapping[str, Any], plugin: Mapping[str, Any]) -> None:
        result.update(product="wazuh.dashboard", status="identified")
        observe_anonymous_access(result, status_response, source="GET /api/status")
        package = _plugin_version(plugin)
        if package:
            result.update(product_version=package, version_basis="wazuh_plugin_explicit_package_version")
        engine = status_doc.get("version")
        number = engine.get("number") if isinstance(engine, Mapping) else None
        if isinstance(number, str) and _VERSION.fullmatch(number):
            result["inventory"] = {"opensearch_dashboards_version": number}

    if marker is not None:
        identify(doc, marker)
    if username is None or password is None:
        if marker is not None:
            auth["status"] = "anonymous"
            if discover or show_inventory:
                from .wazuh_inventory import dashboard

                dashboard(
                    pool,
                    base,
                    result,
                    lambda path: {},
                    discover=discover,
                    show_inventory=show_inventory,
                    seconds=discover_time,
                )
        return result

    login = pool.request_once("GET", auth_url, headers=basic_auth(username, password), response_size_cap=65536)
    owned_cookies = _cookies(login, auth_url, also_for=(logout_url,))
    try:
        identity = _auth_identity(read_object(login))
        if identity is None or identity.get("principal") != username:
            auth["http_status"] = login.status
            if marker is not None and login.status == 401 and not login.error:
                auth["status"] = "rejected"
            return result
        cookie_pairs = _cookies(login, auth_url)
        if not cookie_pairs:
            auth["reason"] = "session_cookie_unavailable"
            return result

        headers = {"Cookie": "; ".join(cookie_pairs)}
        session = pool.request_once("GET", auth_url, headers=headers, response_size_cap=65536)
        principal = _auth_identity(read_object(session))
        if principal is None or principal.get("principal") != username:
            auth["reason"] = "current_principal_unverified"
            return result

        # A cookie scoped to authinfo alone cannot be sent to the status route.
        status_cookies = _cookies(login, auth_url, also_for=(status_url,))
        if not status_cookies:
            auth["reason"] = "session_cookie_scope_unverified"
            return result
        protected_status = pool.request_once(
            "GET", status_url, headers={"Cookie": "; ".join(status_cookies)}, response_size_cap=_CAP
        )
        protected_doc = read_object(protected_status)
        protected_marker = _plugin_marker(protected_doc)
        if protected_marker is not None:
            identify(protected_doc, protected_marker)
        if result["status"] == "identified":
            anonymous_response = pool.request_once("GET", auth_url, response_size_cap=65536)
            anonymous_identity = _auth_identity(read_object(anonymous_response))
            observe_anonymous_access(
                result,
                anonymous_response,
                source="GET /api/v1/auth/authinfo",
                operational_read=anonymous_identity is not None,
            )
            distinguishable = (
                not anonymous_response.error
                and not anonymous_response.truncated
                and (
                    anonymous_response.status in (401, 403)
                    or (anonymous_identity is not None and anonymous_identity.get("principal") != username)
                )
            )
            if not distinguishable:
                auth["reason"] = "anonymous_principal_not_distinguished"
                return result
            auth.update(status="accepted", principal=username)
            roles = principal.get("roles")
            if isinstance(roles, list):
                result.setdefault("inventory", {})["roles"] = [role for role in roles if isinstance(role, str)]
            if discover or show_inventory:
                from .wazuh_inventory import dashboard

                def headers_for(path: str) -> dict[str, str] | None:
                    cookies = _cookies(login, auth_url, also_for=(base + path,))
                    return {"Cookie": "; ".join(cookies)} if cookies else None

                dashboard(
                    pool,
                    base,
                    result,
                    headers_for,
                    discover=discover,
                    show_inventory=show_inventory,
                    seconds=discover_time,
                )
    finally:
        if owned_cookies:
            logout = pool.request_once(
                "POST",
                logout_url,
                headers={"Cookie": "; ".join(owned_cookies), "osd-xsrf": "osd-fetch"},
                response_size_cap=65536,
            )
            auth["session_cleanup"] = ["requested" if logout.status in (200, 204, 302) else "unconfirmed"]
        elif _cookies(login, auth_url):
            auth["session_cleanup"] = ["cookie_path_not_valid_for_logout"]
    return result
