"""Read-only, bounded Splunk Enterprise metadata adapter."""

from __future__ import annotations

import base64
import http.client
import json
import re
import sqlite3
import tempfile
from collections.abc import Mapping
from http.cookies import CookieError, SimpleCookie
from typing import Any
from urllib.parse import urlencode, urljoin, urlsplit

from ..clients.http_session import HttpSessionPool
from ..discovery_spool import SpoolingRecords
from ..inventory_discovery import finish_discovery, new_collector, read_source
from ..wazuh_dashboard import _cookies as _scoped_cookies
from .common import clean_auth_response, observe_anonymous_access, record_auth_required

_VERSION = re.compile(r"^\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9.-]+)?$")
_MAX_BODY = 256 * 1024
_DISCOVERY_PAGE_SIZE = 50


class _DiskUniqueNames:
    """Deduplicate page identities in a disposable SQLite index."""

    def __init__(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="splunk-inventory-seen-")
        self._db = sqlite3.connect(f"{self._temporary.name}/seen.sqlite3")
        self._db.execute("CREATE TABLE names (value TEXT PRIMARY KEY)")

    def add_page(self, values: list[str]) -> bool:
        try:
            self._db.executemany("INSERT INTO names(value) VALUES (?)", ((value,) for value in values))
        except sqlite3.IntegrityError:
            self._db.rollback()
            return False
        except sqlite3.Error:
            self._db.rollback()
            return False
        return True

    def close(self) -> None:
        self._db.close()
        self._temporary.cleanup()


def _url(base: str, endpoint: str, query: dict[str, str]) -> str:
    parts = urlsplit(base)
    path = parts.path.rstrip("/") + endpoint
    return parts._replace(path=path, query=urlencode(query), fragment="").geturl()


def _server_info_url(base: str) -> str:
    return _url(base, "/services/server/info", {"output_mode": "json"})


def _web_url(base: str, endpoint: str, query: dict[str, str] | None = None) -> str:
    parts = urlsplit(base)
    path = parts.path.rstrip("/") + endpoint
    return parts._replace(path=path, query=urlencode(query or {}), fragment="").geturl()


def _current_context_url(base: str) -> str:
    return _url(base, "/services/authentication/current-context", {"output_mode": "json"})


def _indexes_url(base: str) -> str:
    return _url(
        base,
        "/services/data/indexes",
        {"count": "1", "f": "name", "output_mode": "json"},
    )


def _index_page_path(offset: int) -> str:
    query = urlencode({"count": str(_DISCOVERY_PAGE_SIZE), "offset": str(offset), "output_mode": "json"})
    return f"/services/data/indexes?{query}"


def _index_discovery_page(payload: Any, *, offset: int) -> bool:
    if not isinstance(payload, Mapping):
        return False
    entries = payload.get("entry")
    paging = payload.get("paging")
    if not isinstance(entries, list):
        return False
    if any(
        not isinstance(entry, Mapping)
        or not isinstance(entry.get("name"), str)
        or not entry.get("name")
        or not isinstance(entry.get("content"), Mapping)
        for entry in entries
    ):
        return False
    page_size = paging.get("perPage") if isinstance(paging, Mapping) else None
    page_total = paging.get("total") if isinstance(paging, Mapping) else None
    return (
        isinstance(paging, Mapping)
        and type(page_size) is int
        and 1 <= page_size <= _DISCOVERY_PAGE_SIZE
        and len(entries) <= page_size
        and type(paging.get("offset")) is int
        and paging.get("offset") == offset
        and type(page_total) is int
        and page_total >= 0
    )


def _result(*, status: str = "unverified", auth: str = "unknown") -> dict[str, Any]:
    return {
        "product": None,
        "status": status,
        "product_version": None,
        "auth": {"status": auth},
        "auth_required": None,
        "sources": {"server_info": "unknown", "indexes": "unknown"},
        "inventory": {},
        "evidence": {"product_source": None, "version_source": None},
    }


def _entry_content(payload: Any) -> dict[str, Any] | None:
    if not isinstance(payload, dict) or not isinstance(payload.get("entry"), list):
        return None
    entries = payload["entry"]
    if len(entries) != 1 or not isinstance(entries[0], dict):
        return None
    content = entries[0].get("content")
    return content if isinstance(content, dict) else None


def _index_total(payload: Any) -> int | None:
    """Accept only the documented one-item page shape; discard all metadata."""
    if not isinstance(payload, dict):
        return None
    entries = payload.get("entry")
    paging = payload.get("paging")
    if (
        not isinstance(entries, list)
        or len(entries) > 1
        or any(
            not isinstance(entry, dict) or not isinstance(entry.get("name"), str) or not entry.get("name")
            for entry in entries
        )
        or not isinstance(paging, dict)
    ):
        return None
    total = paging.get("total")
    per_page = paging.get("perPage")
    offset = paging.get("offset")
    if (
        not isinstance(total, int)
        or isinstance(total, bool)
        or total < 0
        or type(per_page) is not int
        or per_page != 1
        or type(offset) is not int
        or offset != 0
        or len(entries) != min(total, 1)
    ):
        return None
    return total


def _request(pool: HttpSessionPool, url: str, headers: dict[str, str]):
    return pool.request_once("GET", url, headers=headers, response_size_cap=_MAX_BODY)


def _decode(response: Any) -> Any:
    if response.status != 200 or response.error or response.truncated or response.redirected:
        return None
    try:
        return json.loads(response.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, TypeError):
        return None


def _identity(payload: Any) -> tuple[str, str] | None:
    content = _entry_content(payload)
    if content is None:
        return None
    product = content.get("_product_type", content.get("product_type"))
    version = content.get("_version", content.get("version"))
    if (
        not isinstance(product, str)
        or product.lower() != "enterprise"
        or not isinstance(version, str)
        or not _VERSION.fullmatch(version)
    ):
        return None
    return product, version


def _context_username(payload: Any) -> str | None:
    content = _entry_content(payload)
    username = content.get("username") if content is not None else None
    return username if isinstance(username, str) and username else None


def _set_cookies(response: Any, request_url: str, *, also_for: tuple[str, ...] = ()) -> dict[str, str]:
    """Return only cookies scoped for every explicit same-origin destination."""
    cookies = SimpleCookie()
    for line in _scoped_cookies(response, request_url, also_for=also_for):
        try:
            cookies.load(line)
        except (CookieError, TypeError, ValueError):
            continue
    return {name: morsel.value for name, morsel in cookies.items()}


def _cookie_header(cookies: Mapping[str, str]) -> str:
    return "; ".join(f"{name}={value}" for name, value in cookies.items())


def _web_cval(response: Any, request_url: str, *, also_for: tuple[str, ...] = ()) -> str | None:
    cookies = _set_cookies(response, request_url, also_for=also_for)
    if cookies.get("cval"):
        return cookies["cval"]
    if response.error or response.truncated or response.redirected:
        return None
    content_type = next((value for key, value in response.headers.items() if key.lower() == "content-type"), "")
    if "html" not in content_type.lower():
        return None
    body = response.body.decode("utf-8", errors="replace")
    match = re.search(r"name\s*=\s*['\"]cval['\"][^>]*value\s*=\s*['\"]([^'\"]+)", body, re.IGNORECASE) or re.search(
        r"value\s*=\s*['\"]([^'\"]+)['\"][^>]*name\s*=\s*['\"]cval['\"]", body, re.IGNORECASE
    )
    return match.group(1) if match else None


def _header(response: Any, name: str) -> str:
    return next((value for key, value in response.headers.items() if key.lower() == name.lower()), "")


def _same_origin_login_redirect(response: Any, base: str) -> bool:
    if response.error or response.truncated or response.status != 303:
        return False
    location = _header(response, "location")
    if not location:
        return False
    try:
        target = urlsplit(urljoin(base, location))
        origin = urlsplit(base)
        target_scheme = target.scheme.lower()
        origin_scheme = origin.scheme.lower()
        target_port = target.port or (443 if target_scheme == "https" else 80)
        origin_port = origin.port or (443 if origin_scheme == "https" else 80)
    except ValueError:
        return False
    return (
        target_scheme == origin_scheme
        and (target.hostname or "").lower() == (origin.hostname or "").lower()
        and target_port == origin_port
        and target.path.rstrip("/").endswith("/en-US/account/login")
    )


def _mark_source_incomplete(collector: Any, source: str) -> None:
    manifest = getattr(collector, "source_manifest", None)
    if manifest is not None:
        manifest.finish(source, complete=False)


def _web_inspect(
    base: str,
    pool: HttpSessionPool,
    *,
    username: str | None,
    password: str | None,
    discover: bool,
    discover_time: float,
    show_inventory: bool,
) -> dict[str, Any]:
    """Use only the explicitly selected Splunk Web origin and its same-origin proxy."""
    result = _result(auth="unknown" if username is not None or password is not None else "anonymous")
    result["surface"] = "web"
    if urlsplit(base).scheme.lower() != "https" or not username or password is None or ":" in username:
        return result
    timeout = float(getattr(pool, "timeout", 10.0))
    login_url = _web_url(base, "/en-US/account/login")
    login_post_url = login_url
    try:
        login = pool.request_once(
            "GET",
            login_url,
            headers={"Accept": "text/html"},
            timeout=timeout,
            response_size_cap=_MAX_BODY,
        )
    except (OSError, http.client.HTTPException, ValueError, TypeError):
        return result
    login_cookies = _set_cookies(login, login_url, also_for=(login_post_url,)) if login.status == 200 else {}
    cval = (
        (login_cookies.get("cval") or _web_cval(login, login_url, also_for=(login_post_url,)))
        if login.status == 200
        else None
    )
    if cval is None:
        return result
    parts = urlsplit(base)
    origin = f"{parts.scheme}://{parts.netloc}"
    form = urlencode({"username": username, "password": password, "cval": cval}).encode("ascii")
    login_headers = {
        "Accept": "text/html",
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": origin,
        "Referer": origin + urlsplit(login_post_url).path,
    }
    if login_cookies.get("cval"):
        login_headers["Cookie"] = f"cval={login_cookies['cval']}"
    try:
        logged_in = pool.request_once(
            "POST",
            login_post_url,
            headers=login_headers,
            body=form,
            timeout=timeout,
            response_size_cap=_MAX_BODY,
        )
    except (OSError, http.client.HTTPException, ValueError, TypeError):
        return result
    proxy_base = _web_url(base, "/en-US/splunkd/__raw")
    server_path = "/services/server/info"
    context_path = "/services/authentication/current-context"
    index_path = "/services/data/indexes"
    server_url = _web_url(base, "/en-US/splunkd/__raw" + server_path, {"output_mode": "json"})
    context_url = _web_url(base, "/en-US/splunkd/__raw" + context_path, {"output_mode": "json"})
    index_url = _web_url(base, "/en-US/splunkd/__raw" + index_path, {"count": "1", "f": "name", "output_mode": "json"})
    logout_url = _web_url(base, "/en-US/account/logout")
    response_has_cookies = (
        logged_in.status in (200, 301, 302, 303, 307, 308) and not logged_in.error and not logged_in.truncated
    )
    proxy_cookies = (
        _set_cookies(logged_in, login_post_url, also_for=(server_url, context_url, index_url))
        if response_has_cookies
        else {}
    )
    logout_cookies = _set_cookies(logged_in, login_post_url, also_for=(logout_url,)) if response_has_cookies else {}
    verify_cookies = _set_cookies(logged_in, login_post_url, also_for=(context_url,)) if response_has_cookies else {}
    proxy_session_name = next((name for name in proxy_cookies if name.startswith("splunkd_")), None)
    proxy_csrf_name = next((name for name in proxy_cookies if name.startswith("splunkweb_csrf_token_")), None)
    logout_session_name = next((name for name in logout_cookies if name.startswith("splunkd_")), None)
    logout_csrf_name = next((name for name in logout_cookies if name.startswith("splunkweb_csrf_token_")), None)
    verify_session_name = next((name for name in verify_cookies if name.startswith("splunkd_")), None)
    proxy_cookie_header = _cookie_header(proxy_cookies)
    logout_cookie_header = _cookie_header(logout_cookies)
    verify_cookie_header = _cookie_header(verify_cookies)
    proxy_csrf = proxy_cookies.get(proxy_csrf_name, "") if proxy_csrf_name else ""

    result["sources"]["session_logout"] = "unknown"
    try:
        if (
            proxy_session_name
            and proxy_csrf_name
            and logged_in.status == 200
            and not logged_in.error
            and not logged_in.truncated
            and not logged_in.redirected
        ):
            web_headers = {
                "Accept": "application/json",
                "Cookie": proxy_cookie_header,
                "X-Splunk-Form-Key": proxy_csrf,
            }
            _web_read_session(
                result,
                base,
                pool,
                username=username,
                discover=discover,
                discover_time=discover_time,
                show_inventory=show_inventory,
                proxy_base=proxy_base,
                server_url=server_url,
                context_url=context_url,
                index_url=index_url,
                web_headers=web_headers,
                timeout=timeout,
            )
    finally:
        cleanup_confirmed = False
        if logout_session_name:
            logout_headers = {
                "Accept": "text/html",
                "Cookie": logout_cookie_header,
                "Origin": origin,
            }
            if logout_csrf_name:
                logout_headers["X-Splunk-Form-Key"] = logout_cookies[logout_csrf_name]
            verify_headers = (
                {"Accept": "application/json", "Cookie": verify_cookie_header} if verify_session_name else {}
            )
            cleanup_confirmed = _web_logout(pool, base, logout_headers, verify_headers, timeout)
        result.setdefault("auth", {})["session_cleanup"] = "confirmed" if cleanup_confirmed else "unconfirmed"
        result.setdefault("sources", {})["session_logout"] = "allowed" if cleanup_confirmed else "unknown"
    return result


def _web_read_session(
    result: dict[str, Any],
    base: str,
    pool: HttpSessionPool,
    *,
    username: str,
    discover: bool,
    discover_time: float,
    show_inventory: bool,
    proxy_base: str,
    server_url: str,
    context_url: str,
    index_url: str,
    web_headers: dict[str, str],
    timeout: float,
) -> None:
    try:
        info = pool.request_once("GET", server_url, headers=web_headers, timeout=timeout, response_size_cap=_MAX_BODY)
    except (OSError, http.client.HTTPException, ValueError, TypeError):
        info = None
    identity = _identity(_decode(info)) if info is not None else None
    if identity is None:
        return
    _, version = identity
    try:
        context = pool.request_once(
            "GET", context_url, headers=web_headers, timeout=timeout, response_size_cap=_MAX_BODY
        )
    except (OSError, http.client.HTTPException, ValueError, TypeError):
        context = None
    principal = _context_username(_decode(context)) if context is not None else None
    try:
        anonymous = pool.request_once(
            "GET",
            context_url,
            headers={"Accept": "application/json"},
            timeout=timeout,
            response_size_cap=_MAX_BODY,
        )
    except (OSError, http.client.HTTPException, ValueError, TypeError):
        anonymous = None
    anonymous_denied = bool(
        anonymous is not None
        and (
            (clean_auth_response(anonymous) and anonymous.status in (401, 403))
            or _same_origin_login_redirect(anonymous, base)
        )
    )
    auth_status = "accepted" if principal == username and anonymous_denied else "unknown"
    context_denied = bool(
        context is not None
        and (
            (clean_auth_response(context) and context.status in (401, 403))
            or _same_origin_login_redirect(context, base)
        )
    )
    sources = {
        "server_info": "allowed",
        "current_context": "allowed" if principal else ("denied" if context_denied else "unknown"),
        "indexes": "unknown",
        "session_logout": "unknown",
    }
    result.update(
        product="splunk",
        status="identified",
        product_version=version,
        auth={"status": auth_status, "principal": username if auth_status == "accepted" else None},
        sources=sources,
        evidence={
            "product_source": "Web same-origin proxy GET /services/server/info: content._product_type",
            "version_source": "Web same-origin proxy GET /services/server/info: content._version",
            "principal_matches_supplied_username": principal == username,
            "anonymous_context_denied": anonymous_denied,
        },
        inventory={},
    )
    observe_anonymous_access(
        result,
        anonymous,
        source="Web proxy GET /services/authentication/current-context",
        operational_read=anonymous is not None and _context_username(_decode(anonymous)) is not None,
    )
    if anonymous_denied and anonymous is not None and _same_origin_login_redirect(anonymous, base):
        record_auth_required(result, True, source="Web proxy GET /services/authentication/current-context")
    try:
        indexes = pool.request_once("GET", index_url, headers=web_headers, timeout=timeout, response_size_cap=_MAX_BODY)
    except (OSError, http.client.HTTPException, ValueError, TypeError):
        indexes = None
    if indexes is not None and clean_auth_response(indexes) and indexes.status in (401, 403):
        sources["indexes"] = "denied"
    elif indexes is not None and _decode(indexes) is not None:
        total = _index_total(_decode(indexes))
        if total is not None:
            sources["indexes"] = "allowed"
            result["inventory"]["visible_index_count"] = total
    if not (discover or show_inventory):
        return

    collector = new_collector("splunk", base, result, discover_time)
    offset = 0
    complete = False
    observed_count = 0
    names: list[str] = []
    records = SpoolingRecords() if show_inventory else None
    seen = _DiskUniqueNames()
    try:
        while not complete:
            path = _index_page_path(offset)

            def validate_index_page(value: Any, current_offset: int = offset) -> bool:
                if not _index_discovery_page(value, offset=current_offset):
                    return False
                page_names = [entry.get("name") for entry in value.get("entry", ())]
                return seen.add_page(page_names)

            page = read_source(
                collector,
                pool,
                proxy_base,
                path,
                source_class="indexes",
                headers=web_headers,
                timeout=timeout,
                required_fields=("entry", "paging"),
                scan=discover,
                validate=validate_index_page,
            )
            if page is None:
                break
            names = [entry.get("name") for entry in page.get("entry", ())]
            observed_count += len(names)
            if records is not None:
                try:
                    for name in names:
                        records.append({"id": name, "name": name, "type": "index"})
                except OSError:
                    collector.partial("indexes", "storage_failure")
                    break
            if len(names) < page["paging"]["perPage"]:
                complete = True
                break
            offset += len(names)
    finally:
        seen.close()
    if complete:
        sources["indexes"] = "allowed"
        result["inventory"]["visible_index_count"] = observed_count
    else:
        _mark_source_incomplete(collector, "splunk.indexes")
    if records is not None:
        result.setdefault("objects", {})["indexes"] = records
        result["object_inventory"] = {
            "status": "complete" if complete else "partial",
            "sources": {
                "indexes": {
                    "status": "complete" if complete else "partial",
                    "observed_count": len(records),
                }
            },
        }
    if discover:
        finish_discovery(result, collector)


def _web_logout(
    pool: HttpSessionPool,
    base: str,
    logout_headers: dict[str, str],
    verify_headers: dict[str, str],
    timeout: float,
) -> bool:
    """Attempt the documented Web account-menu logout without crossing origins."""
    try:
        response = pool.request_once(
            "GET",
            _web_url(base, "/en-US/account/logout"),
            headers=logout_headers,
            timeout=timeout,
            response_size_cap=_MAX_BODY,
        )
        if response.error or response.truncated or response.status not in (200, 301, 302, 303):
            return False
        if not verify_headers.get("Cookie"):
            return False
        verify = pool.request_once(
            "GET",
            _web_url(
                base,
                "/en-US/splunkd/__raw/services/authentication/current-context",
                {"output_mode": "json"},
            ),
            headers=verify_headers,
            timeout=timeout,
            response_size_cap=_MAX_BODY,
        )
        if verify.status in (401, 403) and clean_auth_response(verify):
            return True
        return _same_origin_login_redirect(verify, base)
    except (OSError, http.client.HTTPException, ValueError, TypeError):
        return False


def inspect(
    base: str,
    pool: HttpSessionPool,
    *,
    token: str | None,
    username: str | None = None,
    password: str | None = None,
    discover: bool = False,
    discover_time: float = 900.0,
    show_inventory: bool = False,
    surface: str = "management",
) -> dict[str, Any]:
    """Read vendor identity and index metadata; explicit discovery scans configs."""
    if surface == "web":
        if token is not None:
            result = _result(auth="unknown")
            result["surface"] = "web"
            return result
        return _web_inspect(
            base,
            pool,
            username=username,
            password=password,
            discover=discover,
            discover_time=discover_time,
            show_inventory=show_inventory,
        )
    if surface != "management":
        return _result()
    result = _result(
        auth="unknown" if token is not None or username is not None or password is not None else "anonymous"
    )
    headers = {"Accept": "application/json"}
    if token:
        # Splunk documents platform tokens as Authorization: Bearer <token>.
        headers["Authorization"] = f"Bearer {token}"
        credential_kind = "token"
    elif username is not None and password is not None and username and ":" not in username:
        basic = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
        headers["Authorization"] = f"Basic {basic}"
        credential_kind = "basic"
    elif username is not None or password is not None:
        # A partial or invalid pair must never become an anonymous request.
        return result
    else:
        credential_kind = "anonymous"
    try:
        response = _request(pool, _server_info_url(base), headers)
    except (OSError, http.client.HTTPException, ValueError, TypeError):
        return result

    if response.status in (401, 403):
        if not clean_auth_response(response):
            return result
        if credential_kind == "basic" and response.status == 401:
            # Only a typed anonymous response can establish that a rejected
            # pair reached Splunk Enterprise rather than a generic origin.
            try:
                anonymous = _request(pool, _server_info_url(base), {"Accept": "application/json"})
            except (OSError, http.client.HTTPException, ValueError, TypeError):
                anonymous = None
            anonymous_identity = _identity(_decode(anonymous)) if anonymous is not None else None
            if anonymous_identity is not None:
                _, version = anonymous_identity
                result.update(
                    product="splunk",
                    status="identified",
                    product_version=version,
                    auth={"status": "rejected"},
                    sources={"server_info": "allowed", "indexes": "unknown"},
                    evidence={
                        "product_source": "GET /services/server/info: content._product_type",
                        "version_source": "GET /services/server/info: content._version",
                        "principal_matches_supplied_username": False,
                    },
                )
                return result
        result["evidence"]["denial"] = (
            "unauthorized_challenge" if response.status == 401 else "forbidden_permission_denied"
        )
        result["sources"]["server_info"] = "denied"
        return result
    identity = _identity(_decode(response))
    if identity is None:
        return result
    _, version = identity

    auth_status = "anonymous"
    principal: str | None = None
    anonymous_context_denied = False
    anonymous_metadata = None
    anonymous_context = None
    if credential_kind == "token":
        # A token is accepted only when the same protected metadata read is
        # denied without it. Publicly readable metadata proves no token use.
        try:
            anonymous = _request(pool, _server_info_url(base), {"Accept": "application/json"})
        except (OSError, http.client.HTTPException, ValueError, TypeError):
            anonymous = None
        anonymous_metadata = anonymous
        if (
            anonymous is not None
            and not anonymous.error
            and not anonymous.truncated
            and not anonymous.redirected
            and anonymous.status in (401, 403)
        ):
            auth_status = "accepted"
        else:
            auth_status = "unknown"
    elif credential_kind == "basic":
        auth_status = "unknown"
        try:
            context = _request(pool, _current_context_url(base), headers)
        except (OSError, http.client.HTTPException, ValueError, TypeError):
            context = None
        principal = _context_username(_decode(context)) if context is not None else None
        result["sources"]["current_context"] = (
            "allowed"
            if principal is not None
            else (
                "denied"
                if context is not None and clean_auth_response(context) and context.status in (401, 403)
                else "unknown"
            )
        )
        if principal == username:
            try:
                anonymous_context = _request(pool, _current_context_url(base), {"Accept": "application/json"})
            except (OSError, http.client.HTTPException, ValueError, TypeError):
                anonymous_context = None
            anonymous_context_denied = bool(
                anonymous_context is not None
                and not anonymous_context.error
                and not anonymous_context.truncated
                and not anonymous_context.redirected
                and anonymous_context.status in (401, 403)
            )
            auth_status = "accepted" if anonymous_context_denied else "unknown"

    sources = {"server_info": "allowed", "indexes": "unknown"}
    if credential_kind == "basic":
        sources["current_context"] = result["sources"]["current_context"]
    result.update(
        product="splunk",
        status="identified",
        product_version=version,
        auth={"status": auth_status},
        sources=sources,
        inventory={},
        evidence={
            "product_source": "GET /services/server/info: content._product_type",
            "version_source": "GET /services/server/info: content._version",
            **(
                {
                    "principal_matches_supplied_username": principal == username,
                    "anonymous_context_denied": anonymous_context_denied,
                }
                if credential_kind == "basic"
                else {}
            ),
        },
    )
    observe_anonymous_access(result, anonymous_metadata, source="GET /services/server/info")
    observe_anonymous_access(
        result,
        anonymous_context,
        source="GET /services/authentication/current-context",
        operational_read=anonymous_context is not None and _context_username(_decode(anonymous_context)) is not None,
    )

    # Splunk documents GET /services/data/indexes as listing recognized
    # indexes and documents count/f as page-size and field filters. Request
    # exactly one name field, consume only paging.total, and discard the entry.
    # This avoids configuration fields and never opens events or searches.
    try:
        indexes = pool.request_once(
            "GET",
            _indexes_url(base),
            headers=headers,
            response_size_cap=_MAX_BODY,
        )
    except (OSError, http.client.HTTPException, ValueError, TypeError):
        indexes = None
    if credential_kind == "anonymous":
        observe_anonymous_access(result, indexes, source="GET /services/data/indexes")
    if indexes is not None and clean_auth_response(indexes) and indexes.status in (401, 403):
        result["sources"]["indexes"] = "denied"
    elif (
        indexes is not None
        and indexes.status == 200
        and not indexes.error
        and not indexes.truncated
        and not indexes.redirected
    ):
        try:
            index_payload = json.loads(indexes.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, TypeError):
            index_payload = None
        total = _index_total(index_payload)
        if total is not None:
            result["sources"]["indexes"] = "allowed"
            result["inventory"]["visible_index_count"] = total
            if credential_kind == "anonymous":
                observe_anonymous_access(result, indexes, source="GET /services/data/indexes", operational_read=True)
    if (discover or show_inventory) and auth_status != "rejected":
        collector = new_collector("splunk", base, result, discover_time)
        offset = 0
        complete = False
        observed_count = 0
        names: list[str] = []
        records = SpoolingRecords() if show_inventory else None
        seen = _DiskUniqueNames()
        try:
            while not complete:
                path = _index_page_path(offset)

                def validate_index_page(value: Any, current_offset: int = offset) -> bool:
                    if not _index_discovery_page(value, offset=current_offset):
                        return False
                    names = [entry.get("name") for entry in value.get("entry", ())]
                    return seen.add_page(names)

                page = read_source(
                    collector,
                    pool,
                    base,
                    path,
                    source_class="indexes",
                    headers=headers,
                    timeout=float(getattr(pool, "timeout", 10.0)),
                    required_fields=("entry", "paging"),
                    scan=discover,
                    validate=validate_index_page,
                )
                if page is None:
                    break
                entries = page.get("entry", ())
                names = [entry.get("name") for entry in entries]
                observed_count += len(names)
                if records is not None:
                    try:
                        for name in names:
                            records.append({"id": name, "name": name, "type": "index"})
                    except OSError:
                        collector.partial("indexes", "storage_failure")
                        break
                if len(names) < page["paging"]["perPage"]:
                    complete = True
                    break
                offset += len(names)
        finally:
            seen.close()
        if complete:
            result["sources"]["indexes"] = "allowed"
            result["inventory"]["visible_index_count"] = observed_count
        else:
            _mark_source_incomplete(collector, "splunk.indexes")
        if records is not None:
            result.setdefault("objects", {})["indexes"] = records
            result["object_inventory"] = {
                "status": "complete" if complete else "partial",
                "sources": {
                    "indexes": {
                        "status": "complete" if complete else "partial",
                        "observed_count": len(records),
                    }
                },
            }
        if not complete and result["sources"]["indexes"] != "allowed":
            manifest = getattr(collector, "source_manifest", None)
            source_row: dict[str, Any] = (
                next(
                    (row for row in manifest.result() if row.get("id") == "splunk.indexes"),
                    {},
                )
                if manifest is not None
                else {}
            )
            result["sources"]["indexes"] = (
                "denied" if source_row.get("denied", 0) and not source_row.get("read", 0) else "unknown"
            )
        if discover:
            finish_discovery(result, collector)
    return result
