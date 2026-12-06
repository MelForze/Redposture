"""Bounded, read-only metadata adapter for the NetBox REST API."""

from __future__ import annotations

import html
import re
import sqlite3
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlencode, urlsplit

from ..clients.http_session import HttpSessionPool
from ..discovery_spool import SpoolingRecords
from ..inventory_discovery import new_collector, read_source, record_unread_source
from ..wazuh_dashboard import _cookies as _validated_cookies
from .common import clean_auth_response, observe_anonymous_access, permission, read_document, version_text

_API_VERSION = re.compile(r"[0-9]{1,5}\.[0-9]{1,5}\Z")
_RELEASE = re.compile(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(?:[-+][A-Za-z0-9.-]{1,40})?\Z")
_ROOT_KEYS = {"dcim", "ipam", "status"}
_NETWORK_ERRORS = (OSError, TimeoutError, RuntimeError)


def _status_identity(response: Any) -> tuple[str, str] | None:
    """Independent StatusView proof when the API root is hidden or denied.

    Public release metadata proves the product, never operational access or a
    supplied credential. Keep this fallback stricter than normal enrichment.
    """
    if not clean_auth_response(response) or response.status != 200:
        return None
    doc = read_document(response)
    version = doc.get("netbox-version")
    if not isinstance(version, str) or not _RELEASE.fullmatch(version):
        return None
    if not all(isinstance(doc.get(key), str) and doc[key] for key in ("django-version", "python-version", "hostname")):
        return None
    if any(version_text(doc[key]) is None for key in ("django-version", "python-version")):
        return None
    if not all(isinstance(doc.get(key), dict) for key in ("installed_apps", "plugins")):
        return None
    workers = doc.get("rq-workers-running")
    if type(workers) is not int or workers < 0:
        return None
    api_version = ".".join(version.split(".")[:2])
    advertised = next((v for k, v in response.headers.items() if k.lower() == "api-version"), None)
    if advertised is not None and advertised != api_version:
        return None
    return version, api_version


class _SeenIds:
    """Temporary disk-backed ID set for detecting repeated API pages."""

    def __init__(self) -> None:
        self._db = sqlite3.connect("")
        self._db.execute("CREATE TABLE ids (value TEXT PRIMARY KEY) WITHOUT ROWID")

    def add(self, value: int) -> bool:
        try:
            self._db.execute("INSERT INTO ids VALUES (?)", (str(value),))
        except sqlite3.IntegrityError:
            return False
        return True

    def close(self) -> None:
        self._db.close()


def _mark_collection_incomplete(collector: Any, source_class: str, source: str, reason: str) -> None:
    collector.partial(source, reason)
    manifest = getattr(collector, "source_manifest", None)
    if manifest is not None:
        manifest.finish(collector.module + "." + source_class, complete=False)


def _set_cookies(
    response: Any, request_url: str, *, also_for: tuple[str, ...] = ()
) -> tuple[dict[str, str], list[tuple[str, str, set[str]]]]:
    raw = next((value for key, value in response.headers.items() if key.lower() == "set-cookie"), "")
    reusable = set(_validated_cookies(response, request_url, also_for=also_for))
    values: dict[str, str] = {}
    metadata: list[tuple[str, str, set[str]]] = []
    for line in str(raw).splitlines():
        parts = [part.strip() for part in line.split(";")]
        pair = parts[0] if parts else ""
        name, sep, value = pair.partition("=")
        if not sep or not name:
            continue
        name = name.strip()
        value = value.strip()
        if pair not in reusable:
            continue
        attributes = {part.partition("=")[0].strip().lower() for part in parts[1:]}
        if "max-age" in attributes and any(part.lower().replace(" ", "") == "max-age=0" for part in parts[1:]):
            values.pop(name, None)
            continue
        values[name] = value
        metadata.append((name, value, attributes))
    return values, metadata


def _csrf_value(document: str) -> str | None:
    for tag in re.findall(r"<input\b[^>]*>", document, flags=re.I):
        attributes = dict(
            (key.lower(), html.unescape(value))
            for key, _quote, value in re.findall(r"([\w-]+)\s*=\s*([\"'])(.*?)\2", tag, flags=re.I)
        )
        if attributes.get("name") == "csrfmiddlewaretoken" and attributes.get("value"):
            return attributes["value"]
    return None


def _session_login(
    pool: HttpSessionPool, base: str, username: str, password: str
) -> tuple[dict[str, str] | None, str, bool]:
    """Use NetBox's CSRF-protected web session and verify its current user."""
    login_url = base.rstrip("/") + "/login/"
    try:
        form = pool.request_once("GET", login_url, headers={"Accept": "text/html"}, response_size_cap=262144)
    except _NETWORK_ERRORS:
        return None, "unknown", False
    if form.status != 200 or not clean_auth_response(form):
        return None, "unknown", False
    csrf = _csrf_value(form.text)
    form_cookies, _cookie_meta = _set_cookies(form, login_url, also_for=(login_url,))
    csrf_cookie = form_cookies.get("csrftoken")
    if not csrf or not csrf_cookie:
        return None, "unknown", False
    origin = urlsplit(base)
    origin_value = f"{origin.scheme}://{origin.netloc}"
    body = urlencode(
        {"username": username, "password": password, "csrfmiddlewaretoken": csrf, "next": base.rstrip("/") + "/api/"}
    ).encode()
    headers = {
        "Accept": "text/html",
        "Content-Type": "application/x-www-form-urlencoded",
        "Cookie": "csrftoken=" + csrf_cookie,
        "Origin": origin_value,
        "Referer": login_url,
        "X-CSRFToken": csrf,
    }
    try:
        login = pool.request_once("POST", login_url, headers=headers, body=body, response_size_cap=262144)
    except _NETWORK_ERRORS:
        return None, "unknown", False
    if not clean_auth_response(login):
        return None, "unknown", False
    api_base = base.rstrip("/") + "/api/"
    reusable_urls = (
        api_base,
        api_base + "authentication-check/",
        api_base + "status/",
        api_base + "dcim/devices/",
        api_base + "ipam/prefixes/",
        api_base + "virtualization/virtual-machines/",
        base.rstrip("/") + "/logout/",
    )
    updated, metadata = _set_cookies(login, login_url, also_for=reusable_urls)
    if "sessionid" in updated:
        session_names = ["sessionid"]
    else:
        session_names = [name for name, _value, attrs in metadata if "httponly" in attrs and name != "csrftoken"][:1]
    session_names = list(dict.fromkeys(name for name in session_names if name in updated))
    session_created = login.status in (302, 303) and bool(session_names)
    if not session_created:
        rejected = login.status == 401 or (
            login.status == 200 and "Please enter a correct username and password" in login.text
        )
        return None, "rejected" if rejected else "unknown", False

    session_cookie = "; ".join(f"{name}={updated[name]}" for name in session_names)
    session_headers = {"Cookie": session_cookie}
    try:
        identity = pool.request_once(
            "GET",
            base.rstrip("/") + "/api/authentication-check/",
            headers={"Accept": "application/json", **session_headers},
            response_size_cap=65536,
        )
    except _NETWORK_ERRORS:
        return session_headers, "unknown", True
    user = read_document(identity)
    valid = (
        clean_auth_response(identity)
        and identity.status == 200
        and type(user.get("id")) is int
        and user.get("username") == username
    )
    return session_headers, "accepted" if valid else "unknown", True


def _logout_session(pool: HttpSessionPool, base: str, headers: dict[str, str]) -> str:
    try:
        response = pool.request_once("GET", base.rstrip("/") + "/logout/", headers=headers, response_size_cap=65536)
    except _NETWORK_ERRORS:
        return "unconfirmed"
    return "requested" if clean_auth_response(response) and response.status in (200, 302, 303) else "unconfirmed"


def _discover_collection(
    collector: Any,
    pool: HttpSessionPool,
    base: str,
    path: str,
    source: str,
    headers: dict[str, str],
    expected_total: int | None,
    *,
    objects: SpoolingRecords | None = None,
    object_kind: str,
    scan: bool,
) -> None:
    page_size = 100
    offset = 0
    total: int | None = None
    source_class = f"netbox_{source}"
    collector.declare_sources(source_class)
    seen = _SeenIds()
    try:
        while True:
            if not collector.allowed():
                _mark_collection_incomplete(collector, source_class, source, "discover_time")
                return
            separator = "&" if "?" in path else "?"
            document = read_source(
                collector,
                pool,
                base,
                f"{path}{separator}limit={page_size}&offset={offset}",
                source_class=source_class,
                headers=headers,
                timeout=float(collector.ctx.args.discover_time),
                required_fields=("count", "next", "previous", "results"),
                scan=False,
            )
            if not isinstance(document, Mapping):
                _mark_collection_incomplete(collector, source_class, source, "page_unavailable")
                return
            current_total, rows = document.get("count"), document.get("results")
            if (
                type(current_total) is not int
                or current_total < 0
                or (total is not None and current_total != total)
                or (offset == 0 and expected_total is not None and current_total != expected_total)
                or not isinstance(rows, Sequence)
                or isinstance(rows, (str, bytes))
                or len(rows) > page_size
                or len(rows) > max(0, current_total - offset)
                or any(
                    not isinstance(item, Mapping) or type(item.get("id")) is not int or item["id"] <= 0 for item in rows
                )
            ):
                _mark_collection_incomplete(collector, source_class, source, "invalid_pagination_schema")
                return
            total = current_total
            next_page, previous_page = document.get("next"), document.get("previous")
            first_page = offset == 0
            expected_next = offset + len(rows) < total
            if (
                (total == 0 and rows)
                or (total > 0 and not rows)
                or (first_page and previous_page is not None)
                or (not first_page and (not isinstance(previous_page, str) or not previous_page))
                or (expected_next and (not isinstance(next_page, str) or not next_page))
                or (not expected_next and next_page is not None)
            ):
                _mark_collection_incomplete(collector, source_class, source, "invalid_pagination_links")
                return
            if total == 0:
                collector.mark_accessible_source()
                return
            try:
                unique = all(seen.add(item["id"]) for item in rows)
            except sqlite3.Error:
                _mark_collection_incomplete(collector, source_class, source, "storage_failure")
                return
            if not unique:
                _mark_collection_incomplete(collector, source_class, source, "repeated_page_objects")
                return
            if objects is not None:
                for item in rows:
                    safe: dict[str, Any] = {"id": item["id"], "type": object_kind}
                    for field in ("name", "display", "prefix"):
                        value = item.get(field)
                        if isinstance(value, str):
                            safe[field] = value
                    objects.append(safe)
            if scan:
                collector.add(source, rows, charge=False)
            if not expected_next:
                return
            offset += len(rows)
    finally:
        seen.close()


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
) -> dict[str, Any]:
    """Keep the API major/minor separate from the installed release."""
    root_url = base.rstrip("/") + "/api/"
    bare = {"Accept": "application/json"}
    headers = dict(bare)
    if token:
        scheme = "Bearer" if token.startswith("nbt_") and "." in token else "Token"
        headers["Authorization"] = f"{scheme} {token}"
    result: dict[str, Any] = {
        "product": None,
        "status": "unverified",
        "product_version": None,
        "auth": {"status": "unknown"},
        "auth_required": None,
        "inventory": {},
        "sources": {"netbox_api": "unknown"},
    }
    session_headers: dict[str, str] | None = None
    session_created = False
    try:
        anonymous = pool.request_once("GET", root_url, headers=bare, response_size_cap=65536)
        root_denied = clean_auth_response(anonymous) and permission(anonymous, False) == "denied"
        if token and root_denied:
            root = pool.request_once("GET", root_url, headers=headers, response_size_cap=65536)
        else:
            root = anonymous
        doc = read_document(root)
        api_version = next((v for k, v in root.headers.items() if k.lower() == "api-version"), None)
        confirmed = (
            clean_auth_response(root)
            and isinstance(api_version, str)
            and _API_VERSION.fullmatch(api_version) is not None
            and all(isinstance(doc.get(key), str) for key in _ROOT_KEYS)
        )

        pair_supplied = username is not None and bool(username) and password is not None
        if token is None and username is not None and username and password is not None and root_denied:
            session_headers, login_auth, session_created = _session_login(pool, base.rstrip("/"), username, password)
            if login_auth == "accepted":
                result["auth"]["status"] = "accepted"
            elif login_auth == "rejected":
                result["auth"]["status"] = "rejected"
        elif confirmed and token is None and username is not None and username and password is not None:
            session_headers, login_auth, session_created = _session_login(pool, base.rstrip("/"), username, password)
            if login_auth == "accepted":
                result["auth"]["status"] = "accepted"
            elif login_auth == "rejected":
                result["auth"]["status"] = "rejected"

        if session_headers is not None and result["auth"]["status"] == "accepted":
            root = pool.request_once("GET", root_url, headers={**bare, **session_headers}, response_size_cap=65536)
            doc = read_document(root)
            api_version = next((v for k, v in root.headers.items() if k.lower() == "api-version"), None)
            confirmed = (
                clean_auth_response(root)
                and isinstance(api_version, str)
                and _API_VERSION.fullmatch(api_version) is not None
                and all(isinstance(doc.get(key), str) for key in _ROOT_KEYS)
            )

        status_identity = None
        status = None
        if (
            not confirmed
            and token is None
            and username is None
            and password is None
            and clean_auth_response(anonymous)
            and anonymous.status in (401, 403, 404)
        ):
            status = pool.request_once("GET", root_url + "status/", headers=bare, response_size_cap=65536)
            status_identity = _status_identity(status)
            if status_identity is not None:
                _release, api_version = status_identity
                confirmed = True

        if not confirmed or api_version is None:
            result["sources"]["netbox_api"] = permission(root, False)
            return result
        result.update(product="netbox", status="identified", inventory={"api_version": api_version})
        observe_anonymous_access(result, anonymous, source="GET /api/")
        result["sources"]["netbox_api"] = permission(root, status_identity is None)
        if token and root_denied and root.status == 200:
            result["auth"]["status"] = "accepted"
        elif not token and not pair_supplied and username is None and password is None:
            result["auth"]["status"] = "anonymous"

        accepted = result["auth"]["status"] == "accepted"
        read_headers = (
            {**bare, **session_headers}
            if accepted and session_headers is not None
            else headers
            if accepted and token
            else bare
        )
        if status is None:
            status = pool.request_once("GET", root_url + "status/", headers=read_headers, response_size_cap=65536)
        version = version_text(read_document(status).get("netbox-version"))
        valid_version = bool(version and _RELEASE.fullmatch(version) and version.startswith(api_version + "."))
        result["sources"]["netbox_status"] = permission(status, valid_version)
        if read_headers == bare:
            observe_anonymous_access(result, status, source="GET /api/status/")
        if valid_version:
            result["product_version"] = version
            result["version_source"] = "status.netbox-version"

        inventory_sources = (
            ("dcim/devices/", "netbox_devices", "visible_device_count", True),
            ("ipam/prefixes/", "netbox_prefixes", "visible_prefix_count", False),
            ("virtualization/virtual-machines/", "netbox_virtual_machines", "visible_virtual_machine_count", False),
        )
        count_totals: dict[str, int | None] = {}
        for path, source, output_key, may_verify_token in inventory_sources:
            count_url = root_url + path + "?limit=1&fields=id"
            currently_accepted = result["auth"]["status"] == "accepted"
            if currently_accepted:
                response = pool.request_once("GET", count_url, headers=read_headers, response_size_cap=65536)
                denied = False
            else:
                response = pool.request_once("GET", count_url, headers=bare, response_size_cap=65536)
                observe_anonymous_access(result, response, source="GET /api/" + path)
                denied = clean_auth_response(response) and permission(response, False) == "denied"
                # The device source is the one bounded opportunity to verify an explicitly
                # supplied token. Later sources only reuse it after that proof succeeds.
                if token and denied and may_verify_token:
                    response = pool.request_once("GET", count_url, headers=headers, response_size_cap=65536)

            source_doc = read_document(response)
            total, rows = source_doc.get("count"), source_doc.get("results")
            valid = (
                clean_auth_response(response)
                and type(total) is int
                and total >= 0
                and isinstance(rows, list)
                and len(rows) == min(1, total)
            )
            if valid and rows:
                row = rows[0]
                row_id = row.get("id") if isinstance(row, dict) else None
                valid = type(row_id) is int and row_id > 0
            result["sources"][source] = permission(response, valid)
            if not currently_accepted and not (token and denied and may_verify_token):
                observe_anonymous_access(result, response, source="GET /api/" + path, operational_read=valid)
            count_totals[source] = total if valid else None
            if valid:
                result["inventory"][output_key] = total
                if token and denied:
                    result["auth"]["status"] = "accepted"
                    read_headers = headers

        if discover or show_inventory:
            collector = new_collector("netbox", base, result, discover_time)
            if show_inventory:
                result["objects"] = {}
            for path, source, _count_key, _may_verify_token in inventory_sources:
                # Secret-bearing config context, custom fields and comments are
                # omitted by the inventory projection. Discovery must receive
                # the complete DTO; the rendered inventory remains short below.
                fields = "id,name,display" if source != "netbox_prefixes" else "id,prefix,display"
                collection_path = "/api/" + path + (f"?fields={fields}" if not discover else "")
                if result["sources"].get(source) != "allowed" or count_totals[source] is None:
                    record_unread_source(collector, f"netbox_{source}", result["sources"].get(source, "unknown"))
                    continue
                object_rows = SpoolingRecords() if show_inventory else None
                if object_rows is not None:
                    result["objects"][source] = object_rows
                _discover_collection(
                    collector,
                    pool,
                    base.rstrip("/"),
                    collection_path,
                    source,
                    read_headers,
                    count_totals[source],
                    objects=object_rows,
                    object_kind={
                        "netbox_devices": "device",
                        "netbox_prefixes": "prefix",
                        "netbox_virtual_machines": "virtual_machine",
                    }[source],
                    scan=discover,
                )
            summary = collector.result()
            if discover:
                result["content_discovery"] = summary
            if show_inventory:
                result["object_inventory"] = {
                    key: summary[key] for key in ("status", "sources", "partial_reasons") if key in summary
                }
        return result
    except _NETWORK_ERRORS:
        return result
    finally:
        if session_created and session_headers is not None:
            result["auth"]["session_cleanup"] = _logout_session(pool, base.rstrip("/"), session_headers)
