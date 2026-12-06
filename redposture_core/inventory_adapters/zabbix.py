"""Bounded, read-only metadata from an explicit Zabbix JSON-RPC endpoint."""

from __future__ import annotations

import json
import re
import sqlite3
import tempfile
from collections.abc import Mapping, Sequence
from typing import Any

from ..clients.http_session import HttpResponse, HttpSessionPool
from ..discovery_spool import SpoolingRecords
from ..discovery_values import DiskBackedText
from ..inventory_discovery import new_collector, read_source
from .common import clean_auth_response, observe_anonymous_access, permission, read_document

_VERSION = re.compile(r"[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(?:[-+][A-Za-z0-9.-]{1,40})?\Z")
_COUNT = re.compile(r"[0-9]{1,18}\Z")
_AUTH_ERROR = re.compile(
    r"not auth(?:orized|enticated)|authentication failed|invalid auth|login name or password is incorrect",
    re.I,
)
_COUNT_METHODS = (
    ("templates", "template.get", "zabbix_template_inventory"),
    ("hostgroups", "hostgroup.get", "zabbix_hostgroup_inventory"),
)
_CATALOGS = (
    ("hosts", "host.get", "zabbix_host_catalog", "hostid", ("hostid", "host", "name", "status")),
    ("templates", "template.get", "zabbix_template_catalog", "templateid", ("templateid", "host", "name")),
    ("hostgroups", "hostgroup.get", "zabbix_hostgroup_catalog", "groupid", ("groupid", "name")),
)


class _DiskUniqueIDs:
    def __init__(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="zabbix-inventory-seen-")
        self._db = sqlite3.connect(f"{self._temporary.name}/ids.sqlite3")
        self._db.execute("CREATE TABLE ids (value TEXT PRIMARY KEY)")

    def add_page(self, values: Any) -> bool:
        try:
            self._db.executemany("INSERT INTO ids(value) VALUES (?)", ((value,) for value in values))
            self._db.commit()
            return True
        except sqlite3.IntegrityError:
            self._db.rollback()
            return False
        except sqlite3.Error:
            self._db.rollback()
            return False

    def close(self) -> None:
        self._db.close()
        self._temporary.cleanup()


def _rpc(
    pool: HttpSessionPool, url: str, method: str, params: Any, request_id: int, token: str | None
) -> tuple[dict[str, Any], int, str, HttpResponse]:
    headers = {"Content-Type": "application/json-rpc"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": request_id}).encode()
    response = pool.request_once("POST", url, headers=headers, body=body, response_size_cap=65536)
    verified = clean_auth_response(response)
    doc = read_document(response) if verified else {}
    response_id = doc.get("id")
    if doc.get("jsonrpc") != "2.0" or type(response_id) is not int or response_id != request_id:
        doc = {}
    if "result" in doc and "error" in doc:
        doc = {}
    return doc, response.status, permission(response, bool(doc)) if verified else "unknown", response


def _count(doc: dict[str, Any]) -> int | None:
    value = doc.get("result")
    if isinstance(value, str) and _COUNT.fullmatch(value):
        return int(value)
    if type(value) is int and 0 <= value < 10**18:
        return value
    return None


def _auth_error(doc: dict[str, Any]) -> bool:
    error = doc.get("error")
    return (
        isinstance(error, dict)
        and error.get("code") == -32602
        and any(
            isinstance(value, str) and _AUTH_ERROR.search(value) for value in (error.get("message"), error.get("data"))
        )
    )


def _session_token(doc: dict[str, Any]) -> str | None:
    value = doc.get("result")
    if (
        isinstance(value, str)
        and 0 < len(value) <= 4096
        and value.isascii()
        and all(0x21 <= ord(character) <= 0x7E for character in value)
    ):
        return value
    return None


def _source_state(document: dict[str, Any], access: str, method: str) -> tuple[int | None, str, bool]:
    count = _count(document)
    if count is not None:
        return count, "allowed", False
    auth_denied = _auth_error(document)
    error = document.get("error")
    method_denied = (
        isinstance(error, dict)
        and error.get("code") == -32500
        and error.get("data") == f'No permissions to call "{method}".'
    )
    if auth_denied or method_denied or access == "denied":
        return None, "denied", auth_denied
    return None, "unknown", False


def _catalog(
    collector: Any,
    pool: HttpSessionPool,
    base: str,
    method: str,
    source: str,
    output: tuple[str, ...],
    id_key: str,
    request_id: int,
    token: str | None,
    expected_count: int | None,
    *,
    discover: bool,
) -> tuple[SpoolingRecords | None, str]:
    params: dict[str, Any] = {"output": list(output)}
    if discover and method in {"host.get", "template.get"}:
        # Macros are the documented user-supplied configuration values most
        # likely to contain credentials. Read only their typed fields.
        params["selectMacros"] = ["macro", "value", "type"]
    headers = {"Content-Type": "application/json-rpc"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = json.dumps({"jsonrpc": "2.0", "method": method, "params": params, "id": request_id}).encode()
    catalog: SpoolingRecords = SpoolingRecords()
    vendor_denial = False
    seen = _DiskUniqueIDs()

    def validate(document: Any) -> bool:
        nonlocal vendor_denial
        if not isinstance(document, Mapping) or document.get("jsonrpc") != "2.0" or document.get("id") != request_id:
            return False
        if "error" in document:
            error = document.get("error")
            vendor_denial = (
                isinstance(error, Mapping)
                and error.get("code") == -32500
                and error.get("data") == f'No permissions to call "{method}".'
            )
            return False
        rows = document.get("result")
        if (
            not isinstance(rows, Sequence)
            or isinstance(rows, (str, bytes))
            or (expected_count is not None and len(rows) != expected_count)
        ):
            return False
        for item in rows:
            if (
                not isinstance(item, Mapping)
                or not isinstance(item.get(id_key), str)
                or not _COUNT.fullmatch(item[id_key])
            ):
                return False
            if not all(isinstance(item.get(key), str) for key in output if key != id_key):
                return False
            macros = item.get("macros", [])
            if discover and method in {"host.get", "template.get"}:
                if not isinstance(macros, list) or any(
                    not isinstance(macro, Mapping)
                    or not isinstance(macro.get("macro"), str)
                    or not isinstance(macro.get("value"), (str, DiskBackedText))
                    or not (
                        type(macro.get("type")) is int or isinstance(macro.get("type"), str) and macro["type"].isdigit()
                    )
                    for macro in macros
                ):
                    return False
        return seen.add_page(item[id_key] for item in rows)

    try:
        document = read_source(
            collector,
            pool,
            base,
            "/api_jsonrpc.php",
            source_class=source,
            headers=headers,
            timeout=float(getattr(pool, "timeout", 10.0)),
            required_fields=("jsonrpc", "id"),
            # Macro values need their vendor macro name as semantic context.
            # The generic JSON scanner sees `macro` and `value` as siblings,
            # so scan the validated typed rows below instead.
            scan=discover and method not in {"host.get", "template.get"},
            method="POST",
            body=body,
            validate=validate,
            source_locator=f"/api_jsonrpc.php#{method}",
        )
    finally:
        seen.close()
    if document is None:
        if vendor_denial:
            collector.partial(source, "access_denied")
            return None, "denied"
        manifest = getattr(collector, "source_manifest", None)
        source_row: dict[str, Any] = (
            next((row for row in manifest.result() if row.get("id") == f"zabbix.{source}"), {})
            if manifest is not None
            else {}
        )
        return None, "denied" if source_row.get("denied", 0) else "unknown"
    rows = document.get("result")
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
        return None, "unknown"
    for item in rows:
        safe = {"id": item[id_key]}
        safe.update({key: item[key] for key in output if key != id_key})
        catalog.append(safe)
        if discover and method in {"host.get", "template.get"}:
            # Only type 0 macros contain ordinary cleartext values. Type 1
            # values are masked by the server, while type 2 values are Vault
            # references; neither is a secret value to recover or report.
            for macro_index, macro in enumerate(item.get("macros", [])):
                macro_type = macro.get("type")
                if macro_type not in (0, "0"):
                    continue
                macro_name = macro["macro"]
                object_path = f"/api_jsonrpc.php#{method}/result/{id_key}={item[id_key]}/macros/{macro_index}/value"
                before = collector.partial_events
                scanned = collector.add(
                    object_path,
                    macro["value"],
                    charge=False,
                    field_name=macro_name,
                    location={
                        "source_kind": "api_response",
                        "locator_kind": "zabbix_jsonrpc_object",
                        "locator": f"/api_jsonrpc.php#{method}",
                        "object": f"{id_key}={item[id_key]}/macros/{macro_index}/value",
                    },
                )
                if (not scanned or collector.partial_events != before) and collector.source_manifest is not None:
                    collector.source_manifest.finish(f"zabbix.{source}", complete=False)
    return catalog, "allowed"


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
    url = base.rstrip("/") + "/api_jsonrpc.php"
    result: dict[str, Any] = {
        "product": None,
        "status": "unverified",
        "product_version": None,
        "auth": {"status": "unknown"},
        "auth_required": None,
        "inventory": {},
        "sources": {
            "zabbix_api": "unknown",
            "zabbix_host_inventory": "unknown",
            "zabbix_template_inventory": "unknown",
            "zabbix_hostgroup_inventory": "unknown",
        },
    }

    version_doc, _, access, _ = _rpc(pool, url, "apiinfo.version", [], 1, None)
    version = version_doc.get("result")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        result["sources"]["zabbix_api"] = "denied" if access == "denied" else "unknown"
        return result

    # Preserve the host.get corroboration and authentication gate. A version
    # string alone does not identify a Zabbix service or validate a token.
    params = {"countOutput": True}
    host_document, _, host_access, anonymous_host = _rpc(pool, url, "host.get", params, 2, None)
    host_count, host_source, host_auth_denied = _source_state(host_document, host_access, "host.get")
    if host_count is None and not host_auth_denied:
        result["sources"]["zabbix_host_inventory"] = host_source
        return result

    result.update(product="zabbix", status="identified", product_version=version)
    observe_anonymous_access(
        result,
        anonymous_host,
        source="POST host.get",
        operational_read=host_count is not None,
        authentication_denied=host_auth_denied,
    )
    result["sources"]["zabbix_api"] = "allowed"
    result["sources"]["zabbix_host_inventory"] = host_source
    if host_count is not None:
        result["inventory"]["hosts"] = host_count

    auth_status = "anonymous" if not token and username is None and password is None else "unknown"
    count_request_start = 4
    session_token: str | None = None
    session_host_verified = False
    try:
        if token and host_auth_denied:
            document, status, access, _ = _rpc(pool, url, "host.get", params, 3, token)
            count, source, _ = _source_state(document, access, "host.get")
            result["sources"]["zabbix_host_inventory"] = source
            if count is not None:
                auth_status = "accepted"
                result["inventory"]["hosts"] = count
            elif access == "denied" and status == 401:
                auth_status = "rejected"
        elif not token and username is not None and password is not None and host_auth_denied:
            login_document, login_status, _, login_response = _rpc(
                pool,
                url,
                "user.login",
                {"username": username, "password": password},
                3,
                None,
            )
            session_token = _session_token(login_document)
            if session_token is None:
                if clean_auth_response(login_response) and (login_status == 401 or _auth_error(login_document)):
                    auth_status = "rejected"
            else:
                # user.login is the vendor's explicit credential-auth method;
                # the token is kept private and is used only for the existing
                # host.get verification gate before any catalog reads.
                auth_status = "accepted"
                document, _, access, _ = _rpc(pool, url, "host.get", params, 4, session_token)
                count, source, _ = _source_state(document, access, "host.get")
                result["sources"]["zabbix_host_inventory"] = source
                count_request_start = 5
                if count is not None:
                    session_host_verified = True
                    result["inventory"]["hosts"] = count
        result["auth"]["status"] = auth_status

        # Additional reads run only after identity is corroborated through
        # host.get. A supplied token/session is reused only after that method
        # proved it accepted.
        count_token = token if token and auth_status == "accepted" else None
        if session_token and session_host_verified:
            count_token = session_token
        for request_id, (inventory_key, method, source) in enumerate(_COUNT_METHODS, start=count_request_start):
            document, _, access, count_response = _rpc(pool, url, method, params, request_id, count_token)
            count, state, _ = _source_state(document, access, method)
            if count_token is None:
                observe_anonymous_access(
                    result,
                    count_response,
                    source="POST " + method,
                    operational_read=count is not None,
                    authentication_denied=bool(document) and state == "denied",
                )
            result["sources"][source] = state
            if count is not None:
                result["inventory"][inventory_key] = count

        if discover or show_inventory:
            collector = new_collector("zabbix", base, result, discover_time)
            counts = {
                "host.get": result["inventory"].get("hosts"),
                "template.get": result["inventory"].get("templates"),
                "hostgroup.get": result["inventory"].get("hostgroups"),
            }
            objects: dict[str, SpoolingRecords] = {}
            for offset, (key, method, source, id_key, output) in enumerate(_CATALOGS, start=1):
                # The catalog calls reuse only a token/session already proved
                # by the original host.get identity gate.
                catalog, catalog_state = _catalog(
                    collector,
                    pool,
                    base,
                    method,
                    source,
                    output,
                    id_key,
                    100 + offset,
                    count_token,
                    counts[method],
                    discover=discover,
                )
                result["sources"][source] = catalog_state
                if catalog is not None and show_inventory:
                    objects[key] = catalog
            if show_inventory:
                result["objects"] = objects
            summary = collector.result()
            if discover:
                result["content_discovery"] = summary
            if show_inventory:
                result["object_inventory"] = {
                    "status": summary["status"],
                    "sources": summary.get("sources", []),
                    "partial_reasons": summary["partial_reasons"],
                }
    finally:
        if session_token:
            try:
                logout_document, _, _, _ = _rpc(pool, url, "user.logout", [], 99, session_token)
            except Exception:
                result["sources"]["session_cleanup"] = "unknown"
            else:
                result["sources"]["session_cleanup"] = "allowed" if logout_document.get("result") is True else "unknown"

    return result
