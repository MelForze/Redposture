"""Bounded, read-only VMware API collection, separate from local export review.

Protocol references: Broadcom vSphere ServiceInstance/SessionManager/PropertyCollector,
NSX ReadNodeVersion/GetCurrentUserInfo, SDDC GetSddcManagers, and VCF Operations
GetCurrentVersionOfServer/AcquireToken/GetCurrentUser/ReleaseToken API references.
Only session creation and logout change remote session state. No UI crawling is used.
"""

from __future__ import annotations

import argparse
import base64
import json
import math
import os
import re
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator, Mapping, MutableMapping, Sequence
from dataclasses import asdict
from http.cookies import CookieError, SimpleCookie
from itertools import batched
from pathlib import Path
from typing import Any, TextIO
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit
from xml.sax.saxutils import escape

from .clients.http_api import HttpClientConfig, HttpResponse, infer_http_base_path
from .clients.http_session import HttpSessionPool
from .console import Console
from .cve import DetectedProduct, enumerate_record, load_catalog, render_finding_lines
from .data_discovery import inspect_record
from .discovery_mapping import DiskObjectStore
from .discovery_options import UNLIMITED_DISCOVER_BYTES
from .discovery_rendering import normalize_discovery_type
from .discovery_spool import SpoolingValues
from .discovery_values import iter_json_chunks
from .inventory_output import render_marker, render_target_prefix
from .network_proxy import parse_proxy_config
from .rendering import sanitize_report_payload
from .scheduler import BoundedScheduler
from .stage_runtime import AuditCredentialRun, merge_audit_credential_runs, sort_default_audit_credential_runs
from .targeting import TargetParsePolicy, parse_scan_target_specs
from .vmware_advisories import assess_vmware_advisories
from .vmware_endpoints import ADAPTERS, detect_endpoint, parse_page
from .vmware_inventory import InventoryRow, _about_info_row, _saved_inventory_row, _unique_object
from .vmware_reader import read_json_document, small_identity
from .vmware_runtime import CURRENT_RUN, VmwareRun
from .vmware_xml import first as xml_first
from .vmware_xml import read_soap_document

_SOAP = "http://schemas.xmlsoap.org/soap/envelope/"
_VIM = "urn:vim25"
_XSI = "http://www.w3.org/2001/XMLSchema-instance"
_CAP = 4 * 1024 * 1024
_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){1,7}(?:[-+][A-Za-z0-9.-]+)?\Z")
_SERVER_PRODUCTS = frozenset({"vmware.esxi", "vmware.esx", "vmware.esxio", "vmware.vcenter_server"})
# Weak candidates, not a claim that VMware installs a factory default password.
_VSPHERE_DEFAULT_CREDENTIALS = (
    ("root", ""),
    ("root", "root"),
    ("root", "admin"),
    ("root", "password"),
    ("root", "changeme"),
    ("root", "12345678"),
    ("root", "vmware"),
    ("root", "vmware123"),
    ("root", "VMware1!"),
    ("root", "VMware123!"),
    ("root", "Passw0rd!"),
    ("administrator@vsphere.local", "admin"),
    ("administrator@vsphere.local", "password"),
    ("administrator@vsphere.local", "changeme"),
    ("administrator@vsphere.local", "vmware"),
    ("administrator@vsphere.local", "VMware1!"),
    ("administrator@vsphere.local", "VMware123!"),
    ("administrator@vsphere.local", "Passw0rd!"),
)
_PRODUCTS = {
    "vsphere": ("/sdk", "vsphere-about"),
    "nsx": ("/api/v1/node/version", "nsx-node-version"),
    "sddc-manager": ("/v1/sddc-managers", "sddc-manager"),
    "vcf-operations": ("/suite-api/api/versions/current", "vcf-ops-version"),
}
_CONFIG_SOURCES = {
    "nsx": (
        "/api/v1/node",
        "/api/v1/cluster",
        "/api/v1/aaa/roles",
        "/api/v1/aaa/role-bindings",
        "/policy/api/v1/infra",
    ),
    "sddc-manager": (
        "/v1/domains",
        "/v1/hosts",
        "/v1/vcenters",
        "/v1/nsxt-clusters",
        "/v1/users",
        "/v1/roles",
        "/v1/backups/configuration",
    ),
    "vcf-operations": ("/suite-api/api/resources", "/suite-api/api/adapters", "/suite-api/api/auth/roles"),
}


class _ApiCatalog(MutableMapping[str, Any]):
    """Keep response and continuation cardinality on disk as catalogs grow."""

    def __init__(self, store: DiskObjectStore | None = None) -> None:
        self._store = store if store is not None else DiskObjectStore()
        self._values = self._store.mapping()

    def __getitem__(self, key: str) -> Any:
        return self._values[key]

    def __setitem__(self, key: str, value: Any) -> None:
        self._values[key] = value

    def __delitem__(self, key: str) -> None:
        raise TypeError("API evidence cannot be removed")

    def __iter__(self) -> Iterator[str]:
        yield from self._values

    def __len__(self) -> int:
        return len(self._values)


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and 0 < len(value) <= 512 and value.isprintable() else None


def _soap(method: str, content: str) -> bytes:
    return (
        f'<soap:Envelope xmlns:soap="{_SOAP}" xmlns:xsi="{_XSI}">'
        f'<soap:Body><{method} xmlns="{_VIM}">{content}</{method}></soap:Body></soap:Envelope>'
    ).encode()


def _xml(response: HttpResponse, method: str) -> ET.Element | None:
    if response.error or response.truncated or response.status != 200:
        return None
    # Reject DTDs/entities before the standard parser can expand them.
    if b"\x00" in response.body or b"<!DOCTYPE" in response.body.upper() or b"<!ENTITY" in response.body.upper():
        return None
    try:
        root = ET.fromstring(response.body)
    except ET.ParseError:
        return None
    if root.tag != f"{{{_SOAP}}}Envelope":
        return None
    bodies = root.findall(f"{{{_SOAP}}}Body")
    if len(bodies) != 1:
        return None
    body = bodies[0]
    if len(body) != 1 or body[0].tag != f"{{{_VIM}}}{method}Response":
        return None
    if (
        method in {"RetrieveServiceContent", "Login", "RetrievePropertiesEx", "ContinueRetrievePropertiesEx"}
        and len(body[0].findall(f"{{{_VIM}}}returnval")) != 1
    ):
        return None
    return body[0]


def _soap_fault_type(response: HttpResponse) -> str | None:
    if response.error or response.truncated or b"\x00" in response.body or b"<!" in response.body:
        return None
    try:
        root = ET.fromstring(response.body)
    except ET.ParseError:
        return None
    if root.tag != f"{{{_SOAP}}}Envelope":
        return None
    bodies = root.findall(f"{{{_SOAP}}}Body")
    if len(bodies) != 1 or len(bodies[0]) != 1 or bodies[0][0].tag != f"{{{_SOAP}}}Fault":
        return None
    details = [node for node in bodies[0][0] if node.tag in {"detail", f"{{{_SOAP}}}detail"}]
    if len(details) != 1 or len(details[0]) != 1 or not details[0][0].tag.startswith(f"{{{_VIM}}}"):
        return None
    return details[0][0].tag.removeprefix(f"{{{_VIM}}}")


def _invalid_login(response: HttpResponse) -> bool:
    return _soap_fault_type(response) == "InvalidLoginFault"


def _fields(element: ET.Element) -> dict[str, str]:
    values: dict[str, str] = {}
    for child in element:
        if child.tag.startswith(f"{{{_VIM}}}"):
            name = child.tag.removeprefix(f"{{{_VIM}}}")
            if name in values:
                return {}
            values[name] = child.text or ""
    return values


def _json(response: HttpResponse) -> dict[str, Any] | None:
    if response.error or response.truncated or response.status != 200:
        return None
    try:
        value = json.loads(response.text, object_pairs_hook=_unique_object)
    except (ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


class _Client:
    def __init__(self, base: str, config: HttpClientConfig) -> None:
        self.base = base
        self.config = config
        self.pool = HttpSessionPool(
            timeout=config.timeout,
            insecure=config.insecure,
            ca_file=config.ca_file,
            proxy=parse_proxy_config(config.proxy)[0] if isinstance(config.proxy, str) else config.proxy,
            retries=config.retries,
        )
        self.probes = SpoolingValues()
        self.deadline: float | None = None
        self.retained_sources = _ApiCatalog()
        self.source_errors: dict[str, str] = {}
        self.sources: list[dict[str, Any]] = []
        self.cancelled = False
        self.auth_required: bool | None = None

    def request(
        self,
        path: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        session_change: bool = False,
        cleanup: bool = False,
    ) -> HttpResponse:
        if self.cancelled and not cleanup:
            return HttpResponse(status=0, body=b"", headers={}, error="cancelled")
        if self.deadline is not None and time.monotonic() >= self.deadline and not session_change:
            return HttpResponse(status=0, body=b"", headers={}, error="time_budget")
        url = self.base + path
        if cleanup and self.cancelled:
            pool = HttpSessionPool(
                timeout=min(5.0, self.config.timeout),
                insecure=self.config.insecure,
                ca_file=self.config.ca_file,
                proxy=parse_proxy_config(self.config.proxy)[0]
                if isinstance(self.config.proxy, str)
                else self.config.proxy,
            )
            try:
                response = pool.request_once(method, url, headers=headers, body=body, response_size_cap=_CAP)
            finally:
                pool.close()
        elif session_change:
            response = self.pool.request_once(
                method,
                url,
                headers=headers,
                body=body,
                timeout=self.config.timeout,
                response_size_cap=_CAP,
            )
        else:
            response = self.pool.request(
                method,
                url,
                headers=headers,
                body=body,
                timeout=self.config.timeout,
                response_size_cap=_CAP,
                replay_safe=True,
                allow_cross_origin_redirects=False,
                preserve_authorization_on_cross_origin=False,
            )
        probe: dict[str, Any] = {"endpoint": path, "method": method, "status": response.status}
        if response.error:
            # Transport diagnostics can contain server-controlled redirects; never echo them.
            probe["error"] = "transport_error"
        if response.truncated:
            probe["error"] = "response_size_limit"
        if 300 <= response.status < 400:
            probe["error"] = "redirect_not_accepted"
        self.probes.append(probe)
        return response

    def soap(
        self,
        method: str,
        content: str,
        *,
        cookie: str | None = None,
        session_change: bool = False,
    ) -> HttpResponse:
        headers = {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": '"urn:vim25/6.0"'}
        if cookie:
            headers["Cookie"] = cookie
        return self.request(
            "/sdk",
            method="POST",
            headers=headers,
            body=_soap(method, content),
            session_change=session_change,
            cleanup=method == "Logout",
        )


def _read_json(client: _Client, path: str, *, headers: dict[str, str] | None = None) -> tuple[HttpResponse, Any]:
    response = client.request(path, headers=headers)
    value = _json(response)
    if response.truncated and getattr(client, "deadline", None) is not None:
        read = read_json_document(
            client.pool, client.base + path, headers=headers, timeout=client.config.timeout, deadline=client.deadline
        )
        client.probes.append(
            {
                "endpoint": path,
                "method": "GET",
                "status": read.response.status,
                "streamed": True,
                "complete": read.complete,
                **({"error": read.error} if read.error else {}),
            }
        )
        if read.value is not None:
            client.retained_sources[path] = read.value
        if not read.complete:
            client.source_errors[path] = read.error or "incomplete_api_response"
            return read.response, None
        return read.response, read.value
    return response, value


def _probe(
    client: _Client, product: str, headers: dict[str, str] | None = None
) -> tuple[list[InventoryRow], dict[str, Any], ET.Element | None]:
    endpoint, input_format = _PRODUCTS[product]
    service = None
    if product == "vsphere":
        response = client.soap("RetrieveServiceContent", '<_this type="ServiceInstance">ServiceInstance</_this>')
        envelope = _xml(response, "RetrieveServiceContent")
        service = None if envelope is None else envelope.find(f"{{{_VIM}}}returnval")
        about = None if service is None else service.find(f"{{{_VIM}}}about")
        value = None if about is None else _fields(about)
    else:
        _response, value = _read_json(client, endpoint, headers={"Accept": "application/json", **(headers or {})})
    if value is None:
        return [], {}, service
    candidates = value.get("elements") if product == "sddc-manager" else [value]
    if not isinstance(candidates, list) or not candidates:
        return [], {}, service
    rows: list[InventoryRow] = []
    try:
        for candidate in candidates:
            if not isinstance(candidate, Mapping):
                return [], {}, service
            identity = (
                small_identity(
                    candidate,
                    (
                        "node_version",
                        "product_version",
                        "id",
                        "fqdn",
                        "ipAddress",
                        "version",
                        "build",
                        "releaseName",
                        "major",
                        "minor",
                        "minorMinor",
                        "patch",
                        "buildNumber",
                    ),
                )
                if product != "vsphere"
                else candidate
            )
            row = _saved_inventory_row(identity, input_format, client.base)
            if not row.version or not _VERSION.fullmatch(row.version):
                return [], {}, service
            if product == "nsx" and not _VERSION.fullmatch(candidate["node_version"]):
                return [], {}, service
            # A version object at this exact endpoint must also identify the operations product.
            if product == "vcf-operations" and not re.search(
                r"(?:VCF|Aria|vRealize)\s+Operations",
                candidate["releaseName"],
                re.I,
            ):
                return [], {}, service
            if product == "sddc-manager" and len(candidates) > 1:
                row = InventoryRow(
                    client.base + "#" + str(candidate.get("id") or len(rows)), row.product, row.version, row.build
                )
            rows.append(row)
    except (ValueError, TypeError, KeyError):
        return [], {}, service
    return rows, {endpoint: value}, service


def _auth_status(response: HttpResponse) -> dict[str, Any]:
    if not response.error and response.status == 401:
        return {"status": "rejected", "reason": "credentials_rejected"}
    if not response.error and response.status == 403:
        return {"status": "unknown", "reason": "access_denied_identity_unverified"}
    return {"status": "unknown", "reason": "identity_not_verified"}


def _public_identity(product: str, value: Any) -> bool:
    if not isinstance(value, Mapping):
        return False
    if product == "nsx":
        return bool(_text(value.get("user_name")))
    if product == "vcf-operations":
        return bool(_text(value.get("username")) and _text(value.get("id")))
    return isinstance(value.get("elements"), list) and all(isinstance(item, Mapping) for item in value["elements"])


def _anonymous_context(client: _Client, product: str, metadata: MutableMapping[str, Any]) -> dict[str, Any]:
    path = {
        "nsx": "/api/v1/aaa/user-info",
        "vcf-operations": "/suite-api/api/auth/currentuser",
        "sddc-manager": "/v1/users",
    }[product]
    response, info = _read_json(client, path, headers={"Accept": "application/json"})
    if _public_identity(product, info):
        client.auth_required = False
        metadata[path] = info
        return {"status": "anonymous", "auth_required": False}
    if response.status == 401 and not response.error:
        client.auth_required = True
    return {"status": "not_requested"}


def _nsx_auth(
    client: _Client,
    username: str,
    password: str,
    metadata: MutableMapping[str, Any],
    on_authenticated: Callable[[dict[str, str]], None] | None = None,
) -> dict[str, Any]:
    path = "/api/v1/aaa/user-info"
    anonymous, anonymous_info = _read_json(client, path, headers={"Accept": "application/json"})
    if _public_identity("nsx", anonymous_info):
        client.auth_required = False
        metadata[path] = anonymous_info
        if on_authenticated is not None:
            on_authenticated({})
        return {
            "status": "anonymous",
            "auth_required": False,
            "reason": "identity_endpoint_public_credentials_not_attributed",
        }
    # A publicly returned generic page cannot establish a protected identity boundary.
    if anonymous.error or anonymous.status not in {401, 403}:
        return {"status": "unknown", "reason": "identity_endpoint_not_protected"}
    if anonymous.status == 401:
        client.auth_required = True
    authorization = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    response, info = _read_json(
        client, path, headers={"Accept": "application/json", "Authorization": "Basic " + authorization}
    )
    if (
        info
        and _text(info.get("user_name"))
        and info["user_name"].casefold() == username.casefold()
        and (isinstance(info.get("roles"), list) or isinstance(info.get("roles_for_paths"), list))
    ):
        metadata[path] = info
        if on_authenticated is not None:
            on_authenticated({"Authorization": "Basic " + authorization})
        return {"status": "accepted", "auth_required": True, "identity": info["user_name"]}
    return _auth_status(response)


def _session_cookie(response: HttpResponse) -> str | None:
    # Shared HTTP transport joins separate Set-Cookie fields using newlines.
    raw = next((v for k, v in response.headers.items() if k.lower() == "set-cookie"), "")
    sessions = []
    for line in raw.splitlines():
        parsed: SimpleCookie = SimpleCookie()
        try:
            parsed.load(line)
        except CookieError:
            continue
        cookie = parsed.get("vmware_soap_session")
        if cookie is not None and cookie.value:
            sessions.append(cookie.OutputString(attrs=[]))
    return sessions[0] if len(sessions) == 1 else None


def _vsphere_hosts(
    client: _Client,
    service: ET.Element,
    cookie: str | None,
    metadata: MutableMapping[str, Any],
    *,
    probe_only: bool = False,
) -> dict[str, Any]:
    collector = service.find(f"{{{_VIM}}}propertyCollector")
    root = service.find(f"{{{_VIM}}}rootFolder")
    if collector is None or root is None or not _text(collector.text) or not _text(root.text):
        return {"status": "unavailable", "reason": "inventory_references_unavailable"}
    reference = f'<_this type="PropertyCollector">{escape(collector.text or "")}</_this>'
    traversal = (
        '<selectSet xsi:type="TraversalSpec"><name>folders</name><type>Folder</type><path>childEntity</path>'
        "<skip>false</skip><selectSet><name>folders</name></selectSet>"
        '<selectSet xsi:type="TraversalSpec"><name>hostFolder</name><type>Datacenter</type><path>hostFolder</path>'
        "<skip>false</skip><selectSet><name>folders</name></selectSet></selectSet>"
        '<selectSet xsi:type="TraversalSpec"><name>computeHosts</name><type>ComputeResource</type>'
        "<path>host</path><skip>false</skip></selectSet></selectSet>"
    )
    content = (
        reference + "<specSet><propSet><type>HostSystem</type><pathSet>name</pathSet>"
        "<pathSet>summary.config.product</pathSet></propSet>"
        f'<objectSet><obj type="Folder">{escape(root.text or "")}</obj><skip>true</skip>'
        + traversal
        + f"</objectSet></specSet><options><maxObjects>{1 if probe_only else 100}</maxObjects></options>"
    )
    hosts = SpoolingValues()
    unusable = SpoolingValues()
    seen_hosts = _ApiCatalog(getattr(metadata, "_store", None))
    issues: dict[str, int] = {}

    def note(reason: str, obj: ET.Element) -> None:
        issues[reason] = issues.get(reason, 0) + 1
        unusable.append({"reason": reason, "xml": ET.tostring(obj, encoding="unicode")})

    def finish(status: str, reason: str | None = None) -> dict[str, Any]:
        metadata["/sdk/HostSystem/summary.config.product"] = hosts
        if unusable:
            metadata["/sdk/HostSystem/unusable_objects"] = unusable
        if issues:
            status, reason = "partial", reason or "host_properties_incomplete"
        return {
            "status": status,
            "hosts": hosts,
            "scope": "authentication_probe" if probe_only else "visible_hosts",
            **({"reason": reason} if reason else {}),
            **({"issues": issues} if issues else {}),
        }

    seen_tokens = _ApiCatalog(seen_hosts._store)
    method = "RetrievePropertiesEx"
    while True:
        response = client.soap(method, content, cookie=cookie)
        document = _xml(response, method)
        result = None if document is None else document.find(f"{{{_VIM}}}returnval")
        if result is None:
            failed = finish("partial", "host_properties_unavailable")
            if _soap_fault_type(response) == "NotAuthenticatedFault":
                failed["auth_required"] = True
            return failed
        for obj in result.findall(f"{{{_VIM}}}objects"):
            ref = obj.find(f"{{{_VIM}}}obj")
            if ref is None or ref.get("type") != "HostSystem" or ref.text is None or not _text(ref.text):
                note("invalid_object_reference", obj)
                continue
            if ref.text in seen_hosts:
                note("duplicate_object_reference", obj)
                continue
            seen_hosts[ref.text] = True
            if obj.findall(f"{{{_VIM}}}missingSet"):
                note("missing_properties", obj)
            properties: dict[str, Any] = {}
            for prop in obj.findall(f"{{{_VIM}}}propSet"):
                name = prop.findtext(f"{{{_VIM}}}name")
                val = prop.find(f"{{{_VIM}}}val")
                if name in properties:
                    note("duplicate_property", obj)
                    continue
                if val is not None and name == "summary.config.product":
                    properties[name] = _fields(val)
                    if not properties[name]:
                        note("invalid_product_properties", obj)
                elif name == "name" and val is not None:
                    properties[name] = val.text
            hosts.append({"id": ref.text, **properties})
        token = result.findtext(f"{{{_VIM}}}token")
        if probe_only:
            if token:
                client.soap(
                    "CancelRetrievePropertiesEx",
                    reference + f"<token>{escape(token)}</token>",
                    cookie=_session_cookie(response) or cookie,
                )
            return finish("complete")
        if not token:
            return finish("complete")
        if token in seen_tokens:
            return finish("partial", "repeated_cursor")
        seen_tokens[token] = True
        method = "ContinueRetrievePropertiesEx"
        content = reference + f"<token>{escape(token)}</token>"


def _same_vsphere_principal(requested: str, actual: str) -> bool:
    if requested == actual:
        return True

    def qualified(value: str) -> tuple[str, str] | None:
        if value.count("\\") == 1 and "@" not in value:
            domain, account = value.split("\\")
        elif value.count("@") == 1 and "\\" not in value:
            account, domain = value.split("@")
        else:
            return None
        return (domain.casefold(), account.casefold()) if domain and account else None

    expected = qualified(requested)
    return expected is not None and expected == qualified(actual)


def _vsphere_auth(
    client: _Client,
    service: ET.Element | None,
    username: str,
    password: str,
    metadata: MutableMapping[str, Any],
    *,
    collect_inventory: bool = True,
    collect_capabilities: bool = True,
) -> dict[str, Any]:
    if service is None:
        return {"status": "unsupported", "reason": "service_content_unavailable"}
    manager = service.find(f"{{{_VIM}}}sessionManager")
    collector = service.find(f"{{{_VIM}}}propertyCollector")
    if manager is None or manager.get("type") != "SessionManager" or not _text(manager.text):
        return {"status": "unsupported", "reason": "session_manager_unavailable"}
    reference = f'<_this type="SessionManager">{escape(manager.text or "")}</_this>'
    response = client.soap(
        "Login",
        reference + f"<userName>{escape(username)}</userName><password>{escape(password)}</password>",
        session_change=True,
    )
    cookie = _session_cookie(response)
    outcome: dict[str, Any] = {"status": "unknown", "reason": "identity_not_verified"}
    try:
        envelope = _xml(response, "Login")
        session = None if envelope is None else envelope.find(f"{{{_VIM}}}returnval")
        if session is None:
            # Only the typed SOAP InvalidLogin fault establishes rejection.
            if _invalid_login(response):
                outcome.update(status="rejected", reason="credentials_rejected")
            return outcome
        login = _fields(session)
        if not cookie or not _text(login.get("userName")) or not _text(login.get("key")):
            outcome["reason"] = "invalid_login_session"
            return outcome
        if not _same_vsphere_principal(username, login["userName"]):
            outcome["reason"] = "session_principal_mismatch"
            return outcome
        if collector is None or collector.get("type") != "PropertyCollector" or not _text(collector.text):
            outcome["reason"] = "identity_collector_unavailable"
            return outcome
        content = (
            f'<_this type="PropertyCollector">{escape(collector.text or "")}</_this>'
            "<specSet><propSet><type>SessionManager</type><pathSet>currentSession</pathSet></propSet>"
            f'<objectSet><obj type="SessionManager">{escape(manager.text or "")}</obj></objectSet></specSet>'
            "<options><maxObjects>1</maxObjects></options>"
        )
        identity_response = client.soap("RetrievePropertiesEx", content, cookie=cookie)
        identity_xml = _xml(identity_response, "RetrievePropertiesEx")
        if identity_xml is not None:
            for prop in identity_xml.findall(f".//{{{_VIM}}}propSet"):
                value = prop.find(f"{{{_VIM}}}val")
                if prop.findtext(f"{{{_VIM}}}name") != "currentSession" or value is None:
                    continue
                identity = _fields(value)
                if identity.get("key") == login["key"] and identity.get("userName") == login["userName"]:
                    outcome.update(status="accepted", identity=identity["userName"])
                    outcome.pop("reason", None)
                    hosts = _vsphere_hosts(client, service, cookie, metadata) if collect_inventory else None
                    if hosts is not None:
                        outcome["host_inventory"] = hosts
                    if collect_inventory and getattr(client, "deadline", None) is not None:
                        _vsphere_sources(client, service, cookie, metadata)
                    if collect_capabilities and hosts is not None:
                        outcome["capabilities"] = _vsphere_capabilities(
                            client, service, cookie, identity["userName"], hosts
                        )
                    return outcome
        return outcome
    finally:
        if cookie:
            try:
                logout = client.soap("Logout", reference, cookie=cookie, session_change=True)
                outcome["session_cleanup"] = {"attempted": True, "ok": _xml(logout, "Logout") is not None}
            except OSError:
                outcome["session_cleanup"] = {"attempted": True, "ok": False}


def _server_credential_runs(args: argparse.Namespace) -> tuple[AuditCredentialRun, ...]:
    supplied = (
        (AuditCredentialRun(username=args.username, password=args.password, source="provided"),)
        if args.username is not None
        else ()
    )
    defaults = (
        sort_default_audit_credential_runs(
            AuditCredentialRun(username=user, password=password, source="default")
            for user, password in _VSPHERE_DEFAULT_CREDENTIALS
        )
        if getattr(args, "defcreds", False)
        else ()
    )
    return merge_audit_credential_runs(supplied, defaults)


def _server_auth(
    client: _Client, service: ET.Element | None, args: argparse.Namespace, result: dict[str, Any]
) -> dict[str, Any]:
    attempts: list[dict[str, Any]] = []
    result["credential_attempts"] = attempts
    owner = CURRENT_RUN.get()
    for candidate in _server_credential_runs(args):
        if client.cancelled:
            break
        # Session cookies and connection state belong to exactly one pair.
        pair_client = _Client(client.base, client.config)
        if owner is not None:
            owner.register(pair_client)
        try:
            outcome = _vsphere_auth(
                pair_client,
                service,
                candidate.username or "",
                candidate.password or "",
                result["vmware_metadata"],
                collect_inventory=bool(args.enum_cve),
                collect_capabilities=False,
            )
            attempts.append(
                {"username": candidate.username, "password": candidate.password, "source": candidate.source, **outcome}
            )
            if outcome["status"] == "accepted" and args.enum_cve:
                _server_add_hosts(result, outcome.get("host_inventory", {}))
        finally:
            client.probes.extend(pair_client.probes)
            pair_client.pool.close()
            if owner is not None:
                owner.finish(pair_client)
    accepted = next((attempt for attempt in attempts if attempt["status"] == "accepted"), None)
    if accepted is not None:
        return {key: value for key, value in accepted.items() if key not in {"username", "password", "source"}}
    if attempts and all(attempt["status"] == "rejected" for attempt in attempts):
        return {"status": "rejected", "reason": "all_checked_pairs_rejected"}
    return {"status": "unknown", "reason": "credential_verification_incomplete"}


def _server_add_hosts(result: dict[str, Any], inventory: Mapping[str, Any]) -> None:
    if result.get("product") != "vmware.vcenter_server":
        return
    seen = {(row["asset"], row["product"], row["version"], row["build"]) for row in result["inventory"]}
    for host in inventory.get("hosts", []):
        info = host.get("summary.config.product")
        if not isinstance(info, dict):
            continue
        try:
            row = _about_info_row(info, result["target"] + "#" + host["id"], host_only=True)
        except (ValueError, KeyError, TypeError):
            continue
        key = (row.asset, row.product, row.version, row.build)
        if row.product in _SERVER_PRODUCTS and key not in seen:
            result["inventory"].append(asdict(row))
            seen.add(key)


def _vsphere_sources(client: _Client, service: ET.Element, cookie: str, metadata: MutableMapping[str, Any]) -> None:
    """Read visible VM/host configuration through the session PropertyCollector.

    No guest commands or reconfiguration are performed. Missing properties and
    retrieval faults remain explicit; permission-filtered inventory is scoped
    to visible objects, rather than claiming visibility of hidden objects.
    """
    collector = service.findtext(f"{{{_VIM}}}propertyCollector")
    root = service.findtext(f"{{{_VIM}}}rootFolder")
    if not _text(collector) or not _text(root):
        client.source_errors["/sdk/properties"] = "inventory_references_unavailable"
        return
    reference = f'<_this type="PropertyCollector">{escape(collector or "")}</_this>'
    traversal = (
        '<selectSet xsi:type="TraversalSpec"><name>folders</name><type>Folder</type><path>childEntity</path>'
        "<skip>false</skip><selectSet><name>folders</name></selectSet>"
        '<selectSet xsi:type="TraversalSpec"><name>dcHosts</name><type>Datacenter</type><path>hostFolder</path>'
        "<skip>false</skip><selectSet><name>folders</name></selectSet></selectSet>"
        '<selectSet xsi:type="TraversalSpec"><name>dcVMs</name><type>Datacenter</type><path>vmFolder</path>'
        "<skip>false</skip><selectSet><name>folders</name></selectSet></selectSet>"
        '<selectSet xsi:type="TraversalSpec"><name>hosts</name><type>ComputeResource</type><path>host</path>'
        "<skip>false</skip></selectSet></selectSet>"
    )
    fields = {
        "VirtualMachine": ("name", "config.annotation", "config.extraConfig", "config.vAppConfig"),
        "HostSystem": ("name", "config.option", "config.network", "config.service"),
    }
    specs = "".join(
        "<propSet><type>" + kind + "</type>" + "".join(f"<pathSet>{path}</pathSet>" for path in paths) + "</propSet>"
        for kind, paths in fields.items()
    )
    content = (
        reference + "<specSet>" + specs + f'<objectSet><obj type="Folder">{escape(root or "")}</obj>'
        "<skip>true</skip>" + traversal + "</objectSet></specSet><options><maxObjects>100</maxObjects></options>"
    )
    receipt: dict[str, Any] = {
        "endpoint": "/sdk/properties",
        "requested": True,
        "read": 0,
        "denied": False,
        "unsupported": False,
        "complete": False,
        "scope": "visible_vm_host_properties",
        "properties": fields,
    }
    client.sources.append(receipt)
    method, seen = "RetrievePropertiesEx", _ApiCatalog(getattr(metadata, "_store", None))
    while not client.cancelled:
        read = read_soap_document(
            client.pool,
            client.base + "/sdk",
            method=method,
            body=_soap(method, content),
            headers={"Content-Type": "text/xml; charset=utf-8", "SOAPAction": '"urn:vim25/6.0"', "Cookie": cookie},
            timeout=client.config.timeout,
            deadline=client.deadline,
        )
        client.probes.append(
            {
                "endpoint": "/sdk",
                "method": method,
                "status": read.response.status,
                "streamed": True,
                "complete": read.complete,
                **({"error": read.error} if read.error else {}),
            }
        )
        page = "/sdk/properties/page/" + str(receipt["read"])
        if read.value is not None:
            metadata[page] = read.value
        if not read.complete:
            receipt["error"] = read.error
            break
        receipt["read"] += 1
        objects = read.value.get("objects", ()) if isinstance(read.value, Mapping) else ()
        if any(isinstance(obj, Mapping) and obj.get("missingSet") for obj in objects):
            receipt["missing_properties"] = True
        token = xml_first(read.value, "token")
        if not token:
            receipt["complete"] = not receipt.get("missing_properties", False)
            if not receipt["complete"]:
                receipt["error"] = "properties_unavailable"
            return
        if not _text(token) or token in seen:
            receipt["error"] = "invalid_or_repeated_cursor"
            break
        seen[token] = True
        method, content = "ContinueRetrievePropertiesEx", reference + f"<token>{escape(token)}</token>"
    if client.cancelled:
        receipt["error"] = "cancelled"


def _vsphere_capabilities(
    client: _Client, service: ET.Element, cookie: str, username: str, hosts: dict[str, Any]
) -> dict[str, Any]:
    manager = service.find(f"{{{_VIM}}}authorizationManager")
    about = service.find(f"{{{_VIM}}}about")
    if (
        manager is None
        or not _text(manager.text)
        or about is None
        or about.findtext(f"{{{_VIM}}}apiType") != "VirtualCenter"
    ):
        return {"status": "unavailable", "reason": "privilege_query_not_available"}
    privileges = ("System.View", "System.Read", "Host.Config.Settings", "VirtualMachine.Interact.PowerOn")
    rows = SpoolingValues()
    expected = len(hosts.get("hosts", [])) * len(privileges)
    uncertain = False
    for batch in batched(hosts.get("hosts", []), 64):
        if getattr(client, "cancelled", False):
            break
        entities = {host["id"] for host in batch}
        content = f'<_this type="AuthorizationManager">{escape(manager.text or "")}</_this>'
        content += "".join(f'<entities type="HostSystem">{escape(entity)}</entities>' for entity in sorted(entities))
        content += f"<userName>{escape(username)}</userName>" + "".join(
            f"<privId>{escape(privilege)}</privId>" for privilege in privileges
        )
        response = client.soap("HasUserPrivilegeOnEntities", content, cookie=cookie)
        document = _xml(response, "HasUserPrivilegeOnEntities")
        observations: dict[tuple[str, str], set[bool]] = {}
        if document is not None:
            for result in document.findall(f"{{{_VIM}}}returnval"):
                entity = result.find(f"{{{_VIM}}}entity")
                if entity is None or entity.get("type") != "HostSystem" or entity.text not in entities:
                    continue
                for availability in result.findall(f"{{{_VIM}}}privAvailability"):
                    privilege = availability.findtext(f"{{{_VIM}}}privId")
                    granted = availability.findtext(f"{{{_VIM}}}isGranted")
                    if entity.text is not None and privilege in privileges and granted in {"true", "false"}:
                        observations.setdefault((entity.text, privilege), set()).add(granted == "true")
        for (entity_name, privilege), values in sorted(observations.items()):
            uncertain |= len(values) != 1
            rows.append(
                {
                    "entity": entity_name,
                    "privilege": privilege,
                    "granted": next(iter(values)) if len(values) == 1 else None,
                }
            )
    if not expected:
        return {"status": "unavailable", "reason": "no_visible_hosts"}
    return {
        "status": "complete" if len(rows) == expected and not uncertain else "partial",
        "source": "HasUserPrivilegeOnEntities",
        "scope": "visible_host_entities_only",
        "identity": username,
        "observations": rows,
        "unreported": expected - len(rows),
    }


def _ops_auth(
    client: _Client,
    username: str,
    password: str,
    metadata: MutableMapping[str, Any],
    on_authenticated: Callable[[dict[str, str]], None] | None = None,
) -> dict[str, Any]:
    prefix = "/suite-api/api"
    baseline, public = _read_json(client, prefix + "/auth/currentuser", headers={"Accept": "application/json"})
    if _public_identity("vcf-operations", public):
        client.auth_required = False
        metadata[prefix + "/auth/currentuser"] = public
        if on_authenticated is not None:
            on_authenticated({})
        return {"status": "anonymous", "auth_required": False, "reason": "public_identity_credentials_not_attributed"}
    if baseline.error or baseline.status not in {401, 403}:
        return {"status": "unknown", "reason": "identity_endpoint_not_protected"}
    if baseline.status == 401:
        client.auth_required = True
    response = client.request(
        prefix + "/auth/token/acquire",
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        body=json.dumps({"username": username, "password": password}).encode(),
        session_change=True,
    )
    token_info = _json(response)
    token = None if token_info is None else token_info.get("token")
    if not isinstance(token, str) or not token or not token.isprintable():
        token = None
    if token is None:
        return _auth_status(response)
    headers = {"Accept": "application/json", "Authorization": "vRealizeOpsToken " + token}
    try:
        identity_response = client.request(prefix + "/auth/currentuser", headers=headers)
        identity = _json(identity_response)
        if (
            identity
            and _text(identity.get("username"))
            and identity["username"].casefold() == username.casefold()
            and _text(identity.get("id"))
        ):
            metadata[prefix + "/auth/currentuser"] = identity
            if on_authenticated is not None:
                on_authenticated(headers)
            return {"status": "accepted", "auth_required": True, "identity": identity["username"]}
        return _auth_status(identity_response)
    finally:
        client.request(
            prefix + "/auth/token/release", method="POST", headers=headers, session_change=True, cleanup=True
        )


def _sddc_auth(
    client: _Client,
    username: str,
    password: str,
    metadata: MutableMapping[str, Any],
    on_authenticated: Callable[[dict[str, str]], None] | None = None,
) -> dict[str, Any]:
    baseline, public = _read_json(client, "/v1/users", headers={"Accept": "application/json"})
    if _public_identity("sddc-manager", public):
        client.auth_required = False
        metadata["/v1/users"] = public
        if on_authenticated is not None:
            on_authenticated({})
        return {"status": "anonymous", "auth_required": False, "reason": "public_identity_credentials_not_attributed"}
    if baseline.error or baseline.status not in {401, 403}:
        return {"status": "unknown", "reason": "identity_endpoint_not_protected"}
    if baseline.status == 401:
        client.auth_required = True
    response = client.request(
        "/v1/tokens",
        method="POST",
        headers={"Content-Type": "application/json"},
        body=json.dumps({"username": username, "password": password}).encode(),
        session_change=True,
    )
    try:
        tokens = (
            json.loads(response.text, object_pairs_hook=_unique_object)
            if response.status in {200, 201} and not response.error and not response.truncated
            else {}
        )
    except (ValueError, RecursionError):
        tokens = {}
    if not isinstance(tokens, Mapping):
        return _auth_status(response)
    access = tokens.get("accessToken")
    refresh = tokens.get("refreshToken")
    refresh_id = refresh.get("id") if isinstance(refresh, Mapping) else refresh
    if not isinstance(access, str) or not access.isprintable() or not access:
        return _auth_status(response)
    headers = {"Authorization": "Bearer " + access, "Accept": "application/json"}
    try:
        try:
            encoded = access.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
        except (ValueError, IndexError):
            claims = {}
        # Claims identify the issued token; a protected API must also accept it.
        if not isinstance(claims, Mapping) or str(claims.get("sub", "")).casefold() != username.casefold():
            return {"status": "unknown", "reason": "token_principal_unverified"}
        identity_response, users = _read_json(client, "/v1/users", headers=headers)
        if not isinstance(users, Mapping) or not isinstance(users.get("elements"), list):
            return _auth_status(identity_response)
        metadata["/v1/users"] = users
        if on_authenticated is not None:
            on_authenticated(headers)
        return {
            "status": "accepted",
            "auth_required": True,
            "identity": username,
            "reported_scopes": claims.get("scope", []),
        }
    finally:
        if isinstance(refresh_id, str) and refresh_id:
            client.request(
                "/v1/tokens/refresh-token",
                method="DELETE",
                headers={**headers, "Content-Type": "application/json"},
                body=json.dumps(refresh_id).encode(),
                session_change=True,
                cleanup=True,
            )


def _collect_sources(
    client: _Client, product: str, headers: dict[str, str], metadata: MutableMapping[str, Any]
) -> None:
    for path in _CONFIG_SOURCES.get(product, ()):
        page_path = path
        seen_pages = _ApiCatalog(getattr(metadata, "_store", None))
        receipt: dict[str, Any] = {
            "endpoint": path,
            "requested": True,
            "read": 0,
            "denied": False,
            "unsupported": False,
            "complete": False,
        }
        client.sources.append(receipt)
        while page_path not in seen_pages:
            seen_pages[page_path] = True
            response, value = _read_json(client, page_path, headers={"Accept": "application/json", **headers})
            if value is None:
                receipt.update(
                    denied=response.status in {401, 403},
                    unsupported=response.status in {404, 405},
                    error=client.source_errors.get(page_path) or f"http_status_{response.status}",
                )
                break
            metadata[page_path] = value
            receipt["read"] += 1
            if not isinstance(value, Mapping):
                receipt["complete"] = True
                break
            try:
                following = _next_config_page(path, page_path, value, product)
            except ValueError:
                receipt["error"] = "invalid_pagination"
                break
            items = next(
                (
                    value[key]
                    for key in (
                        "results",
                        "elements",
                        "children",
                        "resourceList",
                        "roleList",
                        "adapterInstancesInfoDto",
                    )
                    if isinstance(value.get(key), list)
                ),
                None,
            )
            if items is not None:
                receipt["objects_read"] = receipt.get("objects_read", 0) + len(items)
            total = value.get("result_count")
            if isinstance(value.get("pageMetadata"), Mapping):
                total = value["pageMetadata"].get("totalElements")
            elif isinstance(value.get("pageInfo"), Mapping):
                total = value["pageInfo"].get("totalCount")
            if total is not None:
                if type(total) is not int or total < 0:
                    receipt["error"] = "invalid_inventory_total"
                    break
                if receipt.get("reported_total", total) != total:
                    receipt["inventory_changed"] = True
                receipt["reported_total"] = total
            if following is None:
                receipt["complete"] = True
                if (
                    receipt.get("reported_total") is not None
                    and receipt.get("objects_read", 0) != receipt["reported_total"]
                ):
                    receipt.update(complete=False, error="incomplete_inventory_count")
                if receipt.get("inventory_changed"):
                    receipt.update(complete=False, error="inventory_changed")
                break
            page_path = following
        else:
            receipt["error"] = "repeated_cursor"


def _next_config_page(path: str, current: str, value: Mapping[str, Any], product: str) -> str | None:
    """Accept an explicit terminal page only after validating its metadata."""
    query = dict(parse_qsl(urlsplit(current).query))
    cursor = value.get("cursor")
    if cursor is not None and not isinstance(cursor, str):
        raise ValueError("invalid_cursor")
    if cursor:
        if "pageMetadata" in value or "pageInfo" in value:
            raise ValueError("ambiguous_pagination")
        return path + "?cursor=" + quote(cursor, safe="")
    if "pageMetadata" in value:
        page = value["pageMetadata"]
        if not isinstance(page, Mapping):
            raise ValueError("invalid_page_metadata")
        number, pages = page.get("pageNumber"), page.get("totalPages")
        if (
            type(number) is not int
            or type(pages) is not int
            or number < 0
            or pages < 0
            or number != int(query.get("pageNumber", 0))
            or number >= max(1, pages)
        ):
            raise ValueError("invalid_page_range")
        size, total = page.get("pageSize"), page.get("totalElements")
        if size is not None and (type(size) is not int or size <= 0):
            raise ValueError("invalid_page_size")
        if total is not None and (type(total) is not int or total < 0):
            raise ValueError("invalid_total")
        if (
            size is not None
            and total is not None
            and pages not in {max(1, (total + size - 1) // size), (total + size - 1) // size}
        ):
            raise ValueError("inconsistent_total_pages")
        elements = value.get("elements")
        if isinstance(elements, list):
            if pages == 0 and elements or number + 1 < pages and not elements:
                raise ValueError("empty_or_unexpected_page")
            if size is not None and (
                len(elements) > size or (total is not None and number * size + len(elements) > total)
            ):
                raise ValueError("inconsistent_page_items")
        return path + "?pageNumber=" + str(number + 1) if number + 1 < pages else None
    if product == "vcf-operations" and "pageInfo" in value:
        info = value["pageInfo"]
        if not isinstance(info, Mapping):
            raise ValueError("invalid_page_info")
        number, size, total = info.get("page"), info.get("pageSize"), info.get("totalCount")
        if (
            type(number) is not int
            or type(size) is not int
            or type(total) is not int
            or number < 0
            or size <= 0
            or total < 0
            or number != int(query.get("page", 0))
        ):
            raise ValueError("invalid_page_info_fields")
        if "pageSize" in query and size != int(query["pageSize"]):
            raise ValueError("page_size_changed")
        items = next(
            (
                value[key]
                for key in ("resourceList", "roleList", "adapterInstancesInfoDto")
                if isinstance(value.get(key), list)
            ),
            None,
        )
        if items is not None and (
            len(items) > size or number * size + len(items) > total or ((number + 1) * size < total and not items)
        ):
            raise ValueError("inconsistent_page_items")
        return path + f"?page={number + 1}&pageSize={size}" if (number + 1) * size < total else None
    return None


def _extended_headers(product: str, args: argparse.Namespace) -> dict[str, str]:
    headers = {"Accept": "application/json"}
    token = getattr(args, "api_token", None)
    version = getattr(args, "api_version", None)
    if version and product == "avi":
        headers["X-Avi-Version"] = version
    elif version and product == "cloud-director":
        headers["Accept"] = f"application/json;version={version}"
    if token:
        if product == "avi":
            cookie: SimpleCookie = SimpleCookie()
            cookie["sessionid"] = token
            headers["Cookie"] = cookie["sessionid"].OutputString(attrs=[])
        elif product != "gemfire":
            names = {
                "cloud-director": "x-vcloud-authorization",
                "hcx": "x-hm-authorization",
                "vcf-operations-networks": "Authorization",
                "live-site-recovery": "x-dr-session",
                "vsphere-replication": "x-dr-session",
                "antrea": "Authorization",
            }
            prefix = (
                "NetworkInsight " if product == "vcf-operations-networks" else "Bearer " if product == "antrea" else ""
            )
            headers[names[product]] = prefix + token
    elif args.username is not None and product in {"avi", "gemfire"}:
        headers["Authorization"] = "Basic " + base64.b64encode(f"{args.username}:{args.password}".encode()).decode()
    return headers


def _gemfire_access(client: _Client, args: argparse.Namespace, result: dict[str, Any], headers: dict[str, str]) -> None:
    """A public version report does not verify Basic credentials or data access."""
    path = "/management/v1/members"
    protected_identity = result.get("auth", {}).get("status") == "accepted"
    response, value = _read_json(client, path, headers={"Accept": "application/json"})
    challenged = response.status in {401, 403}
    if challenged and args.username is not None:
        response, value = _read_json(client, path, headers=headers)
    valid = (
        response.status == 200
        and isinstance(value, Mapping)
        and value.get("statusCode") == "OK"
        and isinstance(value.get("result"), Sequence)
        and not isinstance(value["result"], (str, bytes))
        and all(isinstance(item, Mapping) for item in value["result"])
    )
    client.auth_required = True if challenged or protected_identity else False if valid else None
    if valid:
        result["vmware_metadata"][path] = value
        state = (
            "accepted"
            if challenged and args.username is not None
            else "anonymous"
            if args.username is None
            else "unknown"
        )
        reason = "protected_management_read" if challenged else "management_allows_anonymous"
    else:
        state = "rejected" if challenged and args.username is not None and response.status == 401 else "unknown"
        reason = "management_read_unavailable"
    if protected_identity:
        # Authenticated version access already proved these credentials.
        # A different API's ACL denial is not a rejected credential pair.
        state = "unknown" if response.status == 401 else "accepted"
        reason = "authentication_evidence_conflict" if response.status == 401 else "protected_product_identity_read"
    result["auth"] = {"status": state, "reason": reason, "auth_required": client.auth_required}
    client.sources.append(
        {
            "endpoint": path,
            "requested": True,
            "read": int(valid),
            "complete": valid,
            "denied": response.status in {401, 403},
            "unsupported": response.status in {404, 405},
            **({"error": f"management_http_status_{response.status}"} if not valid else {}),
        }
    )


def _collect_extended(client: _Client, args: argparse.Namespace, result: dict[str, Any]) -> None:
    selected = ADAPTERS if args.product == "auto" else (args.product,)
    credential_retried = False
    for product in selected:
        adapter = ADAPTERS[product]
        headers = _extended_headers(product, args)
        responses: dict[str, Any] = {}
        anonymous_denied = False
        for path in adapter.identity_paths:
            identity_headers = {"Accept": "text/xml" if product == "cloud-director" else "application/json"}
            if product == "avi" and "X-Avi-Version" in headers:
                identity_headers["X-Avi-Version"] = headers["X-Avi-Version"]
            response, value = (
                (client.request(path, headers=identity_headers), None)
                if product == "cloud-director"
                else _read_json(client, path, headers=identity_headers)
            )
            anonymous_denied |= response.status in {401, 403}
            if (
                response.status in {401, 403}
                and (args.username is not None or getattr(args, "api_token", None))
                and args.product == product
            ):
                credential_retried = True
                response, value = (
                    (client.request(path, headers=headers), None)
                    if product == "cloud-director"
                    else _read_json(client, path, headers=headers)
                )
            responses[path] = value if value is not None else response
        identity = detect_endpoint(product, responses)
        if identity is None:
            continue
        result.update(
            detected=True,
            product=identity.product,
            auth_required=True if anonymous_denied else None,
            inventory=[identity.to_inventory(client.base)],
            identity={
                "api_versions": identity.api_versions,
                "version_kind": identity.version_kind,
                "product_build": identity.product_build,
            },
            limitations=list(identity.limitations),
        )
        result["vmware_metadata"].update(
            {
                path: (_json(response) or response.text) if isinstance(response, HttpResponse) else response
                for path, response in responses.items()
            }
        )
        credentialed = bool(args.username is not None or getattr(args, "api_token", None))
        if credentialed:
            result["auth"] = {
                "status": "accepted" if anonymous_denied else "unknown",
                "reason": "protected_product_api_read"
                if anonymous_denied
                else "public_identity_credentials_not_attributed",
            }
        if product == "gemfire":
            _gemfire_access(client, args, result, headers)
        if args.discover:
            visited_details = _ApiCatalog(getattr(result["vmware_metadata"], "_store", None))
            for source in adapter.sources:
                receipt: dict[str, Any] = {
                    "endpoint": source.path,
                    "requested": True,
                    "read": 0,
                    "complete": False,
                    "denied": False,
                    "unsupported": False,
                }
                client.sources.append(receipt)
                query: Mapping[str, Any] = (
                    {"limit": source.paging.default_size} if source.paging.kind == "kubernetes" else {}
                )
                seen = _ApiCatalog(visited_details._store)
                while True:
                    path = source.path + ("?" + urlencode(query) if query else "")
                    if path in seen:
                        receipt["error"] = "repeated_cursor"
                        break
                    seen[path] = True
                    response, value = _read_json(client, path, headers=headers)
                    if value is None:
                        receipt.update(
                            denied=response.status in {401, 403},
                            unsupported=response.status in {404, 405},
                            error=f"http_status_{response.status}",
                        )
                        break
                    result["vmware_metadata"][path] = value
                    receipt["read"] += 1
                    try:
                        page = parse_page(source, value, query=query)
                    except ValueError:
                        receipt["error"] = "invalid_pagination"
                        break
                    receipt["objects_read"] = receipt.get("objects_read", 0) + len(page.items)
                    if page.snapshot is not None:
                        if receipt.get("resource_version", page.snapshot) != page.snapshot:
                            receipt["inventory_changed"] = True
                        receipt["resource_version"] = page.snapshot
                    if page.total is not None:
                        if receipt.get("reported_total", page.total) != page.total:
                            receipt["inventory_changed"] = True
                        receipt["reported_total"] = page.total
                    if source.detail_path:
                        identifiers = re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", source.detail_path)
                        receipt.setdefault("details_requested", 0)
                        receipt.setdefault("details_read", 0)
                        receipt.setdefault("details_failed", 0)
                        for item in page.items:
                            if getattr(client, "cancelled", False):
                                receipt.update(cancelled=True, error="cancelled")
                                break
                            values = {key: _text(item.get(key)) for key in identifiers}
                            if not all(
                                isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,511}", value)
                                for value in values.values()
                            ):
                                receipt["details_failed"] += 1
                                continue
                            detail_path = source.detail_path.format_map(
                                {key: quote(str(value), safe="") for key, value in values.items()}
                            )
                            if detail_path in visited_details:
                                continue
                            visited_details[detail_path] = True
                            receipt["details_requested"] += 1
                            detail_response, detail = _read_json(client, detail_path, headers=headers)
                            if isinstance(detail, Mapping):
                                result["vmware_metadata"][detail_path] = detail
                                receipt["details_read"] += 1
                            else:
                                receipt["details_failed"] += 1
                        receipt["details_complete"] = receipt["details_failed"] == 0 and not receipt.get("cancelled")
                    if receipt.get("cancelled"):
                        break
                    if page.next_query is None:
                        receipt["complete"] = page.complete and receipt.get("details_complete", True)
                        if (
                            receipt.get("reported_total") is not None
                            and receipt["objects_read"] != receipt["reported_total"]
                        ):
                            receipt.update(complete=False, error="incomplete_inventory_count")
                        if receipt.get("inventory_changed"):
                            receipt.update(complete=False, error="inventory_changed")
                        if not receipt.get("details_complete", True):
                            receipt["error"] = "detail_sources_incomplete"
                        break
                    query = page.next_query
        return
    if credential_retried:
        result["auth"] = {"status": "unknown", "reason": "product_not_confirmed_after_credential_probe"}


def _collect(base: str, config: HttpClientConfig, args: argparse.Namespace) -> dict[str, Any]:
    started = time.monotonic()
    client = _Client(base, config)
    run = CURRENT_RUN.get()
    if run is not None:
        run.register(client)
    if args.discover:
        client.deadline = started + args.discover_time
    result: dict[str, Any] = {
        "target": base,
        "detected": False,
        "product": None,
        "inventory": [],
        "vmware_metadata": _ApiCatalog(),
        "auth": {"status": "not_requested"},
        "auth_required": None,
        "limitations": ["component_inventory_not_collected", "permissions_not_collected"],
    }
    server_only = bool(getattr(args, "_vmware_server_only", False) or getattr(args, "defcreds", False))
    try:
        products = (
            ("vsphere",)
            if server_only
            else _PRODUCTS
            if args.product == "auto"
            else (args.product,)
            if args.product in _PRODUCTS
            else ()
        )
        for product in products:
            rows, initial_metadata, service = _probe(client, product)
            if server_only and any(row.product not in _SERVER_PRODUCTS for row in rows):
                rows = []
            metadata = _ApiCatalog()
            metadata.update(initial_metadata)
            can_authenticate_protected = (
                args.username is not None
                and args.product == product
                and bool(client.probes)
                and client.probes[-1]["status"] in {401, 403}
                and product in {"nsx", "sddc-manager", "vcf-operations"}
            )
            if not rows and not can_authenticate_protected:
                continue
            if rows:
                result.update(
                    detected=True,
                    product=rows[0].product,
                    inventory=[asdict(row) for row in rows],
                    vmware_metadata=metadata,
                )

            def authenticated(
                headers: dict[str, str], *, selected: str = product, captured: MutableMapping[str, Any] = metadata
            ) -> None:
                if not result["detected"]:
                    confirmed_rows, values, _service = _probe(client, selected, headers)
                    if confirmed_rows:
                        result.update(
                            detected=True,
                            product=confirmed_rows[0].product,
                            inventory=[asdict(row) for row in confirmed_rows],
                        )
                        captured.update(values)
                if args.discover and result["detected"]:
                    _collect_sources(client, selected, headers, captured)

            if product == "vsphere" and service is not None:
                anonymous_inventory = _vsphere_hosts(client, service, None, {}, probe_only=True)
                if anonymous_inventory["status"] == "complete":
                    client.auth_required = False
                elif anonymous_inventory.get("auth_required") is True:
                    client.auth_required = True

            if server_only and _server_credential_runs(args):
                result["auth"] = _server_auth(client, service, args, result)
            elif args.username is not None:
                if product == "vsphere":
                    result["auth"] = _vsphere_auth(client, service, args.username, args.password, metadata)
                elif product == "nsx":
                    result["auth"] = _nsx_auth(client, args.username, args.password, metadata, authenticated)
                elif product == "vcf-operations":
                    result["auth"] = _ops_auth(client, args.username, args.password, metadata, authenticated)
                else:
                    result["auth"] = _sddc_auth(client, args.username, args.password, metadata, authenticated)
            elif args.discover and rows:
                _collect_sources(client, product, {}, metadata)
            if (
                args.username is None
                and not getattr(args, "defcreds", False)
                and product == "vsphere"
                and client.auth_required is False
                and service is not None
            ):
                result["auth"] = {
                    "status": "anonymous",
                    "auth_required": False,
                }
                if not server_only or args.enum_cve:
                    result["auth"]["host_inventory"] = _vsphere_hosts(client, service, None, metadata)
                    if server_only:
                        _server_add_hosts(result, result["auth"]["host_inventory"])
                if args.discover:
                    _vsphere_sources(client, service, "", metadata)
            if args.username is None and product in {"nsx", "vcf-operations", "sddc-manager"}:
                result["auth"] = _anonymous_context(client, product, metadata)
            result["vmware_metadata"] = metadata
            break
        if not server_only and not result["detected"] and args.product not in _PRODUCTS:
            _collect_extended(client, args, result)
        if not result["detected"]:
            result["limitations"].append("no_documented_product_identity")
            if (
                args.username is not None or getattr(args, "api_token", None) or getattr(args, "defcreds", False)
            ) and result["auth"]["status"] == "not_requested":
                result["auth"] = {"status": "unknown", "reason": "product_not_confirmed_credentials_not_sent"}
        result["vmware_metadata"].update(client.retained_sources)
        result["sources"] = client.sources
        result["capabilities"] = [
            {
                "endpoint": source["endpoint"],
                "can_read": True if source["read"] else False if source["denied"] else None,
            }
            for source in client.sources
        ]
        result["auth_required"] = result["auth"].get(
            "auth_required", client.auth_required if client.auth_required is not None else result["auth_required"]
        )
        if server_only:
            attempts = result.get("credential_attempts", [])
            result["provided_credentials_ok"] = any(
                attempt["source"] == "provided" and attempt["status"] == "accepted" for attempt in attempts
            )
            result["default_credentials"] = any(
                attempt["source"] == "default" and attempt["status"] == "accepted" for attempt in attempts
            )
            result["anonymous_access"] = result["auth"]["status"] == "anonymous"
        if getattr(args, "enum_cve", False):
            catalog = load_catalog()
            result["cve"] = enumerate_record(
                "vmware",
                result,
                catalog=catalog,
                confirmed=result["detected"],
                resolver=lambda record: [
                    DetectedProduct(row["product"], row["product"], row["version"]) for row in record["inventory"]
                ],
                credentials_provided=args.username is not None or bool(getattr(args, "defcreds", False)),
            )
            covered = {entry["product"] for entry in catalog.entries}
            vendor = assess_vmware_advisories(result["inventory"])
            result["cve"]["vendor_advisories"] = vendor
            if vendor["assessments"]:
                result["cve"].update(status="assessed", reason="selected_vendor_advisories")
            elif result["detected"] and not any(row["product"] in covered for row in result["inventory"]):
                result["cve"].update(status="unsupported", reason="no_catalog_coverage")
        if getattr(args, "discover", False):
            inspection = {
                **result,
                "provided_credentials_ok": result["auth"]["status"] == "accepted",
                "anonymous_access": result["auth"]["status"] == "anonymous",
            }
            result["discovery"] = inspect_record(
                "vmware",
                inspection,
                max_seconds=args.discover_time,
                max_bytes=UNLIMITED_DISCOVER_BYTES,
                started_at=started,
            )
            result["discovery"]["status"] = (
                "partial" if result["detected"] or result["vmware_metadata"] else "unavailable"
            )
            result["discovery"].setdefault("partial_reasons", []).append("remote_inventory_not_fully_enumerated")
            result["discovery"]["scope"] = "collected_api_metadata_only"
            result["discovery"]["remote_inventory_complete"] = False
            result["discovery"]["partial_reasons"].extend(dict.fromkeys(client.source_errors.values()))
    finally:
        result["probes"] = client.probes
        client.pool.close()
        if run is not None:
            run.finish(client)
    return result


def _write(
    report: dict[str, Any], output_format: str, stream: TextIO, *, color: bool = False, args: Any = None
) -> None:
    if output_format == "json":
        for chunk in iter_json_chunks(report):
            stream.write(chunk)
        stream.write("\n")
        return
    console = Console(no_color=not color)

    def paint(text: str, shade: str) -> str:
        return console._paint(sanitize_report_payload(text), shade, stream)

    def heading(text: str, shade: str) -> str:
        return render_marker(sanitize_report_payload(text), shade, console=console, stream=stream)

    for target in report["targets"]:
        if not target.get("detected"):
            continue
        parsed = urlsplit(target["target"])
        host, port = parsed.hostname or "?", parsed.port or (443 if parsed.scheme == "https" else 80)
        plain_prefix = f"VMWARE\t{host}\t{port}\t "
        prefix = render_target_prefix("VMWARE", host, port, console=console, stream=stream)
        stream.write(prefix + heading("[*] VMware API", "white"))
        required = target.get("auth_required")
        stream.write(
            " "
            + paint(
                f"(auth required:{required if isinstance(required, bool) else 'unknown'})",
                "bright_green" if required is True else "true_red" if required is False else "orange",
            )
        )
        stream.write(" " + paint(f"(product:{target['product'] or 'unknown'})", "orange"))
        root = target["inventory"][0] if target["inventory"] else {}
        stream.write(
            " "
            + paint(f"(version:{root.get('version') or 'unknown'}) (build:{root.get('build') or 'unknown'})", "orange")
            + "\n"
        )
        if root.get("version_kind") == "appliance":
            stream.write(
                prefix
                + heading("[*] Appliance", "white")
                + " "
                + paint(
                    f"(version:{root.get('appliance_version') or 'unknown'}) "
                    f"(build:{root.get('appliance_build') or 'unknown'})",
                    "orange",
                )
                + "\n"
            )
        auth = target["auth"]
        attempts = target.get("credential_attempts")
        if attempts is None:
            attempts = (
                [{"username": args.username, "password": args.password, **auth}]
                if args is not None and args.username is not None
                else []
            )
        for attempt in attempts:
            pair = f"{attempt['username']}:{attempt['password']}"
            attempt_status = attempt["status"]
            if attempt_status in {"accepted", "rejected"}:
                marker, marker_color, pair_color = (
                    ("[+]", "bright_green", "true_red")
                    if attempt_status == "accepted"
                    else ("[-]", "true_red", "white")
                )
                stream.write(prefix + paint(marker, marker_color) + " " + paint(pair, pair_color) + "\n")
            else:
                reason = str(attempt.get("reason") or "identity_not_verified").replace("_", " ")
                stream.write(
                    prefix
                    + paint("[*]", "cyan")
                    + " "
                    + paint(pair, "white")
                    + " "
                    + paint(f"(unverified:{reason})", "orange")
                    + "\n"
                )
        inventory = auth.get("host_inventory")
        if args is not None and getattr(args, "_vmware_server_only", False):
            # Host versions feed --enum-cve; ordinary audit output stays concise.
            inventory = None
        if inventory is not None:
            hosts = inventory.get("hosts", [])
            inventory_status = inventory.get("status", "unknown")
            if inventory_status == "complete":
                host_count, count_color = f"(count:{len(hosts)})", "true_red" if hosts else "bright_green"
            elif hosts:
                host_count, count_color = f"(observed:{len(hosts)})", "true_red"
            else:
                host_count, count_color = "(count:unknown)", "orange"
            stream.write(
                prefix
                + heading("[*] Hosts Enumeration", "white")
                + " "
                + paint(host_count, count_color)
                + " "
                + paint(f"(status:{inventory_status})", "bright_green" if inventory_status == "complete" else "orange")
                + "\n"
            )
            for host_info in hosts:
                info = host_info.get("summary.config.product") or {}
                stream.write(
                    prefix
                    + paint(
                        f"{host_info['id']} {host_info.get('name') or ''} (version:{info.get('version') or 'unknown'}) (build:{info.get('build') or 'unknown'})",
                        "orange",
                    )
                    + "\n"
                )
        for capability in auth.get("capabilities", {}).get("observations", []):
            granted = capability["granted"]
            shade = "true_red" if granted is True else "bright_green" if granted is False else "orange"
            stream.write(
                prefix
                + heading(f"[*] {capability['entity']}", "white")
                + " "
                + paint(f"(privilege:{capability['privilege']})", "orange")
                + " "
                + paint(f"(granted:{granted if isinstance(granted, bool) else 'unknown'})", shade)
                + "\n"
            )
        for capability in target.get("capabilities", []):
            allowed = capability["can_read"]
            stream.write(
                prefix
                + heading(f"[*] {capability['endpoint']}", "white")
                + " "
                + paint(
                    f"(read:{allowed if isinstance(allowed, bool) else 'unknown'})",
                    "true_red" if allowed is True else "bright_green" if allowed is False else "orange",
                )
                + "\n"
            )
        cve = target.get("cve")
        if cve is not None:
            vendor_ids = {
                cve_id
                for assessment in cve.get("vendor_advisories", {}).get("assessments", [])
                for cve_id in assessment.get("cves", [])
            }
            catalog_only = {
                **cve,
                "findings": [finding for finding in cve.get("findings", []) if finding.get("id") not in vendor_ids],
            }
            for line in render_finding_lines({"cve_enumeration": catalog_only}, label="VMWARE", host=host, port=port)[
                1:
            ]:
                body = line.removeprefix(plain_prefix)
                shade = (
                    "true_red" if " confirmed (" in body else "bright_green" if " check negative " in body else "orange"
                )
                stream.write(prefix + heading(body, shade) + "\n")
            for assessment in cve.get("vendor_advisories", {}).get("assessments", []):
                if assessment["status"] == "possible":
                    for cve_id in assessment["cves"]:
                        asset = assessment.get("asset")
                        context = f" (asset:{asset})" if asset and asset != target["target"] else ""
                        stream.write(
                            prefix
                            + heading(
                                f"[!] Possibly {cve_id} (advisory:{assessment['vmsa']}) (version:{assessment.get('version') or 'unknown'}){context}",
                                "orange",
                            )
                            + "\n"
                        )
            stream.write(
                prefix
                + heading("[*] CVE Enumeration", "white")
                + " "
                + paint(
                    f"(status:{cve['status']}) (reason:{str(cve.get('reason') or 'assessed').replace('_', ' ')})",
                    "orange",
                )
                + "\n"
            )
        discovery = target.get("discovery")
        if discovery is not None:
            for finding in discovery.get("findings", []):
                stream.write(prefix + heading("[!] " + normalize_discovery_type(finding.get("type")), "orange"))
                stream.write(paint(" Value=", "orange"))
                for chunk in iter_json_chunks(finding.get("value") if finding.get("value") is not None else ""):
                    stream.write(console._paint(chunk, "orange", stream))
                stream.write(paint(" Place=", "orange"))
                for chunk in iter_json_chunks(
                    finding.get("object_path") if finding.get("object_path") is not None else ""
                ):
                    stream.write(console._paint(chunk, "orange", stream))
                stream.write("\n")
            stream.write(
                prefix
                + heading("[*] Discover Complete", "white")
                + " "
                + paint(
                    f"(status:{discovery['status']})", "bright_green" if discovery["status"] == "complete" else "orange"
                )
                + " "
                + paint(
                    f"(findings:{len(discovery.get('findings', []))})",
                    "true_red" if discovery.get("findings") else "bright_green",
                )
                + "\n"
            )


def run_live_vmware(args: argparse.Namespace, _logger: Any) -> int:
    """Collect API evidence and explicitly requested weak-credential checks."""
    try:
        server_only = bool(getattr(args, "_vmware_server_only", False) or getattr(args, "defcreds", False))
        if server_only and args.product not in {"auto", "vsphere"}:
            raise ValueError("server VMware mode supports only --product vsphere or auto")
        if server_only and args.discover:
            raise ValueError("--discover is not supported for the server VMware command")
        if getattr(args, "defcreds", False) and args.username is not None:
            raise ValueError("--defcreds cannot be combined with supplied credentials")
        if args.product == "gemfire" and getattr(args, "api_token", None):
            raise ValueError("GemFire HTTP APIs use --username/--password; --api-token is not supported")
        if args.product == "antrea" and args.username is not None:
            raise ValueError("Antrea APIs use --api-token; username/password authentication is not supported")
        if (args.username is None) != (args.password is None):
            raise ValueError("--username and --password must be supplied together")
        if args.username is not None and (
            not args.username
            or not args.username.isprintable()
            or ":" in args.username
            or (args.password and not args.password.isprintable())
        ):
            raise ValueError("credentials must be printable text; username must be nonempty and cannot contain ':'")
        if not math.isfinite(args.timeout) or args.timeout <= 0 or args.retries < 0:
            raise ValueError("timeout must be positive and finite; retries must be nonnegative")
        if args.product not in {"auto", *_PRODUCTS, *ADAPTERS}:
            raise ValueError("unsupported VMware product")
        for name in ("api_token", "api_version"):
            value = getattr(args, name, None)
            if value is not None and (not value or not value.isprintable()):
                raise ValueError(f"{name} must be nonempty printable text")
        proxy, proxy_error = parse_proxy_config(getattr(args, "proxy", None))
        if proxy_error:
            raise ValueError("invalid proxy configuration")
        config = HttpClientConfig(
            timeout=args.timeout,
            retries=args.retries,
            insecure=args.insecure,
            ca_file=args.tls_ca,
            proxy=proxy,
            response_size_cap=_CAP,
            allow_cross_origin_redirects=False,
        )
        specs = parse_scan_target_specs(args.targets, policy=TargetParsePolicy())
        if not specs:
            raise ValueError("supply at least one target")
        bases = []
        for spec in specs:
            parsed = urlsplit(spec.raw) if spec.raw and "://" in spec.raw else None
            if parsed and (parsed.username is not None or parsed.password is not None):
                raise ValueError("URL credentials are not supported; use --username and --password")
            if spec.query or spec.fragment or any(ord(char) < 32 or ord(char) == 127 for char in spec.host + spec.path):
                raise ValueError("target cannot contain query strings, fragments or control characters")
            host = f"[{spec.host}]" if ":" in spec.host else spec.host
            authority = host + (f":{spec.explicit_port}" if spec.explicit_port else "")
            identity_paths = tuple(endpoint for endpoint, _fmt in _PRODUCTS.values()) + tuple(
                path for adapter in ADAPTERS.values() for path in adapter.identity_paths
            )
            base_path = infer_http_base_path(spec.path, identity_paths)
            bases.append(urlunsplit((spec.scheme or "https", authority, base_path, "", "")))
        workers = int(getattr(args, "workers", 64))
        if workers <= 0:
            raise ValueError("workers must be positive")
        scheduler: BoundedScheduler[str, dict[str, Any]] = BoundedScheduler(max_workers=min(workers, len(bases)))
        run = VmwareRun()
        context_token = CURRENT_RUN.set(run)

        def collect(base: str) -> dict[str, Any]:
            worker_token = CURRENT_RUN.set(run)
            try:
                return _collect(base, config, args)
            finally:
                CURRENT_RUN.reset(worker_token)

        try:
            targets = scheduler.map_ordered(dict.fromkeys(bases), collect)
        except BaseException:
            run.cancel()
            raise
        finally:
            CURRENT_RUN.reset(context_token)
        report = {"module": "vmware", "mode": "live", "read_only": True, "targets": targets}
        if args.output:
            path = Path(args.output)
            with tempfile.TemporaryDirectory(dir=path.parent, prefix=".redposture-vmware-") as directory:
                prepared = Path(directory) / "report"
                prepared.touch(mode=0o600, exist_ok=False)
                with prepared.open("w", encoding="utf-8", newline="\n") as stream:
                    _write(report, args.output_format, stream, args=args)
                os.link(prepared, path)
        else:
            _write(report, args.output_format, sys.stdout, color=not args.no_color, args=args)
    except (OSError, ValueError) as exc:
        detail = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
        print(f"[error] VMware live: {detail}", file=sys.stderr)
        return 2
    return 0
