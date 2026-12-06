"""Read-only metadata inventory for Veeam Backup Enterprise Manager."""

from __future__ import annotations

import base64
import re
import sqlite3
import tempfile
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any

from ..clients.http_session import HttpResponse, HttpSessionPool
from ..discovery_spool import SpoolingRecords
from ..inventory_discovery import new_collector
from .common import clean_auth_response, observe_anonymous_access

_NS = "http://www.veeam.com/ent/v1.0"
_TAG = "{" + _NS + "}"
_ROOT = "/api/"
_INVENTORY = "/api/query?type=backupServer&pageSize=1"
_API_VERSION = "v1_7"
_API_VERSION_NAME = re.compile(r"v[0-9]{1,2}_[0-9]{1,2}\Z")
_MAX_XML_BYTES = 65536
_MAX_PAGE_COUNT = 2**31 - 1
_CATALOG_PAGE_SIZE = 1


class _DiskUniqueUIDs:
    def __init__(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="veeam-em-inventory-seen-")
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


def _origin(base: str) -> str | None:
    try:
        parsed = urllib.parse.urlsplit(base)
        if (
            parsed.scheme.lower() != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            return None
        port = parsed.port or 443
    except ValueError:
        return None
    host = parsed.hostname.lower()
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return f"https://{authority}"


def _same_origin(parsed: urllib.parse.SplitResult, origin: str) -> bool:
    expected = urllib.parse.urlsplit(origin)
    try:
        return (
            parsed.scheme.lower() == expected.scheme.lower()
            and (parsed.hostname or "").lower() == (expected.hostname or "").lower()
            and (parsed.port or 443) == (expected.port or 443)
        )
    except ValueError:
        return False


def _parse_xml(response: HttpResponse, *, expected_status: int = 200) -> ET.Element | None:
    if not clean_auth_response(response) or response.status != expected_status:
        return None
    body = response.body
    if not isinstance(body, bytes) or len(body) > _MAX_XML_BYTES:
        return None
    try:
        text = body.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        return None
    try:
        return ET.fromstring(text)
    except (ET.ParseError, ValueError, RecursionError):
        return None


def _root_is_enterprise_manager(root: ET.Element | None, origin: str) -> bool:
    if root is None or root.tag != _TAG + "EnterpriseManager":
        return False
    versions = root.find(_TAG + "SupportedVersions")
    if versions is None:
        return False
    version_nodes = list(versions)
    if not version_nodes or any(item.tag != _TAG + "SupportedVersion" for item in version_nodes):
        return False
    version_names = [item.get("Name") for item in version_nodes]
    if _API_VERSION not in version_names or any(
        not isinstance(value, str) or not _API_VERSION_NAME.fullmatch(value) for value in version_names
    ):
        return False
    links = root.findall(f"{_TAG}Links/{_TAG}Link")
    session_links = [link for link in links if link.get("Rel") == "Create" and link.get("Type") == "LogonSession"]
    if len(session_links) != 1:
        return False
    href = session_links[0].get("Href")
    if not isinstance(href, str):
        return False
    try:
        resolved = urllib.parse.urlsplit(urllib.parse.urljoin(origin + _ROOT, href))
        query = urllib.parse.parse_qs(resolved.query, strict_parsing=True)
    except (ValueError, UnicodeError):
        return False
    return (
        _same_origin(resolved, origin)
        and resolved.username is None
        and resolved.password is None
        and resolved.path == "/api/sessionMngr/"
        and not resolved.fragment
        and set(query) == {"v"}
        and query.get("v") in (["latest"], [_API_VERSION])
    )


def _count_from_query(root: ET.Element | None) -> int | None:
    if root is None or root.tag != _TAG + "QueryResult":
        return None
    children = list(root)
    refs_nodes = [item for item in children if item.tag == _TAG + "Refs"]
    paging_nodes = [item for item in children if item.tag == _TAG + "PagingInfo"]
    if len(children) != 2 or len(refs_nodes) != 1 or len(paging_nodes) != 1:
        return None
    refs = list(refs_nodes[0])
    if len(refs) > 1 or any(item.tag != _TAG + "Ref" or item.get("Type") != "BackupServerReference" for item in refs):
        return None
    paging = paging_nodes[0]
    try:
        page = int(paging.attrib["PageNum"])
        page_size = int(paging.attrib["PageSize"])
        page_count = int(paging.attrib["PagesCount"])
    except (KeyError, ValueError):
        return None
    if page != 1 or page_size != 1 or not 0 <= page_count <= _MAX_PAGE_COUNT:
        return None
    if page_count == 0 and not refs:
        return 0
    if page_count >= 1 and len(refs) == 1:
        return page_count
    return None


def _read_catalog(
    origin: str,
    pool: HttpSessionPool,
    headers: dict[str, str],
    collector: Any,
    expected_total: int,
    *,
    discover: bool,
) -> tuple[SpoolingRecords | None, bool]:
    source = "veeam_enterprise_manager_backup_server_catalog"
    manifest_source = "veeam_enterprise_manager." + source
    objects: SpoolingRecords = SpoolingRecords()
    pages: int | None = None
    page = 1
    seen = _DiskUniqueUIDs()

    def incomplete(reason: str) -> tuple[SpoolingRecords | None, bool]:
        collector.partial(source, reason)
        manifest = getattr(collector, "source_manifest", None)
        if manifest is not None:
            manifest.declare(manifest_source)
            manifest.finish(manifest_source, complete=False)
        return (objects if len(objects) else None), False

    try:
        while pages is None or page <= pages:
            if not collector.allowed():
                return incomplete("discover_time")
            path = f"/api/query?type=backupServer&pageSize={_CATALOG_PAGE_SIZE}&page={page}"
            with collector.source_attempt(manifest_source, scope=path) as evidence:
                status: int | None = None
                parser: Any = ET.XMLPullParser(events=("start", "end"))
                stack: list[str] = []
                root_children: list[str] = []
                refs: list[dict[str, str]] = []
                state: dict[str, Any] = {
                    "page_values": None,
                    "root_closed": False,
                    "reason": None,
                    "status": None,
                    "forbidden_tail": b"",
                }

                class StopXMLRead(Exception):
                    pass

                def process_events(
                    _parser: Any = parser,
                    _stack: list[str] = stack,
                    _root_children: list[str] = root_children,
                    _refs: list[dict[str, str]] = refs,
                    _state: dict[str, Any] = state,
                ) -> None:
                    for event, element in _parser.read_events():
                        tag = element.tag
                        if event == "start":
                            parent = _stack[-1] if _stack else None
                            if parent is None:
                                if tag != _TAG + "QueryResult":
                                    _state["reason"] = "invalid_xml_root"
                            elif parent == _TAG + "QueryResult":
                                _root_children.append(tag)
                                if tag not in {_TAG + "Refs", _TAG + "PagingInfo"}:
                                    _state["reason"] = "invalid_source_schema"
                            elif parent == _TAG + "Refs":
                                if tag != _TAG + "Ref" or len(_refs) >= _CATALOG_PAGE_SIZE:
                                    _state["reason"] = "invalid_source_schema"
                                else:
                                    name, uid = element.get("Name"), element.get("UID")
                                    if (
                                        element.get("Type") != "BackupServerReference"
                                        or not isinstance(name, str)
                                        or not isinstance(uid, str)
                                        or not uid.startswith("urn:veeam:BackupServer:")
                                    ):
                                        _state["reason"] = "invalid_source_schema"
                                    else:
                                        _refs.append({"type": "BackupServerReference", "name": name, "uid": uid})
                            elif parent == _TAG + "PagingInfo" and tag != _TAG + "Links":
                                _state["reason"] = "invalid_source_schema"
                            elif parent == _TAG + "Ref" and tag != _TAG + "Links":
                                _state["reason"] = "invalid_source_schema"
                            elif parent == _TAG + "Links" and tag != _TAG + "Link":
                                _state["reason"] = "invalid_source_schema"
                            elif parent == _TAG + "Link":
                                _state["reason"] = "invalid_source_schema"
                            _stack.append(tag)
                            if _state["reason"]:
                                raise StopXMLRead
                            continue

                        if not _stack or _stack[-1] != tag:
                            _state["reason"] = "invalid_xml_structure"
                            raise StopXMLRead
                        if tag == _TAG + "PagingInfo" and len(_stack) == 2:
                            try:
                                _state["page_values"] = (
                                    int(element.attrib["PageNum"]),
                                    int(element.attrib["PageSize"]),
                                    int(element.attrib["PagesCount"]),
                                )
                            except (KeyError, ValueError):
                                _state["reason"] = "invalid_pagination_schema"
                                raise StopXMLRead from None
                        if tag == _TAG + "QueryResult" and len(_stack) == 1:
                            _state["root_closed"] = True
                        element.clear()
                        _stack.pop()

                def on_response(code: int, response_headers: Any, _state: dict[str, Any] = state) -> None:
                    _state["status"] = code
                    if code != 200:
                        _state["reason"] = "access_denied" if code in {401, 403} else f"HTTP {code}"
                        raise StopXMLRead
                    content_type = next(
                        (
                            str(value).lower()
                            for key, value in response_headers.items()
                            if key.lower() == "content-type"
                        ),
                        "",
                    )
                    if content_type and "xml" not in content_type:
                        _state["reason"] = "unexpected_content_type"
                        raise StopXMLRead

                def on_chunk(
                    chunk: bytes,
                    _parser: Any = parser,
                    _state: dict[str, Any] = state,
                ) -> None:
                    if not collector.charge(len(chunk)):
                        _state["reason"] = "discover_time"
                        raise StopXMLRead
                    probe = (_state["forbidden_tail"] + chunk).upper()
                    if b"<!DOCTYPE" in probe or b"<!ENTITY" in probe:
                        _state["reason"] = "unsafe_xml_declaration"
                        raise StopXMLRead
                    _state["forbidden_tail"] = probe[-16:]
                    try:
                        _parser.feed(chunk)
                        process_events()
                    except (ET.ParseError, UnicodeError, ValueError):
                        _state["reason"] = "invalid_xml"
                        raise StopXMLRead from None

                try:
                    response = pool.request_stream(
                        "GET",
                        origin + path,
                        headers=headers,
                        timeout=float(getattr(pool, "timeout", 10.0)),
                        deadline=collector.deadline,
                        chunk_size=65536,
                        on_response=on_response,
                        on_chunk=on_chunk,
                        allow_cross_origin_redirects=False,
                        follow_redirects_enabled=False,
                    )
                    state["status"] = state["status"] if state["status"] is not None else response.status
                    if response.error or response.truncated:
                        state["reason"] = state["reason"] or "read_failed"
                    if state["reason"] is None:
                        parser.close()
                        process_events()
                except StopXMLRead:
                    pass
                except (OSError, TimeoutError, RuntimeError, ET.ParseError, ValueError):
                    state["reason"] = state["reason"] or "read_failed"
                reason = state["reason"]
                status = state["status"]
                page_values = state["page_values"]
                evidence.status = status
                if reason is None and (
                    not state["root_closed"]
                    or stack
                    or root_children.count(_TAG + "Refs") != 1
                    or root_children.count(_TAG + "PagingInfo") != 1
                    or len(root_children) != 2
                    or page_values is None
                ):
                    reason = "invalid_source_schema"
                if reason is None and page_values is not None:
                    current_page, page_size, current_pages = page_values
                    if (
                        current_page != page
                        or page_size != _CATALOG_PAGE_SIZE
                        or not 0 <= current_pages <= _MAX_PAGE_COUNT
                        or (pages is not None and current_pages != pages)
                    ):
                        reason = "invalid_pagination_schema"
                    elif pages is None:
                        pages = current_pages
                    if reason is None and pages != expected_total:
                        reason = "invalid_pagination_schema"
                    expected_refs = min(1, max(0, expected_total - page + 1))
                    if reason is None and len(refs) != expected_refs:
                        reason = "invalid_pagination_schema"
                    if reason is None and not seen.add_page(ref["uid"] for ref in refs):
                        reason = "invalid_pagination_schema"
                if reason is not None:
                    collector.partial(source, reason)
                    if status in (401, 403):
                        # The source guard records this explicit denial.
                        pass
                    return incomplete(reason)
                evidence.accept(len(refs))
                if discover and refs:
                    collector.add(path, refs, charge=False)
                if refs:
                    for reference in refs:
                        objects.append(reference)
            page += 1
        return objects, True
    finally:
        seen.close()


def _source(response: HttpResponse, observed: bool) -> str:
    if not clean_auth_response(response):
        return "unknown"
    if response.status in (401, 403):
        return "denied"
    return "allowed" if response.status == 200 and observed else "unknown"


def _safe_session(value: str | None) -> str | None:
    if (
        isinstance(value, str)
        and 0 < len(value) <= 8192
        and value.isascii()
        and all(0x21 <= ord(character) <= 0x7E for character in value)
    ):
        return value
    return None


def _header(response: HttpResponse, name: str) -> str | None:
    for key, value in response.headers.items():
        if key.lower() == name.lower():
            return _safe_session(value)
    return None


def _session_resource(root: ET.Element | None, origin: str) -> tuple[str | None, bool]:
    if root is None or root.tag != _TAG + "LogonSession" or root.get("Type") != "LogonSession":
        return None, False
    href = root.get("Href")
    if not isinstance(href, str):
        return None, False
    try:
        resource = urllib.parse.urlsplit(href)
    except ValueError:
        return None, False
    match = re.fullmatch(r"/api/logonSessions/([0-9a-fA-F-]{36})", resource.path)
    if (
        not _same_origin(resource, origin)
        or resource.username is not None
        or resource.password is not None
        or resource.query
        or resource.fragment
        or match is None
        or not re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", match.group(1))
    ):
        return None, False
    session_id = match.group(1)
    delete_links = [
        item
        for item in root.findall(f"{_TAG}Links/{_TAG}Link")
        if item.get("Rel") == "Delete" and item.get("Type") == "LogonSession"
    ]
    delete_url: str | None = None
    if len(delete_links) == 1:
        delete_href = delete_links[0].get("Href")
        if isinstance(delete_href, str):
            try:
                candidate = urllib.parse.urlsplit(delete_href)
            except ValueError:
                candidate = None
            if (
                candidate is not None
                and _same_origin(candidate, origin)
                and candidate.username is None
                and candidate.password is None
                and candidate.path == f"/api/logonSessions/{session_id}"
                and not candidate.query
                and not candidate.fragment
            ):
                delete_url = origin + candidate.path
    session_id_doc = root.findtext(_TAG + "SessionId")
    username = root.findtext(_TAG + "UserName")
    valid_principal = session_id_doc == session_id and isinstance(username, str) and bool(username.strip())
    return delete_url, valid_principal


def _create_session(
    origin: str,
    pool: HttpSessionPool,
    username: str,
    password: str,
) -> tuple[str | None, str | None, str]:
    credentials = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    response = pool.request_once(
        "POST",
        origin + "/api/sessionMngr/?v=v1_7",
        headers={"Authorization": "Basic " + credentials, "Accept": "application/xml"},
        response_size_cap=_MAX_XML_BYTES,
    )
    root = _parse_xml(response, expected_status=201)
    delete_url, valid_principal = _session_resource(root, origin)
    session = _header(response, "X-RestSvcSessionId")
    if response.status == 401 and clean_auth_response(response):
        return None, delete_url, "rejected"
    # A session belonging to another principal (or an unproven short-name /
    # domain alias) cannot verify the submitted pair. Retain the typed owned
    # resource for cleanup even when this identity comparison is inconclusive.
    if (
        session is not None
        and delete_url is not None
        and valid_principal
        and root is not None
        and _same_principal(root.findtext(_TAG + "UserName"), username)
    ):
        return session, delete_url, "accepted"
    return session, delete_url, "unknown"


def _same_principal(observed: str | None, supplied: str) -> bool:
    if observed == supplied:
        return True
    # Enterprise Manager returns the logged-on Windows account. Case-only
    # differences in a fully qualified DOMAIN\user identity are equivalent;
    # never discard the domain or infer aliases/UPN-to-domain mappings. Keep
    # non-ASCII aliases inconclusive rather than applying Unicode expansions
    # that are not Windows ordinal account-name comparison semantics.
    return bool(
        isinstance(observed, str)
        and observed.isascii()
        and supplied.isascii()
        and observed.count("\\") == supplied.count("\\") == 1
        and all(observed.split("\\"))
        and all(supplied.split("\\"))
        and observed.casefold() == supplied.casefold()
    )


def _delete_session(pool: HttpSessionPool, url: str, session: str) -> str:
    try:
        response = pool.request_once(
            "DELETE",
            url,
            headers={"Accept": "application/xml", "X-RestSvcSessionId": session},
            response_size_cap=4096,
        )
    except Exception:
        return "unknown"
    if not clean_auth_response(response):
        return "unknown"
    return "allowed" if response.status == 204 else "unknown"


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
    result: dict[str, Any] = {
        "status": "unverified",
        "product_version": None,
        "auth": {"status": "unknown" if token or username is not None or password is not None else "anonymous"},
        "auth_required": None,
        "inventory": {},
        "sources": {"enterprise_manager_api": "unknown", "backup_servers": "unknown"},
    }
    origin = _origin(base)
    if origin is None:
        return result

    root_response = pool.request_once(
        "GET", origin + _ROOT, headers={"Accept": "application/xml"}, response_size_cap=_MAX_XML_BYTES
    )
    root = _parse_xml(root_response)
    identified = _root_is_enterprise_manager(root, origin)
    result["sources"]["enterprise_manager_api"] = _source(root_response, identified)
    if not identified:
        return result

    result.update(product="veeam_enterprise_manager", status="identified")
    result["inventory"]["supported_api_version"] = _API_VERSION

    anonymous_response = pool.request_once(
        "GET", origin + _INVENTORY, headers={"Accept": "application/xml"}, response_size_cap=_MAX_XML_BYTES
    )
    count = _count_from_query(_parse_xml(anonymous_response))
    observe_anonymous_access(result, anonymous_response, source="GET " + _INVENTORY, operational_read=count is not None)
    response = anonymous_response
    inventory_headers = {"Accept": "application/xml"}
    created_session: str | None = None
    delete_url: str | None = None
    try:
        if anonymous_response.status in (401, 403) and clean_auth_response(anonymous_response) and token:
            inventory_headers["X-RestSvcSessionId"] = token
            response = pool.request_once(
                "GET",
                origin + _INVENTORY,
                headers={"Accept": "application/xml", "X-RestSvcSessionId": token},
                response_size_cap=_MAX_XML_BYTES,
            )
            count = _count_from_query(_parse_xml(response))
            if count is not None:
                result["auth"]["status"] = "accepted"
            elif response.status == 401 and clean_auth_response(response):
                result["auth"]["status"] = "rejected"
        elif (
            anonymous_response.status in (401, 403)
            and token is None
            and username is not None
            and password is not None
            and clean_auth_response(anonymous_response)
        ):
            session, delete_url, login_state = _create_session(origin, pool, username, password)
            created_session = session
            result["auth"]["status"] = login_state
            if login_state == "accepted" and session is not None:
                inventory_headers["X-RestSvcSessionId"] = session
                response = pool.request_once(
                    "GET",
                    origin + _INVENTORY,
                    headers={"Accept": "application/xml", "X-RestSvcSessionId": session},
                    response_size_cap=_MAX_XML_BYTES,
                )
                count = _count_from_query(_parse_xml(response))

        result["sources"]["backup_servers"] = _source(response, count is not None)
        if count is not None:
            result["inventory"]["visible_backup_server_count"] = count
        if discover or show_inventory:
            collector = new_collector("veeam_enterprise_manager", base, result, discover_time)
            if result["sources"]["backup_servers"] == "allowed" and count is not None:
                catalog, complete = _read_catalog(origin, pool, inventory_headers, collector, count, discover=discover)
            else:
                catalog = None
                complete = False
                collector.partial(
                    "backup_servers",
                    "access_denied" if result["sources"]["backup_servers"] == "denied" else "source_not_confirmed",
                )
            manifest = getattr(collector, "source_manifest", None)
            manifest_row: dict[str, Any] = (
                next(
                    (
                        row
                        for row in manifest.result()
                        if row.get("id") == "veeam_enterprise_manager.veeam_enterprise_manager_backup_server_catalog"
                    ),
                    {},
                )
                if manifest is not None
                else {}
            )
            result["sources"]["veeam_enterprise_manager_backup_server_catalog"] = (
                "allowed"
                if complete
                else "denied"
                if manifest_row.get("denied", 0) and not manifest_row.get("read", 0)
                else "unknown"
            )
            if show_inventory and catalog is not None:
                result["objects"] = {"backup_servers": catalog}
            elif show_inventory:
                result["objects"] = {}
            summary = collector.result()
            if discover:
                result["content_discovery"] = summary
            if show_inventory:
                result["object_inventory"] = {
                    "status": summary["status"],
                    "sources": summary.get("sources", []),
                    "partial_reasons": summary["partial_reasons"],
                }
        return result
    finally:
        if created_session is not None and delete_url is not None:
            result["sources"]["session_cleanup"] = _delete_session(pool, delete_url, created_session)
