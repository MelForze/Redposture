"""Read-only Graylog metadata and explicit source discovery adapter."""

from __future__ import annotations

import base64
import http.client
import json
import re
import sqlite3
import tempfile
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from ..clients.http_api import HttpResponse
from ..clients.http_session import HttpSessionPool
from ..discovery_spool import SpoolingRecords
from ..inventory_discovery import finish_discovery, new_collector, read_source
from .common import clean_auth_response, observe_anonymous_access

_VERSION = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
_MAX_BODY = 256 * 1024
_PAGE_SIZE = 50
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z")
_HELLO_TAGLINE = "Manage your logs in the dark and have lasers going and make it look like you're from space!"


class _DiskUniqueIDs:
    """Keep page deduplication off heap while retaining insertion semantics."""

    def __init__(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="graylog-inventory-seen-")
        self._db = sqlite3.connect(f"{self._temporary.name}/seen.sqlite3")
        self._db.execute("CREATE TABLE ids (value TEXT PRIMARY KEY)")

    def add_page(self, values: list[str]) -> bool:
        try:
            self._db.executemany("INSERT INTO ids(value) VALUES (?)", ((value,) for value in values))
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


def _url(base: str, endpoint: str, query: Mapping[str, str] | None = None) -> str:
    parts = urlsplit(base)
    path = parts.path.rstrip("/") + endpoint
    params = {"pretty": "false"}
    if query:
        params.update(query)
    return parts._replace(path=path, query=urlencode(params), fragment="").geturl()


def _result(*, status: str = "unverified", auth: str = "unknown") -> dict[str, Any]:
    return {
        "product": None,
        "status": status,
        "product_version": None,
        "auth": {"status": auth},
        "auth_required": None,
        "sources": {
            "cluster": "unknown",
            "system": "unknown",
            "principal": "unknown",
            "streams": "unknown",
            "inputs": "unknown",
            "pipelines": "unknown",
        },
        "inventory": {},
        "evidence": {"product_source": None, "version_source": None},
    }


def _nodes(payload: Any) -> list[dict[str, Any]] | None:
    if not isinstance(payload, dict) or not payload or len(payload) > 128:
        return None
    nodes: list[dict[str, Any]] = []
    for key, node in payload.items():
        if not isinstance(key, str) or not isinstance(node, dict):
            return None
        if node.get("facility") != "graylog-server":
            return None
        nodes.append(node)
    return nodes


def _json(response: HttpResponse) -> Any:
    if response is None or response.status != 200 or response.error or response.truncated or response.redirected:
        return None
    try:
        return json.loads(response.body)
    except (ValueError, RecursionError):
        return None


def _local_version(payload: Any) -> str | None:
    if not isinstance(payload, dict) or payload.get("facility") != "graylog-server":
        return None
    if not all(isinstance(payload.get(key), str) and payload[key] for key in ("node_id", "cluster_id")):
        return None
    version = payload.get("version")
    return version if isinstance(version, str) and _VERSION.fullmatch(version) else None


def _identity(payload: Any) -> tuple[str | None, int | None] | None:
    nodes = _nodes(payload)
    if nodes is None:
        return None
    versions = [node.get("version") for node in nodes]
    if any(not isinstance(value, str) or not _VERSION.fullmatch(value) for value in versions):
        return None
    unique_versions = set(versions)
    version = next(iter(unique_versions)) if len(unique_versions) == 1 else None
    return version, len(nodes)


def _hello_version(payload: Any) -> str | None:
    # HelloWorldResource is public and separate from the protected cluster API.
    # A title, generic version or the tagline alone is not product identity.
    if not isinstance(payload, dict) or payload.get("tagline") != _HELLO_TAGLINE:
        return None
    if not all(
        isinstance(payload.get(key), str) and _UUID.fullmatch(payload[key]) for key in ("node_id", "cluster_id")
    ):
        return None
    version = payload.get("version")
    return version if isinstance(version, str) and _VERSION.fullmatch(version) else None


def _fallback_identity(
    pool: HttpSessionPool,
    base: str,
    headers: dict[str, str],
    result: dict[str, Any],
    *,
    public_hello: bool,
) -> tuple[str, str, str] | None:
    paths = (("/api/", "public_identity", _hello_version, "tagline"),) if public_hello else ()
    for endpoint, source, validate, field in (*paths, ("/api/system", "system", _local_version, "facility")):
        try:
            response = pool.request_once("GET", _url(base, endpoint), headers=headers, response_size_cap=_MAX_BODY)
        except (OSError, http.client.HTTPException, ValueError, TypeError):
            continue
        version = validate(_json(response))
        result["sources"][source] = (
            "allowed"
            if version is not None
            else "denied"
            if clean_auth_response(response) and response.status in (401, 403)
            else "unknown"
        )
        if version is not None:
            return version, endpoint, field
    return None


def _basic_auth(username: str, password: str) -> str:
    encoded = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return f"Basic {encoded}"


def _principal(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    username = payload.get("username")
    return username if isinstance(username, str) and username else None


def _source_path(endpoint: str, page: int, *, sort: str) -> str:
    query = urlencode({"page": str(page), "per_page": str(_PAGE_SIZE), "sort": sort, "order": "asc", "query": ""})
    return f"{endpoint}?{query}&pretty=false"


def _page_entries(payload: Mapping[str, Any], array_key: str) -> list[Any] | None:
    value = payload.get(array_key)
    if array_key == "entities" and not isinstance(value, list):
        # Graylog 7.2's paginated stream and input APIs use the shared
        # PaginatedResponse envelope and name its visible rows `elements`.
        value = payload.get("elements")
    return value if isinstance(value, list) else None


def _page_shape(payload: Any, *, array_key: str, page: int, paginated_response: bool = False) -> bool:
    if not isinstance(payload, Mapping):
        return False
    entries = _page_entries(payload, array_key)
    if entries is None or len(entries) > _PAGE_SIZE:
        return False
    if any(not isinstance(entry, Mapping) or not isinstance(entry.get("id"), str) for entry in entries):
        return False
    if paginated_response:
        page_size = payload.get("per_page")
        return (
            type(payload.get("page")) is int
            and payload.get("page") == page
            and type(page_size) is int
            and 1 <= page_size <= _PAGE_SIZE
            and len(entries) <= page_size
        )
    pagination = payload.get("pagination")
    page_size = None
    if isinstance(pagination, Mapping):
        page_size = pagination.get("per_page", pagination.get("perPage"))
    return (
        isinstance(pagination, Mapping)
        and type(pagination.get("page")) is int
        and pagination.get("page") == page
        and type(page_size) is int
        and 1 <= page_size <= _PAGE_SIZE
        and len(entries) <= page_size
    )


def _mark_source_incomplete(collector: Any, source: str) -> None:
    manifest = getattr(collector, "source_manifest", None)
    if manifest is not None:
        manifest.finish(source, complete=False)


def _discover_source(
    collector: Any,
    pool: HttpSessionPool,
    base: str,
    *,
    source: str,
    endpoint: str,
    sort: str,
    array_key: str,
    headers: Mapping[str, str],
    scan: bool,
    show_inventory: bool,
    paginated_response: bool = False,
    anonymous_result: dict[str, Any] | None = None,
) -> tuple[int | None, str, SpoolingRecords | None, bool]:
    """Count actual permission-filtered page entries, never server global totals."""
    count = 0
    objects = SpoolingRecords() if show_inventory else None
    seen = _DiskUniqueIDs()
    try:
        page = 1
        while True:
            path = _source_path(endpoint, page, sort=sort)
            stream_response = None

            class ObservedPool:
                timeout = float(getattr(pool, "timeout", 10.0))

                def request_stream(self, *args: Any, **kwargs: Any) -> Any:
                    nonlocal stream_response
                    stream_response = pool.request_stream(*args, **kwargs)
                    return stream_response

            def validate(value: Any, current_page: int = page) -> bool:
                if not _page_shape(
                    value,
                    array_key=array_key,
                    page=current_page,
                    paginated_response=paginated_response,
                ):
                    return False
                entries = _page_entries(value, array_key)
                if entries is None:
                    return False
                identifiers = [entry.get("id") for entry in entries]
                return seen.add_page(identifiers)

            payload = read_source(
                collector,
                ObservedPool() if anonymous_result is not None else pool,
                base,
                path,
                source_class=source,
                headers=headers,
                timeout=float(getattr(pool, "timeout", 10.0)),
                required_fields=() if array_key == "entities" else (array_key,),
                scan=scan,
                validate=validate,
            )
            if anonymous_result is not None:
                observe_anonymous_access(
                    anonymous_result, stream_response, source="GET " + endpoint, operational_read=payload is not None
                )
            if payload is None:
                _mark_source_incomplete(collector, f"graylog.{source}")
                manifest = getattr(collector, "source_manifest", None)
                source_row: dict[str, Any] = (
                    next(
                        (row for row in manifest.result() if row.get("id") == f"graylog.{source}"),
                        {},
                    )
                    if manifest is not None
                    else {}
                )
                if source_row.get("denied", 0) and not source_row.get("read", 0):
                    return None, "denied", objects, False
                return (count if count else None), "unknown", objects, False
            entries = _page_entries(payload, array_key)
            if entries is None:
                _mark_source_incomplete(collector, f"graylog.{source}")
                return (count if count else None), "unknown", objects, False
            count += len(entries)
            if objects is not None:
                try:
                    for entry in entries:
                        name = entry.get("title")
                        item_type = entry.get("type") if source == "inputs" else source[:-1]
                        objects.append(
                            {
                                "id": entry["id"],
                                "name": name if isinstance(name, str) else None,
                                "type": item_type if isinstance(item_type, str) else None,
                            }
                        )
                except OSError:
                    collector.partial(source, "storage_failure")
                    _mark_source_incomplete(collector, f"graylog.{source}")
                    return count, "unknown", objects, False
            page_size = (
                payload.get("per_page")
                if paginated_response
                else payload["pagination"].get("per_page", payload["pagination"].get("perPage"))
            )
            if len(entries) < page_size:
                return count, "allowed", objects, True
            page += 1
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
    """Read Graylog node metadata; optionally enumerate visible source pages."""
    result = _result(auth="unknown" if token or username is not None or password is not None else "anonymous")
    headers = {"Accept": "application/json"}
    if token:
        # Graylog access tokens use HTTP Basic: <access-token>:token.
        headers["Authorization"] = _basic_auth(token, "token")
        credential_kind = "token"
    elif username is not None and password is not None and username:
        headers["Authorization"] = _basic_auth(username, password)
        credential_kind = "basic"
    elif username is not None or password is not None:
        return result
    else:
        credential_kind = "anonymous"

    endpoint = "/api/cluster"
    cluster_url = _url(base, endpoint)
    try:
        response = pool.request_once("GET", cluster_url, headers=headers, response_size_cap=_MAX_BODY)
    except (OSError, http.client.HTTPException, ValueError, TypeError):
        return result

    anonymous_gate = (
        credential_kind == "anonymous" and clean_auth_response(response) and response.status in (401, 403, 404)
    )
    if response.status in (401, 403):
        if not clean_auth_response(response):
            return result
        result["evidence"]["denial"] = (
            "unauthorized_challenge" if response.status == 401 else "forbidden_permission_denied"
        )
        result["sources"]["cluster"] = "denied"
        if not anonymous_gate:
            return result

    payload = _json(response)
    nodes = _nodes(payload)
    identity_field = "facility"
    if nodes is not None:
        identity = _identity(payload)
        if identity is None:
            return result
        version, node_count = identity
        result["sources"]["cluster"] = "allowed"
        result["inventory"]["node_count"] = node_count
        endpoint = "/api/cluster"
        fields = "node."
    elif payload == {} or anonymous_gate:
        # Empty cluster metadata occurs on a live standalone node. The local
        # system route identifies it, but supplies no justified cluster count.
        # A proxy can expose it independently of the protected cluster route.
        # This fallback is anonymous-only and never verifies a supplied pair.
        fallback = _fallback_identity(pool, base, headers, result, public_hello=anonymous_gate)
        if fallback is None:
            return result
        version, endpoint, identity_field = fallback
        fields = ""
    else:
        return result

    auth_status = "anonymous"
    anonymous_metadata = None
    anonymous_user = None
    if credential_kind == "token":
        # A supplied token counts as accepted only if the matching anonymous
        # identity endpoint is denied.
        try:
            anonymous = pool.request_once(
                "GET", _url(base, endpoint), headers={"Accept": "application/json"}, response_size_cap=_MAX_BODY
            )
        except (OSError, http.client.HTTPException, ValueError, TypeError):
            anonymous = None
        anonymous_metadata = anonymous
        auth_status = (
            "accepted"
            if anonymous is not None
            and not anonymous.error
            and not anonymous.truncated
            and not anonymous.redirected
            and anonymous.status in (401, 403)
            else "unknown"
        )
    elif credential_kind == "basic":
        user_path = "/api/users/" + quote(username or "", safe="")
        try:
            user_response = pool.request_once(
                "GET", _url(base, user_path), headers=headers, response_size_cap=_MAX_BODY
            )
        except (OSError, http.client.HTTPException, ValueError, TypeError):
            user_response = None
        user = _principal(_json(user_response)) if user_response is not None else None
        anonymous_principal_denied = False
        if user == username:
            result["sources"]["principal"] = "allowed"
            result["evidence"]["principal_matches_supplied_username"] = True
            try:
                anonymous_user = pool.request_once(
                    "GET",
                    _url(base, user_path),
                    headers={"Accept": "application/json"},
                    response_size_cap=_MAX_BODY,
                )
            except (OSError, http.client.HTTPException, ValueError, TypeError):
                anonymous_user = None
            anonymous_principal_denied = bool(
                anonymous_user is not None
                and not anonymous_user.error
                and not anonymous_user.truncated
                and not anonymous_user.redirected
                and anonymous_user.status in (401, 403)
            )
            auth_status = "accepted" if anonymous_principal_denied else "unknown"
            result["evidence"]["anonymous_principal_denied"] = anonymous_principal_denied
        elif user is not None:
            auth_status = "unknown"
            result["sources"]["principal"] = "allowed"
            result["evidence"]["principal_matches_supplied_username"] = False
        else:
            result["sources"]["principal"] = (
                "denied" if user_response is not None and user_response.status in (401, 403) else "unknown"
            )
            auth_status = "unknown"

    result.update(
        product="graylog",
        status="identified",
        product_version=version,
        auth={"status": auth_status},
        evidence={
            "product_source": f"GET {endpoint}: {fields}{identity_field}",
            "version_source": f"GET {endpoint}: {fields}version" if version is not None else None,
            **{
                key: result["evidence"][key]
                for key in ("principal_matches_supplied_username", "anonymous_principal_denied", "denial")
                if key in result["evidence"]
            },
        },
    )
    if anonymous_gate:
        observe_anonymous_access(result, response, source="GET /api/cluster")
    observe_anonymous_access(result, anonymous_metadata, source="GET " + endpoint)
    if credential_kind == "basic":
        observe_anonymous_access(
            result,
            anonymous_user,
            source="GET " + user_path,
            operational_read=anonymous_user is not None and _principal(_json(anonymous_user)) is not None,
        )

    if (discover or show_inventory) and auth_status != "rejected":
        collector = new_collector("graylog", base, result, discover_time)
        object_sources: dict[str, dict[str, Any]] = {}
        sources = (
            ("streams", "/api/streams/paginated", "id", "entities", False),
            ("inputs", "/api/system/inputs/paginated", "title", "entities", False),
            ("pipelines", "/api/system/pipelines/pipeline/paginated", "id", "pipelines", True),
        )
        for source, source_path, sort, array_key, is_paginated_response in sources:
            count, state, objects, complete = _discover_source(
                collector,
                pool,
                base,
                source=source,
                endpoint=source_path,
                sort=sort,
                array_key=array_key,
                headers=headers,
                scan=discover,
                show_inventory=show_inventory,
                paginated_response=is_paginated_response,
                anonymous_result=result if credential_kind == "anonymous" else None,
            )
            result["sources"][source] = state
            if count is not None and (state == "allowed" or count > 0):
                result["inventory"][f"visible_{source}_count"] = count
            if objects is not None:
                result.setdefault("objects", {})[source] = objects
                object_sources[source] = {
                    "status": "complete" if complete else "partial",
                    "observed_count": len(objects),
                }
        if show_inventory:
            result["object_inventory"] = {
                "status": "complete"
                if all(value["status"] == "complete" for value in object_sources.values())
                else "partial",
                "sources": object_sources,
            }
        if discover:
            finish_discovery(result, collector)
    return result
