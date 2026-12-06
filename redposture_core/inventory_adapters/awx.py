"""Read-only, metadata-only adapter for Ansible AWX."""

from __future__ import annotations

import base64
import sqlite3
import ssl
from collections.abc import Mapping, Sequence
from typing import Any

from ..clients.http_session import HttpSessionPool
from ..discovery_spool import SpoolingRecords
from ..inventory_discovery import new_collector, read_source, record_unread_source
from .common import clean_auth_response, observe_anonymous_access, permission, read_document, version_text

_API_ROOT_KEYS = {"ping", "config", "me", "inventory", "job_templates", "jobs", "organizations", "projects"}
_NETWORK_ERRORS = (OSError, TimeoutError, ssl.SSLError, RuntimeError)
_COLLECTIONS = (
    ("organization_catalog_access", "organization_count", "organizations"),
    ("project_catalog_access", "project_count", "projects"),
    ("inventory_catalog_access", "inventory_count", "inventories"),
    ("job_template_catalog_access", "job_template_count", "job_templates"),
)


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


def _read_collection_count(
    pool: HttpSessionPool, base: str, path: str, headers: dict[str, str]
) -> tuple[str, int | None, Any]:
    """Read a true total from one bounded AWX list page; never retain records."""
    try:
        response = pool.request_once(
            "GET", f"{base}/api/v2/{path}/?page_size=1", headers=headers, response_size_cap=65536
        )
    except _NETWORK_ERRORS:
        return "unknown", None, None
    document = read_document(response)
    count = document.get("count")
    results = document.get("results")
    expected_page_length = 0 if count == 0 else 1
    valid = (
        type(count) is int
        and count >= 0
        and isinstance(results, list)
        and len(results) == expected_page_length
        and all(isinstance(record, Mapping) for record in results)
        and "next" in document
        and (
            (count > 1 and isinstance(document["next"], str) and bool(document["next"]))
            or (count <= 1 and document["next"] is None)
        )
        and document.get("previous") is None
    )
    state = permission(response, valid)
    return state, count if state == "allowed" else None, response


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
    page = 1
    count: int | None = None
    total_rows = 0
    source_class = f"awx_{path}"
    collector.declare_sources(source_class)
    seen = _SeenIds()
    try:
        while True:
            if not collector.allowed():
                _mark_collection_incomplete(collector, source_class, source, "discover_time")
                return
            document = read_source(
                collector,
                pool,
                base,
                f"/api/v2/{path}/?page_size={page_size}&page={page}",
                source_class=source_class,
                headers=headers,
                timeout=float(collector.ctx.args.discover_time),
                required_fields=("count", "next", "previous", "results"),
                scan=False,
            )
            if not isinstance(document, Mapping):
                _mark_collection_incomplete(collector, source_class, source, "page_unavailable")
                return
            current_count = document.get("count")
            rows = document.get("results")
            if (
                type(current_count) is not int
                or current_count < 0
                or (count is not None and current_count != count)
                or (page == 1 and expected_total is not None and current_count != expected_total)
                or not isinstance(rows, Sequence)
                or isinstance(rows, (str, bytes))
                or len(rows) > page_size
                or len(rows) > max(0, current_count - total_rows)
                or any(
                    not isinstance(item, Mapping) or type(item.get("id")) is not int or item["id"] <= 0 for item in rows
                )
            ):
                _mark_collection_incomplete(collector, source_class, source, "invalid_pagination_schema")
                return
            count = current_count
            next_page, previous_page = document.get("next"), document.get("previous")
            expected_next = total_rows + len(rows) < count
            if (
                (count == 0 and rows)
                or (count > 0 and not rows)
                or (page == 1 and previous_page is not None)
                or (page > 1 and (not isinstance(previous_page, str) or not previous_page))
                or (expected_next and (not isinstance(next_page, str) or not next_page))
                or (not expected_next and next_page is not None)
            ):
                _mark_collection_incomplete(collector, source_class, source, "invalid_pagination_links")
                return
            if count == 0:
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
                    for field in ("name", "kind", "job_type", "organization"):
                        value = item.get(field)
                        if isinstance(value, (str, int)) and type(value) is not bool:
                            safe[field] = value
                    objects.append(safe)
            if scan:
                collector.add(source, rows, charge=False)
            total_rows += len(rows)
            if not expected_next:
                return
            page += 1
    finally:
        seen.close()


def _ping_version(document: dict[str, Any]) -> str | None:
    """Validate public AWX ping markers without returning node metadata."""
    version = version_text(document.get("version"))
    instances = document.get("instances")
    groups = document.get("instance_groups")
    if not (
        version
        and type(document.get("ha")) is bool
        and isinstance(document.get("active_node"), str)
        and isinstance(document.get("install_uuid"), str)
        and isinstance(instances, list)
        and isinstance(groups, list)
    ):
        return None
    valid_instances = all(
        isinstance(instance, Mapping)
        and isinstance(instance.get("node"), str)
        and isinstance(instance.get("node_type"), str)
        for instance in instances
    )
    valid_groups = all(
        isinstance(group, Mapping)
        and isinstance(group.get("name"), str)
        and isinstance(group.get("instances"), list)
        and all(isinstance(node, str) for node in group["instances"])
        for group in groups
    )
    return version if valid_instances and valid_groups else None


def _me_record(doc: dict[str, Any]) -> Mapping[str, Any] | None:
    # AWX exposes this ListAPIView using DRF pagination (count/results); retain
    # only the typed identity fields needed to verify the response shape.
    results = doc.get("results")
    count = doc.get("count")
    next_page = doc.get("next")
    if any(key in doc for key in ("count", "results", "next", "previous")):
        if (
            type(count) is int
            and count >= 1
            and isinstance(results, list)
            and len(results) == 1
            and doc.get("previous") is None
            and ((count == 1 and next_page is None) or (count > 1 and isinstance(next_page, str) and bool(next_page)))
        ):
            record = results[0]
            return record if isinstance(record, Mapping) else None
        return None
    # Some supported installations disable pagination on this endpoint.
    if type(doc.get("id")) is int and isinstance(doc.get("username"), str):
        return doc
    return None


def _basic_headers(username: str, password: str) -> dict[str, str]:
    pair = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return {"Authorization": "Basic " + pair}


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
    """Inspect AWX identity and inventory count without retaining object data."""
    result: dict[str, Any] = {
        "status": "unverified",
        "product_version": None,
        "auth": {"status": "anonymous" if not token and username is None and password is None else "unknown"},
        "auth_required": None,
        "sources": {
            "identity_access": "unknown",
            **{source: "unknown" for source, _count_key, _path in _COLLECTIONS},
        },
        "inventory": {},
    }
    headers = {"Authorization": "Bearer " + token} if token else {}
    pair_supplied = username is not None and bool(username) and password is not None
    if token is None and username is not None and username and password is not None:
        headers = _basic_headers(username, password)
    anonymous_headers: dict[str, str] = {}
    root_url = base.rstrip("/")
    try:
        api = pool.request_once("GET", root_url + "/api/", response_size_cap=65536)
        api_doc = read_document(api)
        if not (
            api.status == 200
            and api_doc.get("description") == "AWX REST API"
            and isinstance(api_doc.get("available_versions"), Mapping)
        ):
            return result
        v2 = pool.request_once("GET", root_url + "/api/v2/", headers=anonymous_headers, response_size_cap=65536)
        v2_doc = read_document(v2)
        if not (v2.status == 200 and _API_ROOT_KEYS.issubset(v2_doc.keys())):
            return result
        ping = pool.request_once("GET", root_url + "/api/v2/ping/", headers=anonymous_headers, response_size_cap=65536)
        ping_doc = read_document(ping)
        version = _ping_version(ping_doc)
        if not (ping.status == 200 and version):
            return result
        result.update(product="awx", status="identified", product_version=version)

        # Compare an anonymous request with the explicitly tokenized request.
        # A 403 can reflect permissions and never means a token is invalid.
        anonymous_me = pool.request_once(
            "GET", root_url + "/api/v2/me/", headers=anonymous_headers, response_size_cap=65536
        )
        supplied_me = (
            pool.request_once("GET", root_url + "/api/v2/me/", headers=headers, response_size_cap=65536)
            if token or pair_supplied
            else None
        )
        anon_doc = read_document(anonymous_me)
        supplied_doc = read_document(supplied_me) if supplied_me is not None else {}
        anon_identity = _me_record(anon_doc)
        observe_anonymous_access(
            result,
            anonymous_me,
            source="GET /api/v2/me/",
            operational_read=(
                anon_identity is not None
                and type(anon_identity.get("id")) is int
                and isinstance(anon_identity.get("username"), str)
            ),
        )
        supplied_identity = _me_record(supplied_doc)
        anon_status = anonymous_me.status if clean_auth_response(anonymous_me) else None
        supplied_status = supplied_me.status if clean_auth_response(supplied_me) and supplied_me is not None else None
        protected_baseline = anon_status in (401, 403)
        supplied_identity_valid = (
            supplied_identity is not None
            and type(supplied_identity.get("id")) is int
            and isinstance(supplied_identity.get("username"), str)
        )
        if token and supplied_me is not None:
            identity_access = permission(supplied_me, supplied_identity_valid)
        elif pair_supplied and supplied_me is not None:
            identity_access = permission(
                supplied_me,
                supplied_identity_valid
                and supplied_identity is not None
                and supplied_identity.get("username") == username,
            )
        else:
            identity_access = permission(anonymous_me, anon_identity is not None)
        if not clean_auth_response(supplied_me if token or pair_supplied else anonymous_me):
            identity_access = "unknown"
        result["sources"]["identity_access"] = identity_access
        if token:
            if supplied_status == 401:
                result["auth"] = {"status": "rejected"}
            elif protected_baseline and identity_access == "allowed":
                result["auth"] = {"status": "accepted"}
            else:
                result["auth"] = {"status": "unknown"}
        elif pair_supplied:
            if supplied_status == 401:
                result["auth"] = {"status": "rejected"}
            elif protected_baseline and identity_access == "allowed":
                result["auth"] = {"status": "accepted"}

        count_headers = headers if result["auth"]["status"] == "accepted" else anonymous_headers
        if (not token and (username is None and password is None)) or result["auth"]["status"] == "accepted":
            collector = new_collector("awx", root_url, result, discover_time) if discover or show_inventory else None
            if show_inventory:
                result["objects"] = {}
            for source, count_key, path in _COLLECTIONS:
                state, count, count_response = _read_collection_count(pool, root_url, path, count_headers)
                if not count_headers:
                    observe_anonymous_access(
                        result, count_response, source=f"GET /api/v2/{path}/", operational_read=count is not None
                    )
                result["sources"][source] = state
                if state == "allowed" and count is not None:
                    result["inventory"][count_key] = count
                if collector is not None and state == "allowed" and count is not None:
                    object_rows = SpoolingRecords() if show_inventory else None
                    if object_rows is not None:
                        result["objects"][path] = object_rows
                    object_kind = {
                        "organizations": "organization",
                        "projects": "project",
                        "inventories": "inventory",
                        "job_templates": "job_template",
                    }[path]
                    _discover_collection(
                        collector,
                        pool,
                        root_url,
                        path,
                        count_key,
                        count_headers,
                        count,
                        objects=object_rows,
                        object_kind=object_kind,
                        scan=discover,
                    )
                elif collector is not None:
                    record_unread_source(collector, f"awx_{path}", state)
            if collector is not None:
                summary = collector.result()
                if discover:
                    result["content_discovery"] = summary
                if show_inventory:
                    result["object_inventory"] = {
                        key: summary[key] for key in ("status", "sources", "partial_reasons") if key in summary
                    }
    except _NETWORK_ERRORS:
        return result
    return result


__all__ = ["inspect"]
