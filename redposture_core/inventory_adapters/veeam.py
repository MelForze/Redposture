"""Read-only inventory for an explicitly selected VBR 13 REST endpoint."""

from __future__ import annotations

import http.client
import re
import sqlite3
import tempfile
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlencode

from ..clients.http_session import HttpSessionPool
from ..discovery_spool import SpoolingRecords
from ..inventory_discovery import new_collector, read_source
from .common import clean_auth_response, observe_anonymous_access, permission, read_document, version_text
from .veeam_identity import read_swagger_identity

_API_HEADER = {"x-api-version": "1.3-rev2", "Accept": "application/json"}
_SERVER = "/api/v1/serverInfo"
_COLLECTIONS = (
    ("repositories", "/api/v1/backupInfrastructure/repositories", "visible_repository_count"),
    ("backups", "/api/v1/backups", "visible_backup_count"),
)
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\Z")
_BUILD = re.compile(r"13\.[0-9]+\.[0-9]+\.[0-9]+\Z")
_DISCOVERY_PAGE_SIZE = 100


class _DiskUniqueIDs:
    def __init__(self) -> None:
        self._temporary = tempfile.TemporaryDirectory(prefix="veeam-inventory-seen-")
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


def _read_catalog(
    collector: Any,
    pool: HttpSessionPool,
    base: str,
    path: str,
    source: str,
    headers: dict[str, str],
    expected_total: int | None,
    *,
    discover: bool,
) -> tuple[SpoolingRecords | None, bool]:
    skip = 0
    total: int | None = None
    objects: SpoolingRecords = SpoolingRecords()
    seen = _DiskUniqueIDs()

    def incomplete(reason: str) -> tuple[SpoolingRecords | None, bool]:
        collector.partial(source, reason)
        manifest = getattr(collector, "source_manifest", None)
        manifest_source = f"{collector.module}.{source}"
        if manifest is not None:
            manifest.declare(manifest_source)
            manifest.finish(manifest_source, complete=False)
        return (objects if len(objects) else None), False

    try:
        while collector.allowed():
            request_path = f"{path}?limit={_DISCOVERY_PAGE_SIZE}&skip={skip}"

            def validate(document: Any, current_skip: int = skip) -> bool:
                nonlocal total
                if not isinstance(document, Mapping):
                    return False
                page = document.get("pagination")
                rows = document.get("data")
                if not isinstance(page, Mapping) or not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)):
                    return False
                current_total, count = page.get("total"), page.get("count")
                page_skip, page_limit = page.get("skip"), page.get("limit")
                if (
                    type(current_total) is not int
                    or current_total < 0
                    or type(count) is not int
                    or type(page_skip) is not int
                    or type(page_limit) is not int
                    or not 1 <= page_limit <= _DISCOVERY_PAGE_SIZE
                    or page_skip != current_skip
                    or count != len(rows)
                    or len(rows) != min(page_limit, max(0, current_total - current_skip))
                    or (total is not None and current_total != total)
                    or (current_skip == 0 and expected_total is not None and current_total != expected_total)
                ):
                    return False
                total = current_total
                for item in rows:
                    if (
                        not isinstance(item, Mapping)
                        or not isinstance(item.get("id"), str)
                        or not item["id"]
                        or not isinstance(item.get("name"), str)
                    ):
                        return False
                try:
                    return seen.add_page(item["id"] for item in rows)
                except (KeyError, TypeError):
                    return False

            document = read_source(
                collector,
                pool,
                base,
                request_path,
                source_class=source,
                headers=headers,
                timeout=float(getattr(pool, "timeout", 10.0)),
                required_fields=("data", "pagination"),
                scan=discover,
                validate=validate,
            )
            if not isinstance(document, Mapping):
                return incomplete("source_read_incomplete")
            rows = document.get("data")
            page = document.get("pagination")
            if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)) or not isinstance(page, Mapping):
                return incomplete("invalid_pagination_schema")
            if not rows:
                if total == 0:
                    return objects, True
                return incomplete("invalid_pagination_schema")
            for item in rows:
                safe = {"id": item["id"], "name": item["name"]}
                if isinstance(item.get("type"), str):
                    safe["type"] = item["type"]
                objects.append(safe)
            skip += len(rows)
            if total is not None and skip >= total:
                return (objects, True) if skip == total else incomplete("invalid_pagination_schema")
        return incomplete("discover_time")
    finally:
        seen.close()


def _safe_bearer(value: Any) -> str | None:
    if (
        isinstance(value, str)
        and 0 < len(value) <= 16384
        and value.isascii()
        and all(0x21 <= ord(character) <= 0x7E for character in value)
    ):
        return value
    return None


def _login(
    base: str,
    pool: HttpSessionPool,
    username: str,
    password: str,
) -> tuple[str | None, str | None, int]:
    response = pool.request_once(
        "POST",
        base + "/api/oauth2/token",
        headers={
            "x-api-version": "1.3-rev2",
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        body=urlencode({"grant_type": "Password", "username": username, "password": password}).encode(),
        response_size_cap=65536,
    )
    document = read_document(response) if clean_auth_response(response) else {}
    access = _safe_bearer(document.get("access_token"))
    valid = (
        access is not None
        and isinstance(document.get("token_type"), str)
        and document["token_type"].casefold() == "bearer"
        and type(document.get("expires_in")) is int
        and document["expires_in"] > 0
    )
    return access if valid else None, access, response.status if clean_auth_response(response) else 0


def _logout(base: str, pool: HttpSessionPool, access: str) -> str:
    try:
        response = pool.request_once(
            "POST",
            base + "/api/oauth2/logout",
            headers={**_API_HEADER, "Authorization": "Bearer " + access},
            body=None,
            response_size_cap=4096,
        )
    except Exception:
        return "unknown"
    if not clean_auth_response(response):
        return "unknown"
    return "allowed" if response.status == 200 else "unknown"


def _identity_build(response: Any) -> str | None:
    document = read_document(response)
    build = version_text(document.get("buildVersion"))
    installation = document.get("vbrId")
    if (
        build
        and _BUILD.fullmatch(build)
        and isinstance(installation, str)
        and _UUID.fullmatch(installation)
        and document.get("platform") in ("Windows", "Linux")
    ):
        return build
    return None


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
    # https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Service/index.html
    anonymous = pool.request_once("GET", base + _SERVER, headers=_API_HEADER, response_size_cap=65536)
    result: dict[str, Any] = {
        "status": "unverified",
        "product_version": None,
        "auth": {"status": "unknown"},
        "auth_required": None,
        "inventory": {},
        "sources": {"server_info": "unknown"},
    }
    session_access: str | None = None
    issued_access: str | None = None
    login_status: int | None = None
    anonymous_build = _identity_build(anonymous)
    try:
        candidate_headers = {**_API_HEADER, "Authorization": "Bearer " + token} if token else _API_HEADER
        response = (
            pool.request_once("GET", base + _SERVER, headers=candidate_headers, response_size_cap=65536)
            if token
            else anonymous
        )
        if (
            token is None
            and username is not None
            and password is not None
            and (anonymous_build is not None or anonymous.status in (401, 403))
            and clean_auth_response(anonymous)
        ):
            access, session_access, login_status = _login(base, pool, username, password)
            if access is not None:
                issued_access = access
                result["sources"]["password_grant"] = "allowed"
                if anonymous_build is None:
                    response = pool.request_once(
                        "GET",
                        base + _SERVER,
                        headers={**_API_HEADER, "Authorization": "Bearer " + access},
                        response_size_cap=65536,
                    )
                if response.status in (401, 403) and clean_auth_response(response):
                    result["auth"]["reason"] = "VBR identity access denied"
            elif login_status in (401, 403):
                result["sources"]["password_grant"] = "denied"
            else:
                result["sources"]["password_grant"] = "unknown"

        selected_build = _identity_build(response)
        build = selected_build or anonymous_build
        typed_identity = build is not None
        result["sources"]["server_info"] = permission(response, selected_build is not None)
        swagger: dict[str, str] | None = None
        if not typed_identity:
            if (
                clean_auth_response(anonymous)
                and anonymous.status in (401, 403)
                and clean_auth_response(response)
                and response.status in (401, 403)
            ):
                result["sources"]["swagger_identity"] = "unknown"
                swagger = read_swagger_identity(base, pool)
                if swagger is not None:
                    result["sources"]["swagger_identity"] = "allowed"
                    result["swagger_identity"] = swagger
            if swagger is None:
                return result

        token_verified = bool(
            selected_build is not None
            and token is not None
            and clean_auth_response(anonymous)
            and anonymous.status in (401, 403)
        )
        if token is not None:
            headers = candidate_headers
        elif issued_access is not None:
            headers = {**_API_HEADER, "Authorization": "Bearer " + issued_access}
        else:
            headers = _API_HEADER

        # Finish small metadata and credential preflights before constructing
        # the discovery collector: its access scope is immutable once created.
        catalog_sources: list[tuple[str, str, int | None, bool, str]] = []
        anonymous_reads: list[tuple[Any, str, bool]] = []
        token_verification_source: str | None = None
        for source, path, field in _COLLECTIONS:
            catalog_response = pool.request_once(
                "GET", base + path + "?limit=1", headers=headers, response_size_cap=65536
            )
            document = read_document(catalog_response)
            page, rows = document.get("pagination"), document.get("data")
            total = page.get("total") if isinstance(page, dict) else None
            count = page.get("count") if isinstance(page, dict) else None
            valid = (
                type(total) is int
                and type(count) is int
                and isinstance(rows, list)
                and 0 <= count == len(rows) == min(1, total)
                and all(isinstance(row, dict) for row in rows)
            )
            state = permission(catalog_response, valid)
            result["sources"][source] = state
            if "Authorization" not in headers:
                anonymous_reads.append((catalog_response, path, valid))
            if valid:
                result["inventory"][field] = total
                if (token is not None and not token_verified) or (
                    issued_access is not None and anonymous_build is not None
                ):
                    try:
                        comparison = pool.request_once(
                            "GET", base + path + "?limit=1", headers=_API_HEADER, response_size_cap=65536
                        )
                    except (OSError, http.client.HTTPException, ValueError, RuntimeError):
                        comparison = None
                    if comparison is not None and clean_auth_response(comparison) and comparison.status in (401, 403):
                        if token is not None:
                            token_verified = True
                            token_verification_source = "GET " + path
                        anonymous_reads.append((comparison, path, False))
                    else:
                        if comparison is not None:
                            comparison_doc = read_document(comparison)
                            comparison_page, comparison_rows = (
                                comparison_doc.get("pagination"),
                                comparison_doc.get("data"),
                            )
                            comparison_total = (
                                comparison_page.get("total") if isinstance(comparison_page, dict) else None
                            )
                            comparison_count = (
                                comparison_page.get("count") if isinstance(comparison_page, dict) else None
                            )
                            comparison_valid = (
                                type(comparison_total) is int
                                and type(comparison_count) is int
                                and isinstance(comparison_rows, list)
                                and 0 <= comparison_count == len(comparison_rows) == min(1, comparison_total)
                                and all(isinstance(row, dict) for row in comparison_rows)
                            )
                            anonymous_reads.append((comparison, path, comparison_valid))
                        if token is not None:
                            result["auth"]["reason"] = (
                                "transport_error"
                                if not clean_auth_response(comparison)
                                else "anonymous_access_not_distinguished"
                            )
            catalog_sources.append((source, path, total, valid, state))

        oauth_runtime = bool(
            issued_access is not None
            and response is not anonymous
            and clean_auth_response(response)
            and response.status == 403
        )
        # A published API definition alone can be hosted on a static server.
        # Require a matching live API read or a newly issued OAuth session.
        if not typed_identity and not oauth_runtime and not any(row[3] for row in catalog_sources):
            return result
        result.update(
            product="veeam",
            status="identified",
            product_version=build if typed_identity else None,
            version_source=(
                "server_info.buildVersion"
                if selected_build is not None
                else "anonymous_server_info.buildVersion"
                if anonymous_build is not None
                else "swagger_identity_build_unknown"
            ),
        )
        if swagger is not None:
            result["inventory"]["supported_api_version"] = swagger["api_revision"]
            result["product_identity_source"] = swagger["source"]
        observe_anonymous_access(result, anonymous, source="GET " + _SERVER)
        for public_response, path, valid in anonymous_reads:
            observe_anonymous_access(result, public_response, source="GET " + path, operational_read=valid)
        if token_verified or (issued_access is not None and (typed_identity or oauth_runtime)):
            result["auth"]["status"] = "accepted"
            result["auth"].pop("reason", None)
            if token_verification_source:
                result["auth"]["verification_source"] = token_verification_source
        elif token is None and login_status == 401:
            result["auth"]["status"] = "rejected"
        elif token is not None and clean_auth_response(response) and response.status == 401:
            result["auth"]["status"] = "rejected"
        elif token is None and username is None and password is None:
            result["auth"]["status"] = "anonymous"

        collector = new_collector("veeam", base, result, discover_time) if discover or show_inventory else None
        objects: dict[str, SpoolingRecords] = {}
        if collector is not None:
            for source, path, total, valid, source_state in catalog_sources:
                catalog_source = f"veeam_{source}_catalog"
                if valid:
                    catalog, complete = _read_catalog(
                        collector,
                        pool,
                        base,
                        path,
                        catalog_source,
                        headers,
                        total,
                        discover=discover,
                    )
                    manifest = getattr(collector, "source_manifest", None)
                    manifest_row: dict[str, Any] = (
                        next((row for row in manifest.result() if row.get("id") == f"veeam.{catalog_source}"), {})
                        if manifest is not None
                        else {}
                    )
                    state = (
                        "allowed"
                        if complete
                        else "denied"
                        if manifest_row.get("denied", 0) and not manifest_row.get("read", 0)
                        else "unknown"
                    )
                    if catalog is not None and show_inventory:
                        objects[source] = catalog
                else:
                    catalog = None
                    state = source_state
                    collector.partial(catalog_source, "access_denied" if state == "denied" else "source_not_confirmed")
                result["sources"][catalog_source] = state
        if show_inventory:
            result["objects"] = objects
        if collector is not None:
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
        if session_access is not None:
            result["sources"]["session_cleanup"] = _logout(base, pool, session_access)
