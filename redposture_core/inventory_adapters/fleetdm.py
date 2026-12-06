"""Read-only metadata adapter for FleetDM."""

from __future__ import annotations

import json
import re
import sqlite3
import ssl
from collections.abc import Mapping, Sequence
from typing import Any

from ..clients.http_session import HttpSessionPool
from ..discovery_spool import SpoolingRecords
from ..inventory_discovery import new_collector, read_source, record_unread_source
from .common import clean_auth_response, observe_anonymous_access, permission, read_document, version_text

_NETWORK_ERRORS = (OSError, TimeoutError, ssl.SSLError, RuntimeError)
_DISCOVERY_PAGE_SIZE = 100
_FLEET_CONFIG_SECTIONS = (
    "org_info",
    "server_settings",
    "smtp_settings",
    "sso_settings",
    "conditional_access",
    "host_expiry_settings",
    "activity_expiry_settings",
    "features",
    "mdm",
    "client_url",
    "apple_account_provisioning",
    "agent_options",
    "license",
    "logging",
    "vulnerability_settings",
    "gitops",
    "webhook_settings",
    "integrations",
    "update_interval",
    "vulnerabilities",
    "max_software_package_size",
    "staged_upload_available",
    "auth",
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


def _denied(status: int | None) -> bool:
    return status in (401, 403)


def _read_count(pool: HttpSessionPool, url: str, headers: dict[str, str]) -> tuple[str, int | None, int | None, Any]:
    try:
        response = pool.request_once("GET", url, headers=headers, response_size_cap=65536)
    except _NETWORK_ERRORS:
        return "unknown", None, None, None
    if not clean_auth_response(response):
        return "unknown", None, None, response
    document = read_document(response)
    count = document.get("count")
    valid = type(count) is int and count >= 0
    state = permission(response, valid)
    return state, count if state == "allowed" else None, response.status, response


def _fleet_version(document: Mapping[str, Any]) -> str | None:
    version = version_text(document.get("version"))
    revision = document.get("revision")
    if (
        version
        and isinstance(document.get("branch"), str)
        and isinstance(revision, str)
        and re.fullmatch(r"[0-9a-fA-F]{7,64}", revision)
    ):
        return version
    return None


def _usable_token(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and value == value.strip()
        and all(0x21 <= ord(char) <= 0x7E for char in value)
    )


def _valid_fleet_config(value: Any) -> bool:
    """Require typed Fleet config markers before retaining or scanning a DTO."""
    if not isinstance(value, Mapping):
        return False
    org_info = value.get("org_info")
    server_settings = value.get("server_settings")
    integrations = value.get("integrations")
    features = value.get("features")
    return (
        isinstance(org_info, Mapping)
        and isinstance(org_info.get("org_name"), str)
        and isinstance(server_settings, Mapping)
        and isinstance(server_settings.get("server_url"), str)
        and type(server_settings.get("enable_analytics")) is bool
        and isinstance(integrations, Mapping)
        and isinstance(features, Mapping)
    )


def _discover_configuration(
    collector: Any,
    pool: HttpSessionPool,
    base: str,
    headers: dict[str, str],
    *,
    objects: SpoolingRecords | None,
    inventory: dict[str, Any],
    sources: dict[str, str],
    timeout: float,
    scan: bool,
) -> None:
    """Read Fleet's broad config DTO only for explicit inventory/discovery."""
    document = read_source(
        collector,
        pool,
        base,
        "/api/v1/fleet/config",
        source_class="fleet_configuration",
        headers=headers,
        timeout=timeout,
        required_fields=("org_info", "server_settings", "features", "integrations"),
        scan=scan,
        validate=_valid_fleet_config,
    )
    if not isinstance(document, Mapping):
        manifest = getattr(collector, "source_manifest", None)
        access = "unknown"
        if manifest is not None:
            for entry in manifest.result():
                if entry.get("id") == "fleetdm.fleet_configuration" and entry.get("denied", 0) > 0:
                    access = "denied"
                    break
        sources["configuration_access"] = access
        return

    sources["configuration_access"] = "allowed"
    present = [section for section in _FLEET_CONFIG_SECTIONS if section in document]
    inventory["configuration_section_count"] = len(present)
    if objects is not None:
        for section in present:
            objects.append({"type": "configuration_section", "name": section})


def _discover_collection(
    collector: Any,
    pool: HttpSessionPool,
    base: str,
    path: str,
    source: str,
    root_key: str,
    headers: dict[str, str],
    expected_total: int | None,
    *,
    includes_pagination_meta: bool,
    objects: SpoolingRecords | None,
    object_kind: str,
    scan: bool,
) -> None:
    """Fetch computed pages until count and server pagination metadata agree."""
    collector.declare_sources(source)
    if expected_total is None:
        _mark_collection_incomplete(collector, source, source, "count_unavailable")
        return
    if expected_total < 0:
        _mark_collection_incomplete(collector, source, source, "invalid_count")
        return
    total_rows = 0
    page = 0
    seen = _SeenIds()
    try:
        while True:
            if not collector.allowed():
                _mark_collection_incomplete(collector, source, source, "discover_time")
                return
            document = read_source(
                collector,
                pool,
                base,
                f"{path}?page={page}&per_page={_DISCOVERY_PAGE_SIZE}",
                source_class=source,
                headers=headers,
                timeout=float(collector.ctx.args.discover_time),
                required_fields=(root_key, "meta", "count") if includes_pagination_meta else (root_key,),
                scan=False,
            )
            if not isinstance(document, Mapping):
                _mark_collection_incomplete(collector, source, source, "page_unavailable")
                return
            rows = document.get(root_key)
            meta = document.get("meta")
            page_total = document.get("count")
            remaining = expected_total - total_rows
            if (
                (includes_pagination_meta and (type(page_total) is not int or page_total != expected_total))
                or not isinstance(rows, Sequence)
                or isinstance(rows, (str, bytes))
                or len(rows) > _DISCOVERY_PAGE_SIZE
                or len(rows) > remaining
                or (remaining > 0 and not rows)
                or any(not isinstance(row, Mapping) or type(row.get("id")) is not int or row["id"] <= 0 for row in rows)
            ):
                _mark_collection_incomplete(collector, source, source, "invalid_pagination_schema")
                return
            expected_next = total_rows + len(rows) < expected_total
            if includes_pagination_meta and (
                not isinstance(meta, Mapping)
                or type(meta.get("has_next_results")) is not bool
                or type(meta.get("has_previous_results")) is not bool
                or meta.get("has_next_results") != expected_next
                or meta.get("has_previous_results") != (page > 0)
            ):
                _mark_collection_incomplete(collector, source, source, "invalid_pagination_metadata")
                return
            try:
                unique = all(seen.add(row["id"]) for row in rows)
            except sqlite3.Error:
                _mark_collection_incomplete(collector, source, source, "storage_failure")
                return
            if not unique:
                _mark_collection_incomplete(collector, source, source, "repeated_page_objects")
                return
            if rows:
                if objects is not None:
                    for row in rows:
                        safe: dict[str, Any] = {"id": row["id"], "type": object_kind}
                        fields = (
                            ("hostname", "display_name", "platform")
                            if object_kind == "host"
                            else ("name", "platform", "team_id")
                        )
                        for field in fields:
                            value = row.get(field)
                            if isinstance(value, (str, int)) and type(value) is not bool:
                                safe[field] = value
                        objects.append(safe)
                if scan:
                    collector.add(source, rows, charge=False)
            elif expected_total == 0:
                collector.mark_accessible_source()
            total_rows += len(rows)
            if not expected_next:
                return
            page += 1
    finally:
        seen.close()


def _discover_teams(
    collector: Any,
    pool: HttpSessionPool,
    base: str,
    headers: dict[str, str],
    *,
    objects: SpoolingRecords | None,
    scan: bool,
) -> None:
    document = read_source(
        collector,
        pool,
        base,
        "/api/v1/fleet/me",
        source_class="fleet_visible_teams",
        headers=headers,
        timeout=float(collector.ctx.args.discover_time),
        required_fields=("user", "available_teams"),
        scan=False,
    )
    if not isinstance(document, Mapping):
        return
    user, teams = document.get("user"), document.get("available_teams")
    if (
        not isinstance(user, Mapping)
        or type(user.get("id")) is not int
        or not isinstance(teams, list)
        or any(not isinstance(team, Mapping) or type(team.get("id")) is not int or team["id"] <= 0 for team in teams)
    ):
        collector.partial("fleet_visible_teams", "invalid_source_schema")
        return
    if teams:
        if objects is not None:
            for team in teams:
                safe: dict[str, Any] = {"id": team["id"], "type": "team"}
                if isinstance(team.get("name"), str):
                    safe["name"] = team["name"]
                objects.append(safe)
        if scan:
            collector.add("fleet_visible_teams", teams, charge=False)
    else:
        collector.mark_accessible_source()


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
    """Inspect Fleet metadata and optionally stream explicitly requested source DTOs."""
    credentials_supplied = username is not None or password is not None
    result: dict[str, Any] = {
        "status": "unverified",
        "product_version": None,
        "auth": {"status": "anonymous" if not token and not credentials_supplied else "unknown"},
        "auth_required": None,
        "sources": {
            "version_access": "unknown",
            "host_catalog_access": "unknown",
            "team_catalog_access": "unknown",
            "policy_catalog_access": "unknown",
            "configuration_access": "unknown",
        },
        "inventory": {},
    }
    anonymous_headers: dict[str, str] = {}
    root_url = base.rstrip("/")
    temporary_token: str | None = None
    request_headers: dict[str, str] = {"Authorization": "Bearer " + token} if token else {}
    try:

        def login_pair() -> bool:
            nonlocal temporary_token, request_headers
            assert username is not None and password is not None
            login = pool.request_once(
                "POST",
                root_url + "/api/v1/fleet/login",
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                body=json.dumps({"email": username, "password": password}, separators=(",", ":")).encode(),
                response_size_cap=65536,
            )
            login_doc = read_document(login) if clean_auth_response(login) else {}
            login_user = login_doc.get("user")
            candidate = login_doc.get("token")
            if isinstance(candidate, str) and _usable_token(candidate):
                temporary_token = candidate
            if login.status == 401 and clean_auth_response(login):
                result["auth"]["status"] = "rejected"
                return False
            if (
                login.status != 200
                or not isinstance(login_user, Mapping)
                or type(login_user.get("id")) is not int
                or not isinstance(candidate, str)
                or not _usable_token(candidate)
            ):
                return False
            temporary_headers = {"Authorization": "Bearer " + candidate}
            me = pool.request_once(
                "GET", root_url + "/api/v1/fleet/me", headers=temporary_headers, response_size_cap=65536
            )
            me_doc = read_document(me) if clean_auth_response(me) else {}
            me_user = me_doc.get("user")
            same_principal = (
                me.status == 200
                and isinstance(me_user, Mapping)
                and type(me_user.get("id")) is int
                and me_user.get("id") == login_user.get("id")
                and me_user.get("email") == username
                and login_user.get("email") == username
            )
            if not same_principal:
                return False
            request_headers = temporary_headers
            result["auth"]["status"] = "accepted"
            return True

        version_url = root_url + "/api/v1/fleet/version"
        version_response = pool.request_once("GET", version_url, headers=anonymous_headers, response_size_cap=65536)
        anonymous_version = version_response
        version_requires_token = (
            clean_auth_response(version_response) and permission(version_response, False) == "denied"
        )
        if token and version_requires_token:
            version_response = pool.request_once("GET", version_url, headers=request_headers, response_size_cap=65536)
        elif not token and username is not None and username and password is not None and version_requires_token:
            if login_pair():
                version_response = pool.request_once(
                    "GET", version_url, headers=request_headers, response_size_cap=65536
                )
        version_doc = read_document(version_response) if clean_auth_response(version_response) else {}
        version = _fleet_version(version_doc)
        valid_version = version is not None
        result["sources"]["version_access"] = permission(version_response, valid_version)
        if result["sources"]["version_access"] != "allowed" or version is None:
            return result
        result.update(product="fleetdm", status="identified", product_version=version)
        observe_anonymous_access(result, anonymous_version, source="GET /api/v1/fleet/version")
        if token and version_requires_token:
            result["auth"]["status"] = "accepted"

        # If the version endpoint is public, establish Fleet identity before
        # submitting a supplied pair. If it is protected, login is restricted
        # to this explicitly selected origin and typed Fleet metadata is still
        # required before product identification.
        if not token and username is not None and username and password is not None:
            if not version_requires_token:
                login_pair()

        # For a supplied token, identity is established only when it was
        # necessary for the typed version endpoint or when a protected count
        # proves it against an anonymous denial below.
        host_count_url = root_url + "/api/v1/fleet/hosts/count?page=0&per_page=1"
        anonymous_state, anonymous_value, anonymous_status, anonymous_count = _read_count(
            pool, host_count_url, anonymous_headers
        )
        observe_anonymous_access(
            result,
            anonymous_count,
            source="GET /api/v1/fleet/hosts/count",
            operational_read=anonymous_value is not None,
        )
        host_state, host_value = anonymous_state, anonymous_value
        if anonymous_state != "allowed" and (token or result["auth"]["status"] == "accepted"):
            token_state, token_value, token_status, _ = _read_count(pool, host_count_url, request_headers)
            host_state, host_value = token_state, token_value
            if token_state == "allowed" and _denied(anonymous_status):
                result["auth"]["status"] = "accepted"
            elif token_status == 401:
                result["auth"]["status"] = "rejected"
        result["sources"]["host_catalog_access"] = host_state
        if host_state == "allowed" and host_value is not None:
            result["inventory"]["host_count"] = host_value

        policy_url = root_url + "/api/v1/fleet/policies/count"
        policy_state, policy_count, _, anonymous_policy = _read_count(pool, policy_url, anonymous_headers)
        observe_anonymous_access(
            result,
            anonymous_policy,
            source="GET /api/v1/fleet/policies/count",
            operational_read=policy_count is not None,
        )
        if policy_state != "allowed" and result["auth"]["status"] == "accepted":
            policy_state, policy_count, _, _ = _read_count(pool, policy_url, request_headers)
        result["sources"]["policy_catalog_access"] = policy_state
        if policy_state == "allowed" and policy_count is not None:
            result["inventory"]["policy_count"] = policy_count

        if result["auth"]["status"] == "accepted":
            me = pool.request_once(
                "GET", root_url + "/api/v1/fleet/me", headers=request_headers, response_size_cap=65536
            )
            me_doc = read_document(me)
            teams = me_doc.get("available_teams")
            user = me_doc.get("user")
            valid_teams = (
                me.status == 200
                and isinstance(user, Mapping)
                and type(user.get("id")) is int
                and isinstance(teams, list)
                and all(isinstance(team, Mapping) and type(team.get("id")) is int and team["id"] > 0 for team in teams)
            )
            result["sources"]["team_catalog_access"] = permission(me, valid_teams)
            if result["sources"]["team_catalog_access"] == "allowed" and isinstance(teams, list):
                result["inventory"]["visible_team_count"] = len(teams)

        if (discover or show_inventory) and (result["auth"]["status"] in {"accepted", "anonymous"}):
            collector = new_collector("fleetdm", root_url, result, discover_time)
            if show_inventory:
                result["objects"] = {}
            if result["sources"]["host_catalog_access"] == "allowed":
                host_objects = SpoolingRecords() if show_inventory else None
                if host_objects is not None:
                    result["objects"]["fleet_hosts"] = host_objects
                _discover_collection(
                    collector,
                    pool,
                    root_url,
                    "/api/v1/fleet/hosts",
                    "fleet_hosts",
                    "hosts",
                    request_headers if result["auth"]["status"] == "accepted" else anonymous_headers,
                    result["inventory"].get("host_count"),
                    includes_pagination_meta=False,
                    objects=host_objects,
                    object_kind="host",
                    scan=discover,
                )
            else:
                record_unread_source(collector, "fleet_hosts", result["sources"]["host_catalog_access"])
            if result["sources"]["policy_catalog_access"] == "allowed":
                policy_objects = SpoolingRecords() if show_inventory else None
                if policy_objects is not None:
                    result["objects"]["fleet_policies"] = policy_objects
                _discover_collection(
                    collector,
                    pool,
                    root_url,
                    "/api/v1/fleet/global/policies",
                    "fleet_policies",
                    "policies",
                    request_headers if result["auth"]["status"] == "accepted" else anonymous_headers,
                    result["inventory"].get("policy_count"),
                    includes_pagination_meta=True,
                    objects=policy_objects,
                    object_kind="policy",
                    scan=discover,
                )
            else:
                record_unread_source(collector, "fleet_policies", result["sources"]["policy_catalog_access"])
            if result["auth"]["status"] == "accepted" and result["sources"]["team_catalog_access"] == "allowed":
                team_objects = SpoolingRecords() if show_inventory else None
                if team_objects is not None:
                    result["objects"]["fleet_teams"] = team_objects
                _discover_teams(
                    collector,
                    pool,
                    root_url,
                    request_headers,
                    objects=team_objects,
                    scan=discover,
                )
            if show_inventory:
                config_objects = SpoolingRecords()
                result["objects"]["fleet_configuration"] = config_objects
            else:
                config_objects = None
            _discover_configuration(
                collector,
                pool,
                root_url,
                request_headers if result["auth"]["status"] == "accepted" else anonymous_headers,
                objects=config_objects,
                inventory=result["inventory"],
                sources=result["sources"],
                timeout=discover_time,
                scan=discover,
            )
            summary = collector.result()
            if discover:
                result["content_discovery"] = summary
            if show_inventory:
                result["object_inventory"] = {
                    key: summary[key] for key in ("status", "sources", "partial_reasons") if key in summary
                }
    except _NETWORK_ERRORS:
        return result
    finally:
        if temporary_token is not None:
            try:
                logout = pool.request_once(
                    "POST",
                    root_url + "/api/v1/fleet/logout",
                    headers={"Authorization": "Bearer " + temporary_token},
                    response_size_cap=65536,
                )
                result["auth"]["session_cleanup"] = "requested" if logout.status == 200 else "unconfirmed"
            except _NETWORK_ERRORS:
                result["auth"]["session_cleanup"] = "unconfirmed"
    return result


__all__ = ["inspect"]
