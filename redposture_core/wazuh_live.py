"""Read-only Wazuh component inventory and advisory matching."""

from __future__ import annotations

import copy
import json
import math
import re
import sys
from argparse import Namespace
from collections.abc import Mapping
from io import StringIO
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from . import wazuh_inventory
from .clients.http_session import HttpSessionPool
from .console import Console
from .cve import enumerate_record, load_catalog, render_finding_lines
from .inventory_adapters.common import clean_auth_response, observe_anonymous_access, record_auth_required
from .inventory_credentials import credential_runs
from .inventory_discovery import finish_discovery, new_collector, read_source, target_discovery_budget
from .inventory_output import emit_report, render_marker, render_target_prefix
from .network_proxy import parse_proxy_config
from .rendering import sanitize_report_payload
from .scheduler import BoundedScheduler
from .targeting import TargetParsePolicy, parse_scan_target_specs
from .wazuh_dashboard import read_dashboard
from .wazuh_http import access_state, basic_auth, read_object

_VERSION = re.compile(r"v?\d+(?:\.\d+){1,3}(?:[-+][A-Za-z0-9.-]+)?\Z")
_PORTS = {"manager": 55000, "indexer": 9200}


def _version(value: Any) -> str | None:
    return value if isinstance(value, str) and _VERSION.fullmatch(value) else None


def _first_item(doc: Mapping[str, Any]) -> Mapping[str, Any]:
    data = doc.get("data")
    items = data.get("affected_items") if isinstance(data, Mapping) else None
    return items[0] if isinstance(items, list) and items and isinstance(items[0], Mapping) else {}


def _manager(
    base: str,
    pool: HttpSessionPool,
    username: str | None,
    password: str | None,
    *,
    discover: bool = False,
    discover_time: float = 900.0,
    show_inventory: bool = False,
) -> dict[str, Any]:
    login_status = None
    login_verified = False
    session = None
    if username is not None and password is not None:
        login = pool.request_once(
            "POST",
            base + "/security/user/authenticate?raw=false",
            headers=basic_auth(username, password),
            response_size_cap=65536,
        )
        login_status = login.status
        login_verified = clean_auth_response(login)
        data = read_object(login).get("data") if login_verified else None
        token = data.get("token") if isinstance(data, Mapping) else None
        if (
            isinstance(token, str)
            and token
            and token.isascii()
            and token.isprintable()
            and not any(char.isspace() for char in token)
        ):
            session = {"Authorization": "Bearer " + token}

    root = pool.request_once("GET", base + "/", headers=session, response_size_cap=65536)
    root_doc: Mapping[str, Any] = read_object(root)
    wrapped = root_doc.get("data")
    if type(root_doc.get("error")) is int and root_doc["error"] == 0 and isinstance(wrapped, Mapping):
        root_doc = wrapped
    result: dict[str, Any] = {
        "surface": "manager",
        "status": "unverified",
        "http_status": root.status,
        "auth": {"status": "unknown"},
        "auth_required": None,
    }
    if root_doc.get("title") not in ("Wazuh API", "Wazuh API REST"):
        return result

    info = pool.request_once("GET", base + "/manager/info", headers=session, response_size_cap=65536)
    details = _first_item(read_object(info))
    api_version = _version(root_doc.get("api_version"))
    package_version = _version(details.get("version"))
    if api_version is None and package_version is None:
        return result

    result.update(
        status="identified", product="wazuh.manager", api_version=api_version, product_version=package_version
    )
    auth = result["auth"]
    inventory: dict[str, Any] = {
        "manager_info_access": access_state(info.status, bool(details)),
    }
    result["inventory"] = inventory
    if session is None:
        observe_anonymous_access(result, info, source="GET /manager/info", operational_read=package_version is not None)
    if session:
        response = pool.request_once("GET", base + "/security/users/me", headers=session, response_size_cap=65536)
        identity = _first_item(read_object(response)) if clean_auth_response(response) else {}
        if identity.get("username") == username:
            auth.update(status="accepted", principal=username)
            roles = identity.get("roles")
            if isinstance(roles, list):
                inventory["roles"] = [role for role in roles if type(role) is int]
        else:
            auth.update(reason="current_principal_unverified")
        auth["session_cleanup"] = "token_expires_server_side"
    elif username is None:
        auth.update(status="anonymous")
    elif login_status == 401 and login_verified:
        auth.update(status="rejected", http_status=login_status)
    elif login_status is not None:
        auth.update(http_status=login_status)

    if username is None or auth["status"] == "accepted":
        response = pool.request_once(
            "GET", base + "/agents?limit=1&select=id", headers=session, response_size_cap=65536
        )
        doc = read_object(response).get("data")
        total = doc.get("total_affected_items") if isinstance(doc, Mapping) else None
        valid = type(total) is int and total >= 0
        inventory["agent_catalog_access"] = access_state(response.status, valid)
        if valid:
            inventory["visible_agent_count"] = total
        if session is None:
            observe_anonymous_access(result, response, source="GET /agents?limit=1&select=id", operational_read=valid)
    if discover or show_inventory:
        collector = new_collector("wazuh", base, result, discover_time)
        if discover:
            collector.declare_sources("manager_configuration")
        if show_inventory:
            collector.declare_sources("agent_inventory")
        if username is None or auth["status"] == "accepted":
            if discover:
                read_source(
                    collector,
                    pool,
                    base,
                    "/manager/configuration",
                    source_class="manager_configuration",
                    headers=session or {},
                    timeout=pool.timeout,
                    required_fields=("data", "error"),
                    validate=lambda value: (
                        type(value.get("error")) is int
                        and value["error"] == 0
                        and isinstance(value.get("data"), Mapping)
                    ),
                )
            if show_inventory:
                row_objects = result.setdefault("objects", {})
                row_objects["agents"] = wazuh_inventory.agents(collector, pool, base, session or {})
        else:
            collector.partial("manager", "authentication_unverified")
        if discover:
            finish_discovery(result, collector)
        if show_inventory:
            wazuh_inventory.finish_inventory(result, collector)
    return result


def _indexer(
    base: str,
    pool: HttpSessionPool,
    username: str | None,
    password: str | None,
    *,
    discover: bool = False,
    discover_time: float = 900.0,
    show_inventory: bool = False,
) -> dict[str, Any]:
    headers = basic_auth(username, password) if username is not None and password is not None else None
    response = pool.request_once("GET", base + "/", headers=headers, response_size_cap=65536)
    root = read_object(response)
    version = root.get("version")
    number = _version(version.get("number")) if isinstance(version, Mapping) else None
    distribution = version.get("distribution") if isinstance(version, Mapping) else None
    marker = root.get("tagline")
    result: dict[str, Any] = {
        "surface": "indexer",
        "status": "unverified",
        "http_status": response.status,
        "auth": {"status": "unknown"},
        "auth_required": None,
    }
    if number is None or not (
        distribution == "opensearch" or marker == "The OpenSearch Project: https://opensearch.org/"
    ):
        return result

    result.update(
        status="identified",
        product="opensearch",
        identity_basis="user_selected_component",
        wazuh_distribution_confirmed=False,
        # Compatibility mode can emit 7.10.2. Do not match that number as an
        # OpenSearch release or treat an OpenSearch version as a Wazuh version.
        reported_engine_version=number,
        opensearch_version=number if distribution == "opensearch" and not number.startswith("7.") else None,
    )
    auth = result["auth"]
    inventory: dict[str, Any] = {}
    result["inventory"] = inventory
    if headers:
        url = base + "/_plugins/_security/authinfo"
        response = pool.request_once("GET", url, headers=headers, response_size_cap=65536)
        identity = read_object(response) if clean_auth_response(response) else {}
        if identity.get("user_name") != username:
            auth.update(reason="current_principal_unverified", http_status=response.status)
            return result
        anonymous = pool.request_once("GET", url, response_size_cap=65536)
        if anonymous.status not in (401, 403) or not clean_auth_response(anonymous):
            auth.update(reason="anonymous_access_not_distinguished")
            return result
        observe_anonymous_access(result, anonymous, source="GET /_plugins/_security/authinfo")
        auth.update(status="accepted", principal=username)
        roles = identity.get("roles")
        if isinstance(roles, list):
            inventory["roles"] = [role for role in roles if isinstance(role, str)]
    else:
        auth.update(status="anonymous")

    health = pool.request_once("GET", base + "/_cluster/health", headers=headers, response_size_cap=65536)
    metadata = read_object(health)
    state = metadata.get("status")
    nodes = metadata.get("number_of_nodes")
    valid = state in ("green", "yellow", "red") and type(nodes) is int and nodes >= 0
    inventory["cluster_health_access"] = access_state(health.status, valid)
    if valid:
        inventory.update(cluster_health=state, nodes=nodes)
    if not headers:
        observe_anonymous_access(result, health, source="GET /_cluster/health", operational_read=valid)
    if discover or show_inventory:
        collector = new_collector("wazuh", base, result, discover_time)
        for path, source in (
            ("/_cluster/settings?include_defaults=true", "cluster_settings"),
            ("/_nodes/settings", "node_settings"),
            ("/_ingest/pipeline", "ingest_pipelines"),
            ("/_snapshot/_all", "snapshot_repositories"),
        ):
            if discover:
                read_source(
                    collector, pool, base, path, source_class=source, headers=headers or {}, timeout=pool.timeout
                )
        if show_inventory:
            result.setdefault("objects", {})["indices"] = wazuh_inventory.indices(collector, pool, base, headers or {})
            wazuh_inventory.finish_inventory(result, collector)
        if discover:
            finish_discovery(result, collector)
    return result


_READERS = {"manager": _manager, "indexer": _indexer, "dashboard": read_dashboard}


def _audit(base: str, args: Namespace, proxy: Any) -> dict[str, Any]:
    def read(surface: str, *, supplied: bool) -> dict[str, Any]:
        pool = HttpSessionPool(timeout=args.timeout, insecure=args.insecure, ca_file=args.tls_ca, proxy=proxy)
        try:
            options: dict[str, Any] = {}
            if getattr(args, "discover", False):
                options = {"discover": True, "discover_time": args.discover_time}
            if getattr(args, "show_inventory", False):
                options["show_inventory"] = True
                options["discover_time"] = args.discover_time
            result = _READERS[surface](
                base, pool, args.username if supplied else None, args.password if supplied else None, **options
            )
            return result
        finally:
            pool.close()

    if args.surface == "auto":
        row: dict[str, Any] = {"surface": "auto", "status": "unverified", "auth": {"status": "unknown"}}
        for surface in ("manager", "dashboard"):
            anonymous = read(surface, supplied=False)
            if anonymous["status"] == "identified":
                row = anonymous
                if args.username is not None:
                    authenticated = read(surface, supplied=True)
                    if authenticated["status"] == "identified":
                        row = authenticated
                    else:
                        row["auth"] = authenticated["auth"]
                    record_auth_required(
                        row,
                        anonymous.get("auth_required"),
                        source=anonymous.get("auth_required_evidence", {}).get("source", "anonymous component read"),
                    )
                break
            if args.username is not None:
                authenticated = read(surface, supplied=True)
                if authenticated["status"] == "identified":
                    row = authenticated
                    break
    else:
        row = read(args.surface, supplied=True)

    endpoint = urlsplit(base)
    row.update(target=base, host=endpoint.hostname, port=endpoint.port)
    row.setdefault("auth_required", None)
    if args.username is not None:
        row["credential_attempts"] = [
            {
                "username": args.username,
                "password": args.password,
                "status": row["auth"]["status"],
                **({"reason": row["auth"]["reason"]} if row["auth"].get("reason") else {}),
            }
        ]
    if args.enum_cve:
        accepted = row["auth"]["status"] == "accepted"
        row["provided_credentials_ok"] = accepted
        row["cve_enumeration"] = enumerate_record(
            "wazuh",
            row,
            catalog=load_catalog(),
            confirmed=row["status"] == "identified",
            credentials_provided=accepted,
        )
    return row


def _render(report: Mapping[str, Any], fmt: str, *, color: bool) -> str:
    if fmt == "json":
        return json.dumps(report, ensure_ascii=True, indent=2) + "\n"

    console = Console(no_color=not color)
    color_stream = StringIO()

    def paint(text: str, shade: str, stream: Any = color_stream) -> str:
        return console._paint(text, shade, stream)

    def heading(text: str, shade: str) -> str:
        return render_marker(text, shade, console=console, stream=color_stream)

    lines: list[str] = []
    for row in report["targets"]:
        host, port = row["host"], row["port"]
        plain_prefix = f"WAZUH\t{host}\t{port}\t "
        prefix = render_target_prefix("WAZUH", host, port, console=console, stream=color_stream)
        label = {
            "wazuh.manager": "Wazuh API",
            "wazuh.dashboard": "Wazuh Dashboard",
            "opensearch": "OpenSearch API (Wazuh Indexer candidate)",
        }.get(row.get("product"), "Unknown Wazuh component")
        version = row.get("product_version") or row.get("reported_engine_version") or "unknown"
        required = row.get("auth_required")
        required_shade = "bright_green" if required is True else "true_red" if required is False else "orange"
        lines.append(
            prefix
            + heading(f"[*] {sanitize_report_payload(str(label))}", "white")
            + " "
            + paint(
                f"(auth required:{required if isinstance(required, bool) else 'unknown'})", required_shade, color_stream
            )
            + " ("
            + paint("version:" + sanitize_report_payload(str(version)), "orange", color_stream)
            + ")"
        )
        for attempt in row.get("credential_attempts", []):
            state = attempt["status"]
            mark, shade = {"accepted": ("[+]", "bright_green"), "rejected": ("[-]", "true_red")}.get(
                state, ("[*]", "cyan")
            )
            pair = attempt["username"]
            if "password" in attempt:
                pair += ":" + attempt["password"]
            pair = sanitize_report_payload(pair)
            pair_shade = "true_red" if state == "accepted" else "white"
            line = prefix + paint(mark, shade, color_stream) + " " + paint(pair, pair_shade, color_stream)
            if state not in {"accepted", "rejected"}:
                reason = sanitize_report_payload(
                    str(attempt.get("reason") or "identity_not_verified").replace("_", " ")
                )
                line += " " + paint(f"(unverified:{reason})", "orange", color_stream)
            lines.append(line)
        for field, value in row.get("inventory", {}).items():
            label = {
                "manager_info_access": "Manager Information",
                "agent_catalog_access": "Agent Catalog",
                "visible_agent_count": "Visible Agents",
                "cluster_health_access": "Cluster Health",
                "nodes": "Nodes",
            }.get(field, field.replace("_", " ").capitalize())
            section = heading(f"[*] {sanitize_report_payload(label)}", "white")
            if field.endswith("_access"):
                shade = {"allowed": "true_red", "denied": "bright_green"}.get(value, "orange")
                state = {"allowed": "True", "denied": "False"}.get(value, "unknown")
                lines.append(prefix + section + " " + paint(f"(read:{state})", shade, color_stream))
            elif type(value) is int:
                lines.append(
                    prefix
                    + section
                    + " "
                    + paint(f"(count:{value})", "true_red" if value else "bright_green", color_stream)
                )
        cve = row.get("cve_enumeration")
        if cve:
            for line in render_finding_lines(row, label="WAZUH", host=host, port=port):
                body = line.removeprefix(plain_prefix)
                shade = (
                    "white"
                    if body == "[*] CVE's Enumeration"
                    else "true_red"
                    if " confirmed (" in body
                    else "bright_green"
                    if " check negative " in body
                    else "orange"
                )
                lines.append(prefix + heading(sanitize_report_payload(body), shade))
            if not cve["findings"]:
                status = sanitize_report_payload(str(cve["status"]))
                lines.append(
                    prefix
                    + heading("[*] CVE Enumeration", "white")
                    + " ("
                    + paint(
                        "status:" + status,
                        "bright_green" if status in {"complete", "assessed", "no_matches"} else "orange",
                        color_stream,
                    )
                    + ") ("
                    + paint("matches:0", "bright_green", color_stream)
                    + ")"
                )
    return "\n".join(lines) + "\n"


def _bases(args: Namespace) -> list[str]:
    specs = parse_scan_target_specs(args.targets, policy=TargetParsePolicy())
    bases: dict[str, None] = {}
    for spec in specs:
        raw = spec.raw or spec.host
        # Use structured parser fields so IPv6 literals never need to be
        # reparsed as an authority without brackets.
        if "://" in raw:
            supplied = urlsplit(raw)
            if supplied.username is not None or supplied.password is not None:
                raise ValueError("URL credentials are unsupported")
        scheme = spec.scheme or "https"
        if scheme not in ("http", "https") or spec.query or spec.fragment:
            raise ValueError("use an HTTP(S) origin or base path without query or fragment")
        port = spec.explicit_port or _PORTS.get(args.surface, 80 if scheme == "http" else 443)
        host = f"[{spec.host}]" if ":" in spec.host else spec.host
        bases[urlunsplit((scheme, f"{host}:{port}", spec.path.rstrip("/"), "", ""))] = None
    return list(bases)


def run_wazuh(args: Namespace, logger: Any) -> int:
    del logger
    try:
        if (args.username is None) != (args.password is None):
            raise ValueError("--username and --password must be supplied together")
        if args.username is not None and (not args.username or ":" in args.username):
            raise ValueError("--username must be nonempty and cannot contain ':'")
        if not math.isfinite(args.timeout) or args.timeout <= 0 or args.workers < 1:
            raise ValueError("timeout and worker count must be positive")
        if not math.isfinite(getattr(args, "discover_time", 900.0)) or getattr(args, "discover_time", 900.0) <= 0:
            raise ValueError("discover-time must be positive and finite")
        credentials = credential_runs(args)
        proxy, error = parse_proxy_config(args.proxy)
        if error:
            raise ValueError("invalid proxy configuration")
        bases = _bases(args)
        if not bases:
            raise ValueError("supply at least one target")
        scheduler: BoundedScheduler[str, list[dict[str, Any]]] = BoundedScheduler(
            max_workers=min(args.workers, len(bases))
        )

        def inspect_target(base: str) -> list[dict[str, Any]]:
            rows = []
            with target_discovery_budget(base):
                for credential in credentials or (None,):
                    options = copy.copy(args)
                    if credential is not None:
                        options.username, options.password = credential.username, credential.password
                    rows.append(_audit(base, options, proxy))
            return rows

        rows = [row for group in scheduler.map_ordered(bases, inspect_target) for row in group]
        color = not args.no_color and not args.output
        emit_report(
            {"module": "wazuh", "targets": rows},
            module="wazuh",
            fmt=args.output_format,
            output=args.output,
            color=color,
            create_parent=True,
            render_metadata=lambda row: _render({"module": "wazuh", "targets": [row]}, "txt", color=color),
        )
        return 0
    except (ValueError, OSError, TimeoutError) as exc:
        print(sanitize_report_payload(f"Wazuh: {exc}"), file=sys.stderr)
        return 2


__all__ = ["run_wazuh"]
