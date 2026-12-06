"""Single-endpoint, read-only inventory command runner."""

from __future__ import annotations

import importlib
import math
import sys
from argparse import Namespace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .cli_modules.inventory import INVENTORY_PRODUCT_LABELS, PRODUCT_LABELS
from .clients.http_session import HttpSessionPool
from .console import Console
from .cve import CveCatalog, DetectedProduct, enumerate_record, load_catalog, render_finding_lines
from .inventory_credentials import credential_runs
from .inventory_discovery import target_discovery_budget
from .inventory_output import emit_report, inventory_label, render_field, render_marker, render_target_prefix
from .network_proxy import parse_proxy_config
from .rendering import sanitize_report_payload

_TOKEN_CAP = 16384


def _target(value: str, *, authenticated: bool) -> tuple[str, str, int]:
    if any(character.isspace() or not character.isprintable() for character in value) or any(
        char in value for char in ("\\", ",", "?", "#")
    ):
        raise ValueError("give one explicit API base URL")
    parsed = urlsplit(value if "://" in value else "https://" + value)
    host = parsed.hostname
    if parsed.scheme not in {"http", "https"} or not host or parsed.username is not None or parsed.password is not None:
        raise ValueError("give one HTTP(S) API base URL without URL credentials")
    if authenticated and parsed.scheme != "https":
        raise ValueError("API credentials require HTTPS")
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    if port < 1:
        raise ValueError("port must be positive")
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return urlunsplit((parsed.scheme, authority, parsed.path.rstrip("/"), "", "")), host, port


def _read_token(file: str) -> str:
    with Path(file).open("rb") as stream:
        value = stream.read(_TOKEN_CAP + 1)
    if len(value) > _TOKEN_CAP:
        raise ValueError("API credential file is too large")
    value = value.rstrip(b"\r\n")
    if not value or any(byte < 0x21 or byte > 0x7E for byte in value):
        raise ValueError("API credential file must contain one printable token")
    return value.decode("ascii")


def _cves(module: str, result: dict[str, Any]) -> dict[str, Any]:
    catalog = load_catalog()
    if module in {"awx", "ksc"}:
        # Product advisories deliberately include local/installer/DoS cases;
        # they do not relax the normal network High/Critical catalog policy.
        catalog = CveCatalog(catalog.version, (*catalog.entries, *catalog.product_advisories))
    confirmed = result["status"] == "identified" and result.get("product") == module
    version = result.get("product_version")
    detected = DetectedProduct(module, INVENTORY_PRODUCT_LABELS[module], version)
    if confirmed and not any(entry["product"] == module for entry in catalog.entries):
        return {
            "status": "unsupported",
            "reason": "no_entries_for_product",
            "catalog_version": catalog.version,
            "products": [detected.to_dict()],
            "findings": [],
        }
    assessment = enumerate_record(
        module,
        result,
        catalog=catalog,
        confirmed=confirmed,
        resolver=lambda _: [detected],
        credentials_provided=result["auth"]["status"] == "accepted",
    )
    if assessment["status"] == "no_matches" and any(
        item["version_status"] == "affected_range" for item in assessment["assessments"]
    ):
        assessment["status"] = "version_match_unverified"
    elif (
        assessment["status"] in {"no_matches", "version_unknown"}
        and any(item["version_status"] == "unknown" for item in assessment["assessments"])
        and module in {"awx", "ksc"}
    ):
        assessment["status"] = "coverage_incomplete"
    return assessment


def _capabilities(row: dict[str, Any]) -> list[tuple[str, Any, str]]:
    values: dict[str, tuple[Any, str]] = {}
    for key, value in row.get("inventory", {}).items():
        label = inventory_label(key)
        shade = "orange"
        if type(value) is int and key not in {"server_release_id"}:
            shade = "true_red" if value else "bright_green"
        values[label] = value, shade
    labels = {
        "zabbix_host_inventory": "Hosts",
        "zabbix_template_inventory": "Templates",
        "zabbix_hostgroup_inventory": "Host Groups",
        "zabbix_host_catalog": "Hosts",
        "zabbix_template_catalog": "Templates",
        "zabbix_hostgroup_catalog": "Host Groups",
        "host_catalog_access": "Hosts",
        "policy_catalog_access": "Policies",
        "team_catalog_access": "Teams",
        "organization_catalog_access": "Organizations",
        "project_catalog_access": "Projects",
        "inventory_catalog_access": "Inventories",
        "job_template_catalog_access": "Job Templates",
        "netbox_devices": "Devices",
        "netbox_prefixes": "Prefixes",
        "netbox_virtual_machines": "Virtual Machines",
        "repositories": "Repositories",
        "backups": "Backups",
        "backup_servers": "Backup Servers",
        "indexes": "Indices",
        "cluster": "Cluster",
        "system": "System",
        "hosts": "Hosts",
        "policies": "Policies",
        "config": "Configuration",
        "inputs": "Inputs",
        "streams": "Streams",
        "pipelines": "Pipelines",
        "policy_sections": "Policy Settings",
        "task_settings": "Task Settings",
        "tasks": "Tasks",
    }
    for key, access in row.get("sources", {}).items():
        capability_label = labels.get(key)
        if capability_label is not None and capability_label not in values:
            value, shade = {
                "allowed": ("Allowed", "true_red"),
                "denied": ("Access Denied", "bright_green"),
            }.get(access, ("Unknown", "orange"))
            values[capability_label] = value, shade
    return [(label, value, shade) for label, (value, shade) in values.items()]


def _render(
    module: str,
    row: dict[str, Any],
    *,
    color: bool,
    include_service: bool = True,
    service: dict[str, Any] | None = None,
) -> str:
    console = Console(no_color=not color)
    label = "VEEAM" if module == "veeam_enterprise_manager" else module.upper()
    host, port = row["host"], row["port"]
    prefix = render_target_prefix(label, host, port, console=console, stream=sys.stdout)

    def paint(value: Any, shade: str) -> str:
        return console._paint(sanitize_report_payload(str(value)), shade, sys.stdout)

    def heading(value: Any, shade: str) -> str:
        return render_marker(sanitize_report_payload(str(value)), shade, console=console, stream=sys.stdout)

    def field(name: str, value: Any, shade: str) -> str:
        return render_field(name, value, shade, console=console, stream=sys.stdout)

    detection = service if service is not None else row
    identified = detection["status"] == "identified"
    product_label = INVENTORY_PRODUCT_LABELS[module]
    product = product_label if identified else product_label + " (unverified)"
    if detection.get("surface") == "web":
        product += " (UI)"
    version = field("version", detection["product_version"] or "unknown", "orange")
    state = row["auth"]["status"]
    credential = row.get("credential")
    required = detection.get("auth_required")
    required_text = str(required) if type(required) is bool else "unknown"
    required_shade = "bright_green" if required is True else "true_red" if required is False else "orange"
    capabilities = "".join(" " + field(name, value, shade) for name, value, shade in _capabilities(row))
    lines = []
    if include_service:
        lines.append(
            prefix
            + heading("[*] " + product, "white")
            + " "
            + field("auth required", required_text, required_shade)
            + (capabilities if not credential and not row.get("credential_kind") else "")
            + " "
            + version
        )
    if credential:
        pair = f"{credential['username']}:{credential['password']}"
        if state == "accepted":
            pair_line = paint("[+]", "bright_green") + " " + paint(pair, "true_red") + capabilities
        elif state == "rejected":
            pair_line = paint("[-]", "true_red") + " " + paint(pair, "white")
        else:
            reason = str(row["auth"].get("reason", "verification unavailable"))
            explanation = {
                "transport_error": "API unavailable",
                "anonymous_access_not_distinguished": "anonymous access not distinguished",
                "anonymous_principal_not_distinguished": "anonymous principal not distinguished",
            }.get(reason, reason.replace("_", " "))
            pair_line = (
                paint("[*]", "cyan") + " " + paint(pair, "white") + " " + paint(f"(unverified:{explanation})", "orange")
            )
        lines.append(prefix + pair_line)
    elif row.get("credential_kind") == "token":
        if state in {"accepted", "rejected"}:
            mark, mark_shade = ("[+]", "bright_green") if state == "accepted" else ("[-]", "true_red")
            body_shade = "true_red" if state == "accepted" else "white"
            lines.append(
                prefix
                + paint(mark, mark_shade)
                + " "
                + paint(f"Token {state}", body_shade)
                + (capabilities if state == "accepted" else "")
            )
        else:
            reason = str(row["auth"].get("reason", "verification unavailable")).replace("_", " ")
            lines.append(prefix + heading("[*] Token", "white") + " " + paint(f"(unverified:{reason})", "orange"))
    enumeration = row.get("cve_enumeration")
    if enumeration:
        if enumeration.get("findings"):
            for line in render_finding_lines(row, label=label, host=host, port=port):
                payload = line.split("\t", 3)[-1].lstrip()
                shade = (
                    "bright_green"
                    if " check negative " in payload
                    else "true_red"
                    if " confirmed " in payload
                    else "orange"
                    if "CVE-" in payload
                    else "white"
                )
                lines.append(prefix + heading(payload, shade))
        else:
            state = field(
                "status", enumeration["status"], "bright_green" if enumeration["status"] == "no_matches" else "orange"
            )
            lines.append(
                prefix
                + heading("[*] CVE Enumeration", "white")
                + " "
                + state
                + " "
                + field("findings", 0, "bright_green")
            )
    return "\n".join(lines) + "\n"


def run_inventory(args: Namespace, logger: Any) -> int:
    del logger
    command = args.command
    surface = getattr(args, "surface", "vbr") if command == "veeam" else "vbr"
    module = "veeam_enterprise_manager" if command == "veeam" and surface == "enterprise-manager" else command
    try:
        credentials = credential_runs(args)
        if (
            command == "ksc"
            and getattr(args, "domain", None)
            and getattr(args, "account_type", "internal") != "windows"
        ):
            raise ValueError("--domain requires --account-type windows")
        base, host, port = _target(args.target, authenticated=args.token_file is not None or bool(credentials))
        if args.output and (Path(args.output).exists() or Path(args.output).is_symlink()):
            raise ValueError("output file already exists")
        if not math.isfinite(args.timeout) or args.timeout <= 0:
            raise ValueError("timeout must be positive and finite")
        discover_time = getattr(args, "discover_time", 900.0)
        if not math.isfinite(discover_time) or discover_time <= 0:
            raise ValueError("discover-time must be positive and finite")
        proxy, error = parse_proxy_config(args.proxy)
        if error:
            raise ValueError("invalid proxy configuration")
        token = _read_token(args.token_file) if args.token_file is not None else None
        adapter = "veeam_enterprise_manager" if module == "veeam_enterprise_manager" else module
        inspect = importlib.import_module(f".inventory_adapters.{adapter}", __package__).inspect
        rows = []
        with target_discovery_budget(base):
            for credential in credentials or (None,):
                pool = HttpSessionPool(timeout=args.timeout, ca_file=args.tls_ca, proxy=proxy)
                try:
                    discovery_options = (
                        {"discover": True, "discover_time": discover_time} if getattr(args, "discover", False) else {}
                    )
                    if command == "splunk" and getattr(args, "surface", "management") == "web":
                        discovery_options["surface"] = "web"
                    if command == "ksc" and credential is not None:
                        discovery_options["account_type"] = getattr(args, "account_type", "internal")
                        discovery_options["domain"] = getattr(args, "domain", None)
                    if getattr(args, "show_inventory", False):
                        discovery_options["show_inventory"] = True
                        discovery_options["discover_time"] = discover_time
                    if credential is None:
                        row = inspect(base, pool, token=token, **discovery_options)
                    else:
                        try:
                            row = inspect(
                                base,
                                pool,
                                token=None,
                                username=credential.username,
                                password=credential.password,
                                **discovery_options,
                            )
                        except (OSError, TimeoutError):
                            row = {
                                "status": "unverified",
                                "product_version": None,
                                "auth": {"status": "unknown", "reason": "transport_error"},
                                "inventory": {},
                                "sources": {},
                            }
                finally:
                    pool.close()
                if credential is not None:
                    row["credential"] = {
                        "username": credential.username,
                        "password": credential.password,
                        "source": credential.source,
                    }
                elif token is not None:
                    row["credential_kind"] = "token"
                if module == "veeam_enterprise_manager":
                    row["surface"] = "enterprise-manager"
                row.update(target=base, host=host, port=port)
                if args.enum_cve:
                    row["cve_enumeration"] = _cves(module, row)
                rows.append(row)
        color = not args.no_color and args.output is None
        service = dict(next((row for row in rows if row["status"] == "identified"), rows[0]))
        requirements = [row.get("auth_required") for row in rows]
        service["auth_required"] = True if True in requirements else False if False in requirements else None
        service_emitted = False

        def metadata(row: dict[str, Any]) -> str:
            nonlocal service_emitted
            text = _render(module, row, color=color, include_service=not service_emitted, service=service)
            service_emitted = True
            return text

        emit_report(
            {"module": module, "targets": rows},
            module=command,
            fmt=args.output_format,
            output=args.output,
            color=color,
            render_metadata=metadata,
        )
        return 0
    except (OSError, ValueError) as error:
        print(sanitize_report_payload(f"{PRODUCT_LABELS[command]}: {error}"), file=sys.stderr)
        return 2
