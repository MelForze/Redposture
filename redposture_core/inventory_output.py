"""Streaming JSON and discovery TXT output for inventory adapters."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Mapping
from contextlib import nullcontext
from pathlib import Path
from typing import Any, TextIO

from .console import Console
from .discovery_rendering import normalize_discovery_type
from .discovery_values import iter_json_chunks
from .rendering import sanitize_report_payload


def render_target_prefix(module: str, host: Any, port: Any, *, console: Console, stream: TextIO) -> str:
    tag = sanitize_report_payload(module.upper())
    address = sanitize_report_payload(str(host or "?"))
    number = sanitize_report_payload(str(port or 0))
    return console._paint(tag, "blue", stream) + console._paint(f"\t{address}\t{number}\t ", "white", stream)


def render_marker(text: str, shade: str, *, console: Console, stream: TextIO) -> str:
    marker, space, body = text.partition(" ")
    marker_shade = {"[*]": "cyan", "[+]": "bright_green", "[-]": "true_red", "[!]": "true_red"}.get(marker)
    if marker_shade is None:
        return console._paint(text, shade, stream)
    if text.startswith("[!] Possibly CVE-"):
        marker_shade = shade = "yellow"
    result = console._paint(marker, marker_shade, stream)
    return result + space + console._paint(body, shade, stream) if space else result


def render_field(name: str, value: Any, shade: str, *, console: Console, stream: TextIO) -> str:
    field = sanitize_report_payload(f"{name}:{value}")
    return (
        console._paint("(", "white", stream)
        + console._paint(field, shade, stream)
        + console._paint(")", "white", stream)
    )


def inventory_label(name: str) -> str:
    aliases = {
        "hostgroups": "Host Groups",
        "id": "Id",
        "ip": "IP",
        "uuid": "UUID",
        "api_version": "API Version",
        "supported_api_version": "API Version",
        "visible_repository_count": "Repositories",
        "visible_backup_count": "Backups",
        "visible_backup_server_count": "Backup Servers",
        "visible_device_count": "Devices",
        "visible_prefix_count": "Prefixes",
        "visible_virtual_machine_count": "Virtual Machines",
        "visible_index_count": "Indices",
        "host_count": "Hosts",
        "policy_count": "Policies",
        "task_count": "Tasks",
        "visible_team_count": "Teams",
        "node_count": "Nodes",
        "organization_count": "Organizations",
        "project_count": "Projects",
        "inventory_count": "Inventories",
        "job_template_count": "Job Templates",
        "configuration_section_count": "Configuration Sections",
    }
    if name in aliases:
        return aliases[name]
    readable = name.removeprefix("visible_").removesuffix("_count")
    return readable.replace("_", " ").title()


def write_json(stream: TextIO, report: Mapping[str, Any]) -> None:
    for chunk in iter_json_chunks(report):
        stream.write(chunk)
    stream.write("\n")


def _partial_summary(reason: Any) -> tuple[str, str, str]:
    """Project internal source diagnostics into short, semantic TXT fields.

    Exact locators and reason codes remain untouched in the JSON report.
    Unknown diagnostics deliberately use a fixed fallback instead of exposing
    arbitrary server paths, error text or implementation identifiers.
    """
    if not isinstance(reason, str):
        return "Sources", "Read Incomplete", "orange"
    source, separator, code = reason.rpartition(": ")
    if not separator:
        source, code = "", reason
    aliases = {
        "hosts": "Hosts",
        "host_inventory": "Hosts",
        "host_catalog": "Hosts",
        "devices": "Devices",
        "prefixes": "Prefixes",
        "virtual_machines": "Virtual Machines",
        "organizations": "Organizations",
        "organization_count": "Organizations",
        "projects": "Projects",
        "project_count": "Projects",
        "inventories": "Inventories",
        "inventory_count": "Inventories",
        "job_templates": "Job Templates",
        "job_template_count": "Job Templates",
        "templates": "Templates",
        "template_catalog": "Templates",
        "hostgroups": "Host Groups",
        "hostgroup_catalog": "Host Groups",
        "policies": "Policies",
        "policy_sections": "Policy Settings",
        "policy_section": "Policy Settings",
        "tasks": "Tasks",
        "task_settings": "Task Settings",
        "repositories": "Repositories",
        "repositories_catalog": "Repositories",
        "backups": "Backups",
        "backups_catalog": "Backups",
        "backup_server_catalog": "Backup Servers",
        "indexes": "Indices",
        "streams": "Streams",
        "inputs": "Inputs",
        "pipelines": "Pipelines",
        "teams": "Teams",
        "visible_teams": "Teams",
        "configuration": "Configuration",
        "config": "Configuration",
        "budget": "Discovery",
        "discovery": "Discovery",
        "manager": "Manager",
        "manager_configuration": "Manager Configuration",
        "agent_inventory": "Agents",
        "dashboard_setup": "Dashboard Settings",
        "dashboard_api_hosts": "API Hosts",
        "cluster_settings": "Cluster Settings",
        "node_settings": "Node Settings",
        "ingest_pipelines": "Ingest Pipelines",
        "snapshot_repositories": "Snapshot Repositories",
    }
    key = source
    prefixes = (
        "veeam_enterprise_manager_",
        "zabbix_",
        "netbox_",
        "fleet_",
        "awx_",
        "veeam_",
        "graylog_",
        "splunk_",
        "ksc_",
        "wazuh_",
    )
    for _ in range(3):
        stripped = next((key.removeprefix(prefix) for prefix in prefixes if key.startswith(prefix)), key)
        if stripped == key:
            break
        key = stripped
    label = aliases.get(key)
    if label is None:
        endpoint = source.partition("?")[0].partition("#")[0]
        endpoints = (
            ("/api/v2/organizations/", "Organizations"),
            ("/api/v2/projects/", "Projects"),
            ("/api/v2/inventories/", "Inventories"),
            ("/api/v2/job_templates/", "Job Templates"),
            ("/api/dcim/devices/", "Devices"),
            ("/api/ipam/prefixes/", "Prefixes"),
            ("/api/virtualization/virtual-machines/", "Virtual Machines"),
            ("/api/v1/fleet/hosts", "Hosts"),
            ("/api/v1/fleet/global/policies", "Policies"),
            ("/api/v1/fleet/config", "Configuration"),
            ("/api/v1.0/Policy.", "Policies"),
            ("/api/v1.0/SsContents.", "Policy Settings"),
            ("/api/v1.0/Tasks.", "Tasks"),
            ("/manager/configuration", "Manager Configuration"),
            ("/agents", "Agents"),
            ("/api/setup", "Dashboard Settings"),
            ("/hosts/apis", "API Hosts"),
            ("/_cluster/settings", "Cluster Settings"),
            ("/_nodes/settings", "Node Settings"),
            ("/_ingest/pipeline", "Ingest Pipelines"),
            ("/_snapshot/", "Snapshot Repositories"),
        )
        label = next((name for path, name in endpoints if endpoint.startswith(path)), "Sources")
    messages = {
        "access_denied": ("Access Denied", "bright_green"),
        "discover_time": ("Timed Out", "orange"),
        "cancelled": ("Cancelled", "orange"),
        "cursor_cleanup_unconfirmed": ("Cleanup Unconfirmed", "orange"),
        "invalid_source_schema": ("Invalid Response", "orange"),
        "invalid_pagination_schema": ("Invalid Response", "orange"),
        "invalid_pagination_links": ("Invalid Response", "orange"),
        "invalid_pagination_metadata": ("Invalid Response", "orange"),
        "source_storage_failure": ("Storage Unavailable", "orange"),
        "storage_failure": ("Storage Unavailable", "orange"),
        "repeated_object": ("Repeated Objects", "orange"),
        "repeated_page_objects": ("Repeated Objects", "orange"),
        "source_not_confirmed": ("Unavailable", "orange"),
        "count_unavailable": ("Unavailable", "orange"),
        "page_unavailable": ("Unavailable", "orange"),
        "source_unavailable": ("Unavailable", "orange"),
        "source_read_incomplete": ("Read Incomplete", "orange"),
        "binary_or_unsupported_encoding": ("Unsupported", "orange"),
        "authentication_unverified": ("Authentication Unverified", "orange"),
        "session_cookie_scope_unverified": ("Session Scope Unverified", "orange"),
        "server_excludes_api_host_passwords": ("Server Values Hidden", "orange"),
    }
    message, shade = messages.get(code, ("Read Incomplete", "orange"))
    return label, message, shade


def write_discovery(stream: TextIO, module: str, row: Mapping[str, Any], *, color: bool) -> None:
    data = row.get("content_discovery")
    if not isinstance(data, Mapping):
        return
    console = Console(no_color=not color)

    def paint(value: str, shade: str) -> str:
        return console._paint(value, shade, stream)

    def heading(value: str, shade: str) -> str:
        return render_marker(value, shade, console=console, stream=stream)

    prefix = render_target_prefix(module, row.get("host"), row.get("port"), console=console, stream=stream)
    findings = data.get("findings", [])
    for finding in findings:
        stream.write(
            prefix
            + heading("[!] " + normalize_discovery_type(finding.get("type")), "orange")
            + paint(" Value=", "orange")
        )
        for chunk in iter_json_chunks(finding.get("value")):
            stream.write(paint(chunk, "orange"))
        stream.write(paint(" Place=", "orange"))
        for chunk in iter_json_chunks(finding.get("object_path")):
            stream.write(paint(chunk, "orange"))
        stream.write("\n")
    raw_state = data.get("status", "unavailable")
    state = "unavailable" if raw_state is None else str(raw_state)
    state_shade = "bright_green" if state == "complete" else "orange"
    count = len(findings)
    for reason in data.get("partial_reasons", []):
        label, message, shade = _partial_summary(reason)
        stream.write(
            prefix
            + heading("[!] Discover partial", "white")
            + " "
            + render_field(label, message, shade, console=console, stream=stream)
            + "\n"
        )
    stream.write(
        prefix
        + heading("[*] Discover Secrets", "white")
        + " "
        + render_field("status", state, state_shade, console=console, stream=stream)
        + " "
        + render_field("findings", count, "true_red" if count else "bright_green", console=console, stream=stream)
        + "\n"
    )


def emit_report(
    report: Mapping[str, Any],
    *,
    module: str,
    fmt: str,
    output: str | None,
    color: bool,
    render_metadata: Callable[[dict[str, Any]], str],
    create_parent: bool = False,
) -> None:
    destination: Any = nullcontext(sys.stdout)
    if output:
        if create_parent:
            Path(output).parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        destination = os.fdopen(descriptor, "w", encoding="utf-8")
    try:
        with destination as stream:
            if fmt == "json":
                write_json(stream, report)
            else:
                for row in report["targets"]:
                    stream.write(render_metadata(row))
                    write_objects(stream, module, row, color=color and output is None)
                    write_discovery(stream, module, row, color=color and output is None)
    except BaseException:
        if output:
            Path(output).unlink(missing_ok=True)
        raise


def write_objects(stream: TextIO, module: str, row: Mapping[str, Any], *, color: bool) -> None:
    console = Console(no_color=not color)
    prefix = render_target_prefix(module, row.get("host"), row.get("port"), console=console, stream=stream)
    for source, objects in row.get("objects", {}).items():
        heading = sanitize_report_payload(inventory_label(str(source))) + " Enumeration"
        count = len(objects)
        state = row.get("object_inventory", {}).get("status")
        state_text = (
            " "
            + render_field(
                "status", state, "bright_green" if state == "complete" else "orange", console=console, stream=stream
            )
            if state is not None
            else ""
        )
        stream.write(
            prefix
            + render_marker("[*] " + heading, "white", console=console, stream=stream)
            + " "
            + render_field("Count", count, "true_red" if count else "bright_green", console=console, stream=stream)
            + state_text
            + "\n"
        )
        for item in objects:
            stream.write(prefix)
            if isinstance(item, Mapping):
                first = True
                for key, value in item.items():
                    if isinstance(value, (Mapping, list, tuple)):
                        continue
                    if not first:
                        stream.write(" ")
                    first = False
                    label = sanitize_report_payload(inventory_label(str(key)))
                    stream.write(console._paint(label + ":", "orange", stream))
                    for chunk in iter_json_chunks(value):
                        stream.write(console._paint(chunk, "orange", stream))
            else:
                for chunk in iter_json_chunks(item):
                    stream.write(console._paint(chunk, "orange", stream))
            stream.write("\n")
