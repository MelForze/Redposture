"""Normalize observed component inventories without guessing presence or versions.

This layer performs no I/O. Inventory collectors retain their access context;
an unavailable list is never evidence that a component is absent.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

_CATALOG_PRODUCTS = {
    ("jenkins", "wso2id-oauth"): "jenkins_plugin_wso2id_oauth",
    ("jenkins", "allure-jenkins-plugin"): "jenkins_plugin_allure",
    ("grafana", "grafana-image-renderer"): "grafana_image_renderer",
    ("ksc", "web-console"): "ksc_web_console",
    ("ksc", "network-agent-windows"): "ksc_network_agent_windows",
    ("ksc", "administration-server-installer"): "ksc_windows_installer",
}
_PARENTS = {
    "jenkins": "jenkins",
    "grafana": "grafana",
    "docker": "docker_engine",
    "postgres": "postgresql",
    "rabbitmq": "rabbitmq",
    "redis": "redis",
    "mongodb": "mongodb",
    "airflow": "apache_airflow",
    "ksc": "ksc",
}


def _text(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip() or any(ord(c) < 32 for c in value):
        return None
    return value.strip()


def _valid_version(value: Any) -> bool:
    text = _text(value)
    return bool(text and re.fullmatch(r"\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]+)?", text))


def _item(
    module: str,
    identifier: Any,
    version: Any,
    *,
    parent: str,
    kind: str,
    enabled: Any = None,
    scope: str = "selected_endpoint",
    source: str,
) -> dict[str, Any] | None:
    identifier = _text(identifier)
    if identifier is None:
        return None
    return {
        "id": identifier,
        "kind": kind,
        "parent_product": parent,
        "product_key": _CATALOG_PRODUCTS.get((module, identifier)),
        "version": _text(version),
        "raw_version": version if isinstance(version, (str, int)) and not isinstance(version, bool) else None,
        "enabled": enabled if type(enabled) is bool else None,
        "scope": scope,
        "source": source,
        "presence": "observed",
    }


def component_inventory(module: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    """Describe exactly the list returned for this product, including partiality."""
    parent = _PARENTS.get(module, module)
    status = "not_requested" if module in _PARENTS or module == "elastic" else "unsupported"
    rows: Any = None
    source = "component_inventory_not_collected"
    kind = "plugin"
    id_field, version_field, enabled_field = "id", "version", "enabled"
    if module == "ksc":
        # Only an explicit package observation can supply these independent
        # component versions. GetStaticInfo's Administration Server version
        # never populates this inventory.
        kind = "application"
        inventory = payload.get("cve_component_inventory")
        if isinstance(inventory, Mapping):
            bound = (
                inventory.get("module") == module
                and isinstance(payload.get("host"), str)
                and bool(payload.get("host"))
                and inventory.get("host") == payload.get("host")
                and type(inventory.get("port")) is int
                and type(payload.get("port")) is int
                and inventory.get("port") == payload.get("port")
                and 0 < inventory["port"] <= 65535
                and isinstance(inventory.get("source"), str)
                and bool(inventory["source"].strip())
            )
            if bound:
                rows = inventory.get("components")
                source = inventory["source"]
                status = str(inventory.get("status") or "unavailable")
                if status in {"complete", "partial"} and isinstance(rows, list):
                    selected = [r for r in rows if isinstance(r, Mapping) and r.get("scope") == "selected_endpoint"]
                    if len(selected) != len(rows) or inventory.get("scope") != "selected_endpoint":
                        status = "partial"
                    rows = selected
                elif status not in {"complete", "partial", "denied", "unavailable"}:
                    status, rows = "unavailable", None
            else:
                status = "unavailable"
    elif module == "jenkins":
        source = "/pluginManager/api/json"
        rows = payload.get("plugins")
        id_field, enabled_field = "short_name", "active"
        access = payload.get("plugins_access")
        count = payload.get("plugins_count")
        if access == "denied":
            status = "denied"
        elif isinstance(rows, list):
            status = (
                "complete"
                if access == "allowed"
                and type(count) is int
                and count == len(rows)
                and not payload.get("plugins_partial")
                else "partial"
            )
        elif access is not None:
            status = "unavailable"
        inventory = payload.get("cve_plugin_inventory")
        if isinstance(inventory, Mapping) and inventory.get("status") in {"complete", "partial"}:
            rows = inventory.get("components")
            status = str(inventory["status"])
    elif module == "grafana":
        source = "/api/plugins"
        inventory = payload.get("cve_plugin_inventory")
        if isinstance(inventory, Mapping):
            rows = inventory.get("components")
            status = str(inventory.get("status") or "unavailable")
            if status not in {"complete", "partial", "denied", "unavailable"}:
                status = "unavailable"
        elif _valid_version(payload.get("renderer_plugin_version")):
            rows = [{"id": "grafana-image-renderer", "info": {"version": payload["renderer_plugin_version"]}}]
            status = "partial"
    elif module == "elastic":
        parent = str(payload.get("vendor") or "elastic_unknown")
        source = "/_cat/plugins"
        rows = payload.get("plugins")
        id_field = "component"
        if payload.get("plugins_access") == "denied":
            status = "denied"
        elif isinstance(rows, list):
            status = "complete" if payload.get("plugins_access") == "allowed" else "partial"
        elif payload.get("plugins_error") or payload.get("plugins_access"):
            status = "unavailable"
    elif module == "postgres":
        inventory = payload.get("cve_component_inventory")
        if isinstance(inventory, Mapping):
            source = str(inventory.get("source") or "pg_catalog")
            rows = inventory.get("components")
            status = str(inventory.get("status") or "unavailable")
            if status not in {"complete", "partial", "denied", "unavailable"}:
                status = "unavailable"
            id_field, version_field, kind = "name", "version", "extension"
        else:
            field, id_field, version_field, kind = "extensions", "name", "version", "extension"
            source = field
            rows = payload.get(field)
            if isinstance(rows, list):
                status = "complete" if payload.get(field + "_complete") is True else "partial"
            elif payload.get(field + "_access") == "denied":
                status = "denied"
    elif module in {"docker", "redis", "mongodb", "rabbitmq", "airflow"}:
        # Only retained, explicitly observed lists are consumed here. This is
        # not a request to fetch extra inventory or an inference from core age.
        field, id_field, version_field, kind = {
            "docker": ("version_components", "Name", "Version", "runtime"),
            "postgres": ("extensions", "name", "version", "extension"),
            "redis": ("modules", "name", "ver", "module"),
            "mongodb": ("server_modules", "name", "version", "module"),
            "rabbitmq": ("applications", "name", "version", "application"),
            "airflow": ("providers", "package_name", "version", "provider"),
        }[module]
        source = field
        rows = payload.get(field)
        if isinstance(rows, list):
            status = "complete" if payload.get(field + "_complete") is True else "partial"
        elif payload.get(field + "_access") == "denied":
            status = "denied"
    components: list[dict[str, Any]] = []
    seen: set[tuple[Any, ...]] = set()
    conflicting = False
    if isinstance(rows, list) and status not in {"denied", "unavailable"}:
        for row in rows:
            if not isinstance(row, Mapping):
                status = "partial"
                continue
            version = row.get(version_field)
            if module == "grafana":
                info = row.get("info")
                version = info.get("version") if isinstance(info, Mapping) else None
            component = _item(
                module,
                row.get(id_field),
                version,
                parent=parent,
                kind=_text(row.get("kind")) or kind,
                enabled=row.get(enabled_field),
                scope=_text(row.get("scope")) or _text(row.get("node")) or "selected_endpoint",
                source=source,
            )
            if component is None:
                status = "partial"
                continue
            key = (component["id"], component["version"], component["enabled"], component["scope"])
            if key not in seen:
                seen.add(key)
                components.append(component)
    renderer_version = payload.get("renderer_plugin_version") if module == "grafana" else None
    if not _valid_version(renderer_version):
        renderer_version = None
    elif isinstance(renderer_version, str):
        renderer_version = renderer_version.strip()
    if renderer_version:
        renderer_rows = [c for c in components if c["id"] == "grafana-image-renderer"]
        valid_versions = {c["version"] for c in renderer_rows if _valid_version(c["version"])}
        if not renderer_rows:
            fallback = _item(
                module,
                "grafana-image-renderer",
                renderer_version,
                parent=parent,
                kind="plugin",
                enabled=None,
                scope="selected_endpoint",
                source="renderer_plugin_version",
            )
            if fallback is not None:
                components.append(fallback)
            if status == "complete":
                status = "partial"
        elif not valid_versions:
            for component in renderer_rows:
                component["version"] = renderer_version
                component["raw_version"] = renderer_version
                component["source"] = "renderer_plugin_version"
        elif valid_versions == {renderer_version}:
            for component in renderer_rows:
                if not _valid_version(component.get("version")):
                    component["version"] = renderer_version
                    component["raw_version"] = renderer_version
                    component["source"] = "renderer_plugin_version"
        elif valid_versions != {renderer_version}:
            for component in renderer_rows:
                component["version"] = None
                component["conflict"] = True
            status = "partial"
            conflicting = True
    if not isinstance(rows, list) and status in {"complete", "partial"}:
        status = "unavailable"
    by_identity: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
    for component in components:
        by_identity.setdefault((component["id"], component["scope"]), []).append(component)
    for group in by_identity.values():
        conflict = any(c.get("conflict") for c in group) or len({(c["version"], c["enabled"]) for c in group}) > 1
        for c in group:
            c["conflict"] = conflict
        if conflict:
            conflicting = True
            status = "partial"
    reasons = {
        "complete": "complete_returned_inventory",
        "partial": "inventory_incomplete_or_completeness_unproven",
        "denied": "component_inventory_access_denied",
        "unavailable": "component_inventory_unavailable",
        "not_requested": "component_inventory_not_collected",
        "unsupported": "no_component_inventory_adapter",
    }
    return {
        "status": status,
        "complete": status == "complete",
        "reason": "conflicting_component_observations" if conflicting else reasons[status],
        "source": source,
        "scope": "returned_visible_inventory",
        "components": components,
    }


__all__ = ["component_inventory"]
