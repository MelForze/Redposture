"""Read-only Wazuh agent and index metadata from disk-backed API responses."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlencode

from .discovery_frontier import DiscoveryFrontier
from .discovery_spool import SpoolingRecords
from .inventory_discovery import read_source
from .storage_discovery import DiscoveryCollector


def _partial(collector: DiscoveryCollector, source: str, path: str, reason: str) -> None:
    collector.partial(path, reason)
    if collector.source_manifest is not None:
        collector.source_manifest.finish("wazuh." + source, complete=False)


def agents(collector: DiscoveryCollector, pool: Any, base: str, headers: dict[str, str]) -> SpoolingRecords:
    records = SpoolingRecords()
    offset = 0
    expected_total = None
    source = "agent_inventory"
    collector.declare_sources(source)
    with DiscoveryFrontier() as visited:
        while collector.allowed():
            query = urlencode({"limit": 500, "offset": offset, "select": "id,name,ip,status,version", "sort": "+id"})
            path = "/agents?" + query
            value = read_source(
                collector,
                pool,
                base,
                path,
                source_class=source,
                headers=headers,
                timeout=pool.timeout,
                required_fields=("data", "error"),
                scan=False,
                validate=lambda doc: (
                    type(doc.get("error")) is int and doc["error"] == 0 and isinstance(doc.get("data"), Mapping)
                ),
            )
            if value is None:
                break
            data = value["data"]
            items, total = data.get("affected_items"), data.get("total_affected_items")
            if (
                not isinstance(items, Sequence)
                or isinstance(items, (str, bytes))
                or len(items) > 500
                or type(total) is not int
                or total < 0
                or offset + len(items) > total
                or (expected_total is not None and total != expected_total)
            ):
                _partial(collector, source, path, "invalid_or_changed_catalog")
                break
            expected_total = total
            added = 0
            for item in items:
                if not isinstance(item, Mapping) or not isinstance(item.get("id"), str):
                    _partial(collector, source, path, "invalid_agent_metadata")
                    return records
                identifier = item["id"]
                if not visited.claim(identifier):
                    continue
                metadata = {}
                for field in ("id", "name", "ip", "status", "version"):
                    scalar = item.get(field)
                    if type(scalar) in (str, int):
                        metadata[field] = scalar
                records.append(metadata)
                added += 1
            if added != len(items):
                _partial(collector, source, path, "repeated_or_changed_page")
                break
            offset += len(items)
            if offset >= total:
                break
            if not added:
                _partial(collector, source, path, "repeated_or_empty_page")
                break
        else:
            _partial(collector, source, "/agents", "discover_time")
    return records


def indices(collector: DiscoveryCollector, pool: Any, base: str, headers: dict[str, str]) -> SpoolingRecords:
    records = SpoolingRecords()
    path = "/_cat/indices?format=json&h=index,docs.count,status"
    source = "index_inventory"
    value = read_source(
        collector,
        pool,
        base,
        path,
        source_class=source,
        headers=headers,
        timeout=pool.timeout,
        root="array",
        scan=False,
    )
    if value is None:
        return records
    with DiscoveryFrontier() as visited:
        for item in value:
            if not collector.allowed():
                _partial(collector, source, path, "discover_time")
                break
            if not isinstance(item, Mapping) or not isinstance(item.get("index"), str):
                _partial(collector, source, path, "invalid_index_metadata")
                break
            if visited.claim(item["index"]):
                metadata = {}
                for field in ("index", "docs.count", "status"):
                    scalar = item.get(field)
                    if type(scalar) in (str, int):
                        metadata[field] = scalar
                records.append(metadata)
    return records


def finish_inventory(row: dict[str, Any], collector: DiscoveryCollector) -> None:
    result = collector.result()
    row["object_inventory"] = {key: result[key] for key in ("status", "sources", "partial_reasons") if key in result}


def dashboard(
    pool: Any,
    base: str,
    row: dict[str, Any],
    headers_for: Any,
    *,
    discover: bool,
    show_inventory: bool,
    seconds: float,
) -> None:
    """Read fixed 4.14 plugin routes inside the selected Dashboard session.

    Vendor routes are /api/setup and /hosts/apis. The latter explicitly
    excludes API host passwords and must never be treated as their recovery.
    """
    from urllib.parse import urlsplit

    from .inventory_discovery import finish_discovery, new_collector

    collector = new_collector("wazuh", base, row, seconds)
    if discover:
        path = "/api/setup"
        headers = headers_for(path)
        if headers is None:
            collector.partial(path, "session_cookie_scope_unverified")
        else:
            read_source(
                collector,
                pool,
                base,
                path,
                source_class="dashboard_setup",
                headers=headers,
                timeout=pool.timeout,
                required_fields=("statusCode", "data"),
                validate=lambda value: (
                    type(value.get("statusCode")) is int
                    and value["statusCode"] == 200
                    and isinstance(value.get("data"), Mapping)
                    and all(field in value["data"] for field in ("app-version", "revision", "configuration_file"))
                ),
            )
    path = "/hosts/apis"
    headers = headers_for(path)
    if headers is None:
        collector.partial(path, "session_cookie_scope_unverified")
    else:
        hosts = read_source(
            collector,
            pool,
            base,
            path,
            source_class="dashboard_api_hosts",
            headers=headers,
            timeout=pool.timeout,
            root="array",
            scan=discover,
            validate=lambda value: all(isinstance(item, Mapping) and isinstance(item.get("id"), str) for item in value),
        )
        if hosts is not None:
            records = SpoolingRecords()
            for item in hosts:
                if not collector.allowed():
                    _partial(collector, "dashboard_api_hosts", path, "discover_time")
                    break
                if not isinstance(item, Mapping) or not isinstance(item.get("id"), str):
                    _partial(collector, "dashboard_api_hosts", path, "invalid_api_host_metadata")
                    break
                address = item.get("url")
                try:
                    hostname = urlsplit(address).hostname if isinstance(address, str) else None
                except ValueError:
                    hostname = None
                records.append({"id": item["id"], "name": hostname or item["id"], "type": "wazuh_api"})
            if show_inventory:
                row.setdefault("objects", {})["api_hosts"] = records
            if discover and len(hosts):
                collector.partial(path, "server_excludes_api_host_passwords")
    if show_inventory:
        finish_inventory(row, collector)
    if discover:
        finish_discovery(row, collector)
