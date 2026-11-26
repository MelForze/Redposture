"""Read Swarm Config payloads through the selected Docker Engine endpoint."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import quote

from ...discovery_base64 import decoded_base64_file
from ...discovery_frontier import DiscoveryFrontier
from ...discovery_http_reader import read_json
from ...discovery_values import DiskBackedText
from ...storage_discovery import DiscoveryCollector


def scan_swarm_configs(
    collector: DiscoveryCollector,
    pool: Any,
    base: str,
    headers: Mapping[str, str],
    timeout: float,
    *,
    read: Callable[..., Any] = read_json,
) -> None:
    """Inspect only listed Config IDs; decode the explicit Spec.Data schema."""
    collector.declare_sources("swarm_config_catalog", "swarm_config_contents")
    manifest = collector.source_manifest
    assert manifest is not None

    def check() -> None:
        if not collector.allowed():
            raise TimeoutError("discover_time")

    catalog = read(
        collector,
        pool,
        base + "/configs",
        "/configs",
        source_class="docker.swarm_config_catalog",
        headers=headers,
        timeout=timeout,
        root="array",
        scan=False,
    )
    if catalog is None:
        return
    with DiscoveryFrontier() as ids:
        for row in catalog:
            if not collector.allowed():
                return
            identifier = row.get("ID") or row.get("Id") if isinstance(row, Mapping) else None
            if not isinstance(identifier, str) or not identifier or len(identifier) > 4096:
                collector.partial("/configs", "invalid_config_identity")
                assert collector.source_manifest is not None
                collector.source_manifest.finish("docker.swarm_config_catalog", complete=False)
                continue
            ids.enqueue(identifier)
        while collector.allowed() and (identifier := ids.pop()) is not None:
            path = "/configs/" + quote(identifier, safe="")
            # The HTTP read alone does not complete contents processing. Keep
            # decode/scan cancellation in the same source's failure boundary.
            with collector.source_guard(manifest, "docker.swarm_config_contents"):
                detail = read(
                    collector,
                    pool,
                    base + path,
                    path,
                    source_class="docker.swarm_config_contents",
                    headers=headers,
                    timeout=timeout,
                    scan=False,
                    required_fields=("Spec",),
                )
                if detail is None:
                    continue
                if not isinstance(detail, Mapping) or detail.get("ID", detail.get("Id")) != identifier:
                    collector.partial(path, "config_identity_mismatch")
                    manifest.finish("docker.swarm_config_contents", complete=False)
                    continue
                spec = detail.get("Spec")
                encoded = spec.get("Data") if isinstance(spec, Mapping) else None
                if not isinstance(spec, Mapping) or not isinstance(encoded, (str, DiskBackedText)):
                    collector.partial(path, "config_data_unavailable")
                    manifest.finish("docker.swarm_config_contents", complete=False)
                    continue
                name_value = spec.get("Name")
                name = name_value if isinstance(name_value, str) else identifier
                location = {"source_kind": "swarm_config", "object": name, "id": identifier}
                try:
                    before = collector.partial_events
                    with decoded_base64_file(encoded, check) as (payload, _size):
                        with collector.source_location(location):
                            collector._scan_retained_payload(
                                "swarm.configs." + identifier + ".data",
                                payload,
                                prefer_specific=True,
                            )
                    if collector.partial_events != before:
                        manifest.finish("docker.swarm_config_contents", complete=False)
                except (OSError, ValueError, TimeoutError) as exc:
                    collector.partial(path, "invalid_base64" if isinstance(exc, ValueError) else str(exc))
                    manifest.finish("docker.swarm_config_contents", complete=False)
