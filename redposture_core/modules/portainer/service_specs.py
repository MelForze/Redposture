"""Read returned Docker service specifications through the selected Portainer actor.

ServiceList returns Service.Spec; no service inspection, task, config, secret,
filesystem or execution endpoint is needed. Catalogues stream in bounded wire
chunks, late identities spill to disk, and complete scalar values keep leases.
"""

from __future__ import annotations

import re
import time
from collections.abc import Mapping
from contextlib import closing
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from ...clients.http_session import HttpSessionPool
from ...discovery_context import JSONFieldContext
from ...discovery_frontier import DiscoveryFrontier
from ...discovery_http_reader import read_json
from ...discovery_paths import json_discovery_path
from ...discovery_spool import SpoolingRecords
from ...discovery_values import DiskBackedText
from ...json_stream import JSONPath, JSONScalarStream
from ...scheduler import NestedSchedulerCancelled
from ...storage_discovery import DiscoveryCollector

CATALOG = "portainer.swarm_service_catalog"
SPECS = "portainer.swarm_service_specs"
_IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,4095}\Z")
_REFERENCES = ("TaskTemplate", "ContainerSpec")


@dataclass
class _Row:
    index: int
    identity: str | None = None
    id_count: int = 0
    id_parts: list[str] = field(default_factory=list)
    id_length: int = 0
    spec_count: int = 0
    invalid: bool = False
    pending: SpoolingRecords | None = None


class _Specifications:
    """One active row and parser-depth context, never a Python catalogue."""

    def __init__(self, collector: DiscoveryCollector, source: str, seen: DiscoveryFrontier) -> None:
        self.collector, self.source, self.seen = collector, source, seen
        self.row: _Row | None = None
        self.parts: list[str] = []
        self.size = 0
        self.scalar: DiskBackedText | None = None
        self.contexts = JSONFieldContext(self._publish, self._partial, deadline=collector.deadline)
        self.parser = JSONScalarStream(
            self._string,
            on_primitive=self._primitive,
            on_container=self._start,
            on_container_end=self._end,
            deadline=collector.deadline,
        )

    def _partial(self, reason: str) -> None:
        self.collector.partial(self.source, reason)

    def _included(self, path: JSONPath) -> bool:
        row = self.row
        return bool(
            row is not None
            and len(path) >= 2
            and path[:2] == (row.index, "Spec")
            and row.spec_count
            and not (len(path) >= 5 and path[2:4] == _REFERENCES and path[4] in {"Secrets", "Configs"})
        )

    def _commit(self, path: JSONPath, value: Any, field_name: str | None) -> None:
        location = json_discovery_path(path, self.source)
        if field_name is not None:
            self.collector.add(location, value, charge=False, prefer_specific=True, field_name=field_name)
        elif isinstance(value, DiskBackedText):
            key = path[-1] if path and isinstance(path[-1], (str, DiskBackedText)) else None
            self.collector.scan_disk_text(
                json_discovery_path(path[:-1] if key is not None else path, self.source),
                value,
                key=key,
                prefer_specific=True,
            )
        elif path and isinstance(path[-1], (str, DiskBackedText)):
            self.collector.add(
                json_discovery_path(path[:-1], self.source),
                {path[-1]: value},
                charge=False,
                prefer_specific=True,
            )
        else:
            self.collector.add(location, value, charge=False, prefer_specific=True)

    def _publish(self, path: JSONPath, value: Any, field_name: str | None) -> None:
        row = self.row
        if row is None or row.invalid:
            return
        if row.identity is not None:
            self._commit(path, value, field_name)
        else:
            # A vendor can serialize Spec before ID. Never publish an error
            # document as a service while waiting for its closed identity.
            if row.pending is None:
                row.pending = SpoolingRecords()
            row.pending.append({"path": list(path), "value": value, "field_name": field_name})

    def _flush_identity(self) -> None:
        row = self.row
        if row is None or row.identity is None or row.invalid or row.pending is None:
            return
        pending, row.pending = row.pending, None
        for item in pending:
            self._commit(tuple(item["path"]), item["value"], item["field_name"])

    def _start(self, path: JSONPath, kind: str) -> None:
        if not path:
            if kind != "array":
                raise ValueError("invalid_service_catalog_root")
            return
        if len(path) == 1 and type(path[0]) is int:
            if kind != "object":
                self._partial("invalid_service_row")
            else:
                self.row = _Row(path[0])
            return
        row = self.row
        if row is not None and path == (row.index, "Spec"):
            row.spec_count += 1
            if kind != "object" or row.spec_count != 1:
                row.invalid = True
                self._partial("invalid_service_spec")
        if row is not None and path == (row.index, "ID"):
            row.invalid = True
            self._partial("invalid_service_identity")
        if self._included(path):
            self.contexts.container(path, kind)

    def _end(self, path: JSONPath, kind: str) -> None:
        if self._included(path):
            self.contexts.end(path, kind)
        row = self.row
        if row is not None and path == (row.index,):
            if row.invalid or row.identity is None or row.id_count != 1 or row.spec_count != 1:
                self._partial("invalid_service_row")
            else:
                self._flush_identity()
                if not self.seen.claim(row.identity):
                    self._partial("repeated_service_identity")
                manifest = self.collector.source_manifest
                assert manifest is not None
                manifest.read(CATALOG)
                manifest.read(SPECS)
                snapshot = getattr(self.collector, "checkpoint_progress", None)
                if callable(snapshot):
                    snapshot()
            if row.pending is not None:
                row.pending.finish()
            self.row = None

    def _string(self, path: JSONPath, text: str, final: bool) -> None:
        row = self.row
        if row is not None and path == (row.index, "ID"):
            row.id_length += len(text)
            if row.id_length <= 4096:
                row.id_parts.append(text)
            if final:
                row.id_count += 1
                identity = "".join(row.id_parts) if row.id_length <= 4096 else ""
                row.id_parts.clear()
                row.id_length = 0
                if row.id_count != 1 or not _IDENTITY.fullmatch(identity):
                    row.invalid = True
                    self._partial("invalid_service_identity")
                else:
                    row.identity = identity
                    self._flush_identity()
            return
        if len(path) == 1:
            self._partial("invalid_service_row")
            return
        if row is not None and path == (row.index, "Spec"):
            row.invalid = True
            self._partial("invalid_service_spec")
            return
        if not self._included(path):
            return
        if self.scalar is None:
            self.parts.append(text)
            self.size += len(text.encode("utf-8"))
            if self.size > 65_536:
                self.scalar = DiskBackedText()
                for part in self.parts:
                    self.scalar.append_text(part)
                self.parts.clear()
        else:
            self.scalar.append_text(text)
        if final:
            if self.scalar is not None:
                self.scalar.finish()
                value: Any = self.scalar
                self.scalar = None
            else:
                value = "".join(self.parts)
            self.parts.clear()
            self.size = 0
            self.contexts.value(path, value)

    def _primitive(self, item: tuple[JSONPath, Any]) -> None:
        path, value = item
        row = self.row
        if len(path) == 1 or (row is not None and path in {(row.index, "ID"), (row.index, "Spec")}):
            if row is not None:
                row.invalid = True
            self._partial("invalid_service_row")
        elif self._included(path):
            self.contexts.value(path, value)

    def close(self, *, flush: bool) -> None:
        try:
            self.contexts.close(flush=flush)
        finally:
            if self.scalar is not None:
                self.scalar.close()
                self.scalar = None
            if self.row is not None and self.row.pending is not None:
                self.row.pending.finish()
            self.row = None
            self.parts.clear()
            self.parser.close()
            self.parser.stack.clear()
            self.parser.on_string = lambda *_args: None
            self.parser.on_container = self.parser.on_container_end = self.parser.on_primitive = None


def _read_services(
    collector: DiscoveryCollector, pool: Any, base: str, endpoint: int, headers: Mapping[str, str], timeout: float
) -> None:
    source = f"portainer/environment/{endpoint}/services"
    url = base.rstrip("/") + f"/api/endpoints/{endpoint}/docker/services"
    status: int | None = None
    reason: str | None = None
    cancelled = False

    class StopRead(Exception):
        pass

    with collector.source_attempt(CATALOG, scope=source, content=False) as catalog:
        with collector.source_attempt(SPECS, scope=source) as specs:
            with DiscoveryFrontier() as seen:
                reader = _Specifications(collector, source, seen)

                def on_response(code: int, response_headers: Mapping[str, str]) -> None:
                    nonlocal status, reason
                    status = catalog.status = specs.status = code
                    if code != 200:
                        raise StopRead
                    media = next(
                        (str(v).lower() for k, v in response_headers.items() if str(k).lower() == "content-type"), ""
                    )
                    if media and "json" not in media:
                        reason = "unexpected_content_type"
                        raise StopRead

                def on_chunk(chunk: bytes) -> None:
                    nonlocal reason
                    if status != 200:
                        reason = "response_headers_unverified"
                        raise StopRead
                    if not collector.charge(len(chunk)):
                        reason = "discover_time" if time.monotonic() >= collector.deadline else "internal_read_portion"
                        raise StopRead
                    reader.parser.feed(chunk)

                try:
                    response = pool.request_stream(
                        "GET",
                        url,
                        headers=dict(headers),
                        timeout=min(timeout, max(0.001, collector.deadline - time.monotonic())),
                        deadline=collector.deadline,
                        chunk_size=65_536,
                        on_response=on_response,
                        on_chunk=on_chunk,
                        allow_cross_origin_redirects=False,
                        preserve_authorization_on_cross_origin=False,
                    )
                    if status != 200 or response.status != 200 or response.error or response.truncated:
                        reason = (
                            reason
                            or response.error
                            or ("truncated_response" if response.truncated else f"HTTP {response.status}")
                        )
                        raise StopRead
                    reader.parser.finish()
                    if reader.parser.root_kind != "array":
                        reason = "invalid_service_catalog_root"
                        raise StopRead
                    catalog.accept(0)
                    specs.accept(0)
                except (KeyboardInterrupt, NestedSchedulerCancelled):
                    cancelled = True
                    raise
                except (StopRead, OSError, ValueError, UnicodeError, TimeoutError) as exc:
                    if status in {404, 405, 501}:
                        catalog.unsupported = specs.unsupported = True
                    elif status == 503:
                        info = read_json(
                            collector,
                            pool,
                            base.rstrip("/") + f"/api/endpoints/{endpoint}/docker/info",
                            source + "/support",
                            source_class="portainer.swarm_service_support",
                            headers=headers,
                            timeout=timeout,
                            required_fields=("Swarm",),
                            scan=False,
                        )
                        swarm = info.get("Swarm") if isinstance(info, Mapping) else None
                        if isinstance(swarm, Mapping) and str(swarm.get("LocalNodeState") or "").lower() == "inactive":
                            catalog.unsupported = specs.unsupported = True
                        else:
                            collector.partial(source, "HTTP 503 (swarm_support_unverified)")
                    else:
                        collector.partial(
                            source,
                            "access_denied"
                            if status in {401, 403}
                            else reason
                            or (
                                "discover_time"
                                if isinstance(exc, TimeoutError)
                                else "invalid_json"
                                if isinstance(exc, (ValueError, UnicodeError))
                                else "read_failed"
                            ),
                        )
                finally:
                    reader.close(flush=status == 200 and not cancelled and collector.allowed())


def discover_service_specs(
    ctx: Any,
    record: Mapping[str, Any],
    inventory: Mapping[str, Any],
    collector: DiscoveryCollector,
    *,
    pool: Any = None,
) -> None:
    """Scan full returned specs inside the selected actor/environment scope."""
    collector.declare_sources("swarm_service_catalog", "swarm_service_specs")
    if getattr(ctx.args, "container", None):
        return  # No reliable container-to-service relation is established here.
    ui = record.get("ui")
    ui = ui if isinstance(ui, Mapping) else {}
    base = str(ui.get("endpoint") or "")
    try:
        parsed = urlsplit(base)
        valid_base = (
            parsed.scheme in {"http", "https"}
            and bool(parsed.hostname)
            and not (parsed.username or parsed.password or parsed.query or parsed.fragment)
        )
        _ = parsed.port
    except ValueError:
        valid_base = False
    if not valid_base:
        collector.partial("portainer/services", "panel_endpoint_unavailable")
        return
    section = inventory.get("environments")
    records = section.get("records") if isinstance(section, Mapping) else None
    if not isinstance(records, list) or not isinstance(section, Mapping):
        collector.partial("portainer/services", "environment_inventory_unavailable")
        return
    if section.get("partial") or section.get("status"):
        collector.partial("portainer/services", "environment_inventory_incomplete")
    headers = {}
    for name, header, prefix in (
        ("session_token", "Authorization", "Bearer "),
        ("session_api_key", "X-API-Key", ""),
        ("session_cookie", "Cookie", ""),
        ("session_authorization", "Authorization", ""),
    ):
        if ui.get(name):
            headers[header] = prefix + str(ui[name])
    timeout = float(getattr(ctx.args, "timeout", 5.0) or 5.0)
    selector = str(getattr(ctx.args, "endpoint", "") or "").strip()
    selected_id: int | None = None
    if selector:
        for environment in records:
            if not collector.allowed():
                return
            endpoint = environment.get("Id") if isinstance(environment, Mapping) else None
            if (
                type(endpoint) is int
                and endpoint > 0
                and selector in {str(endpoint), str(environment.get("Name") or "")}
            ):
                if selected_id is not None and selected_id != endpoint:
                    collector.partial("portainer/services", "selected_environment_ambiguous")
                    return
                selected_id = endpoint
        if selected_id is None:
            collector.partial("portainer/services", "selected_environment_unavailable")
            return

    def read(selected_pool: Any) -> None:
        selected = False
        with DiscoveryFrontier() as seen_endpoints:
            for environment in records:
                if not collector.allowed():
                    return
                endpoint = environment.get("Id") if isinstance(environment, Mapping) else None
                if type(endpoint) is not int or endpoint <= 0:
                    collector.partial("portainer/services", "invalid_environment_identity")
                    continue
                if selector and endpoint != selected_id:
                    continue
                selected = True
                if seen_endpoints.claim(str(endpoint)):
                    _read_services(collector, selected_pool, base, endpoint, headers, timeout)
        if selector and not selected:
            collector.partial("portainer/services", "selected_environment_unavailable")

    if pool is not None:
        read(pool)
    elif collector.allowed() and records:
        with closing(
            HttpSessionPool(
                timeout=timeout,
                insecure=not bool(getattr(ctx.args, "secure", False)),
                proxy=getattr(ctx.args, "_proxy_config", None),
                retries=0,
            )
        ) as owned_pool:
            read(owned_pool)
