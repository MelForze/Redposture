"""Shared disk-backed discovery helpers for the new inventory API adapters."""

from __future__ import annotations

import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

from .discovery_http_reader import read_json
from .discovery_sources import SourceManifest
from .storage_discovery import DiscoveryCollector


def _target_key(base: str) -> tuple[str, str | None, int, str, str]:
    origin = urlsplit(base)
    return (
        origin.scheme.lower(),
        origin.hostname,
        origin.port or (443 if origin.scheme == "https" else 80),
        origin.path.rstrip("/"),
        origin.query,
    )


@dataclass
class _TargetDiscoveryClock:
    target: tuple[str, str | None, int, str, str]
    started_at: float | None = None


_TARGET_DISCOVERY_CLOCK: ContextVar[_TargetDiscoveryClock | None] = ContextVar(
    "inventory_target_discovery_clock", default=None
)


@contextmanager
def target_discovery_budget(base: str) -> Iterator[None]:
    """Share only the first discovery start across one target's credential runs.

    Authentication, object data and findings stay private to each run. The
    clock starts lazily at the first collector, not during service/login work;
    a new command/target owns a new scope even on a reused worker thread.
    """
    token = _TARGET_DISCOVERY_CLOCK.set(_TargetDiscoveryClock(_target_key(base)))
    try:
        yield
    finally:
        _TARGET_DISCOVERY_CLOCK.reset(token)


def new_collector(module: str, base: str, row: dict[str, Any], seconds: float) -> DiscoveryCollector:
    origin = urlsplit(base)
    authenticated = row.get("auth", {}).get("status") == "accepted"
    record = {
        "provided_credentials_ok": authenticated,
        "anonymous_access": row.get("auth", {}).get("status") == "anonymous",
    }
    context = SimpleNamespace(
        host=origin.hostname,
        port=origin.port or (443 if origin.scheme == "https" else 80),
        args=SimpleNamespace(discover_time=seconds, output_format="json"),
    )
    shared = _TARGET_DISCOVERY_CLOCK.get()
    if shared is not None and shared.target == _target_key(base):
        if shared.started_at is None:
            shared.started_at = time.monotonic()
        context.discovery_started_at = shared.started_at
    return DiscoveryCollector(module, context, record)


def read_source(
    collector: DiscoveryCollector,
    pool: Any,
    base: str,
    path: str,
    *,
    source_class: str,
    headers: Mapping[str, str],
    timeout: float,
    required_fields: tuple[str, ...] = (),
    root: str = "object",
    scan: bool = True,
    method: str = "GET",
    body: bytes | None = None,
    validate: Callable[[Any], bool] | None = None,
    source_locator: str | None = None,
) -> Any:
    """Use the shared streaming reader for fixed read-only API calls.

    Callers own product/schema validation, pagination and authenticated headers.
    POST supports read-only RPC APIs such as Zabbix, using caller-supplied bodies.
    """
    if not path.startswith("/") or path.startswith("//"):
        raise ValueError("source path must be relative to the selected API base")
    if method not in {"GET", "POST"}:
        raise ValueError("unsupported discovery read method")
    collector.declare_sources(source_class)
    locator = source_locator or path

    class RequestPool:
        def request_stream(self, _method: str, url: str, **kwargs: Any) -> Any:
            kwargs["follow_redirects_enabled"] = False
            kwargs["timeout"] = min(float(kwargs.get("timeout", timeout)), float(getattr(pool, "timeout", timeout)))
            if body is not None:
                kwargs["body"] = body
            return pool.request_stream(method, url, **kwargs)

    value = read_json(
        collector,
        RequestPool(),
        base.rstrip("/") + path,
        locator,
        source_class=collector.module + "." + source_class,
        headers=headers,
        timeout=timeout,
        required_fields=required_fields,
        root=root,
        scan=scan and validate is None,
    )
    if value is not None and validate is not None:
        try:
            valid = validate(value)
            if not valid:
                collector.partial(path, "invalid_source_schema")
            elif scan:
                before = collector.partial_events
                scanned = collector.add(locator, value, charge=False)
                valid = scanned and collector.partial_events == before
        except (OSError, TimeoutError) as error:
            collector.partial(path, "discover_time" if isinstance(error, TimeoutError) else "source_storage_failure")
            valid = False
        if not valid:
            if collector.source_manifest is not None:
                collector.source_manifest.finish(collector.module + "." + source_class, complete=False)
            return None
    return value


def finish_discovery(row: dict[str, Any], collector: DiscoveryCollector) -> None:
    row["content_discovery"] = collector.result()


def record_unread_source(collector: DiscoveryCollector, source_class: str, state: str) -> None:
    """Retain a preflight denial instead of silently omitting its content source.

    Count/list preflights have already attempted access. They do not constitute
    a content read, and a denied or unavailable preflight must not let other
    successful sources turn this requested discovery into ``complete``.
    """
    if collector.source_manifest is None:
        collector.source_manifest = SourceManifest()
    source = collector.module + "." + source_class
    collector.source_manifest.request(source)
    collector.source_manifest.finish(
        source, complete=False, denied=state == "denied", unsupported=state == "unsupported"
    )
    collector.partial(source_class, "access_denied" if state == "denied" else "source_not_confirmed")
