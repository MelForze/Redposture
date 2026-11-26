"""Read returned configuration metadata without executing its described sources."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable, Generator, Iterable, Iterator
from dataclasses import dataclass
from itertools import chain, islice
from typing import Any

from ....data_discovery import _scan_portioned_value
from ....discovery_frontier import DiscoveryFrontier
from ....discovery_matches import SpoolingSecretMatches
from ....discovery_sources import SourceManifest
from ....discovery_spool import SpoolingRecords
from ....discovery_values import DiskBackedText
from ....scheduler import NestedSchedulerCancelled
from ....secret_detection import detector_matches, fingerprint
from .findings import FindingStore
from .inventory import quote_literal

CONFIGURATION_KINDS = frozenset({"table_configuration", "dictionary_source"})
_BATCH_SIZE = 256
_SYSTEM_DATABASES = frozenset({"system", "information_schema", "INFORMATION_SCHEMA"})
_SERVER_ACCESS_DENIED = re.compile(
    r"^\s*(?:Code:\s*497\b|Received ClickHouse exception,\s*code:\s*497\b)", re.IGNORECASE
)
_SERVER_MASK = "[HIDDEN]"
_SERVER_MASK_SHA256 = hashlib.sha256(_SERVER_MASK.encode()).hexdigest()


class _LocalQueryError(str):
    """Keep a caught local failure distinct from a returned server response."""


@dataclass(frozen=True)
class ConfigurationResult:
    partial: bool
    reason: str | None
    bytes_scanned: int
    diagnostics: tuple[str, ...]


def content_checkpoint_finding(raw: dict[str, Any]) -> dict[str, Any] | None:
    """Expire only this reader's locations before re-reading current configuration."""
    locations = raw.get("locations") or []
    retained = SpoolingRecords()
    removed = False
    for location in locations:
        if isinstance(location, dict) and location.get("source_kind") in CONFIGURATION_KINDS:
            removed = True
        else:
            retained.append(location)
    retained.finish()
    if not removed:
        return raw
    declared = max(int(raw.get("occurrences") or 0), int(raw.get("location_count") or 0))
    missing = max(0, declared - len(locations), int(raw.get("locations_complete") is False))
    if not retained and not missing:
        return None
    result = dict(raw)
    result["locations"] = retained
    result["occurrences"] = result["location_count"] = len(retained) + missing
    if missing or raw.get("locations_complete") is False:
        result["locations_complete"] = False
    owned_primary = raw.get("source_kind") in CONFIGURATION_KINDS
    if not owned_primary and locations:
        original_primary = locations[0]
        owned_primary = (
            isinstance(original_primary, dict)
            and original_primary.get("source_kind") in CONFIGURATION_KINDS
            and raw.get("configuration_field") is not None
            and not raw.get("column")
            and all(
                raw.get(key) == original_primary.get(key)
                for key in ("database", "table", "configuration_field", "object_path")
            )
        )
    if owned_primary:
        for key in ("source_kind", "configuration_field", "dictionary", "range", "scanned_context"):
            result.pop(key, None)
        first = retained[0] if retained else {}
        if isinstance(first, dict):
            for key in ("database", "table", "column", "object_path", "partition"):
                if key in first:
                    result[key] = first[key]
                else:
                    result.pop(key, None)
    return result


def refresh_checkpoint_report(raw: Any, findings: FindingStore) -> dict[str, Any] | None:
    """Invalidate this reader's old report evidence without changing content progress."""
    if not isinstance(raw, dict):
        return None
    owned = frozenset(
        "clickhouse." + name
        for name in (
            "configuration_schema",
            "table_configuration",
            "dictionary_catalog",
            "dictionary_sources",
        )
    )
    sources = raw.get("sources") or ()
    if not any(isinstance(row, dict) and row.get("id") in owned for row in sources):
        return None
    result = dict(raw.items())
    refreshed = []
    for source in sources:
        if isinstance(source, dict) and source.get("id") in owned:
            refreshed.append(
                {**source, "requested": 0, "read": 0, "denied": 0, "unsupported": False, "complete": False}
            )
        else:
            refreshed.append(source)
    result.update(
        sources=refreshed,
        findings=findings.sorted_values(),
        finding_count=len(findings),
        occurrence_count=findings.occurrence_count(),
        status="partial",
        configuration_bytes_scanned=0,
        configuration_diagnostics=["configuration_refresh_required"],
    )
    prior_reasons = list(raw.get("partial_reasons") or ())
    if "configuration_refresh_required" not in prior_reasons:
        prior_reasons.append("configuration_refresh_required")
    result["partial_reasons"] = prior_reasons
    return result


def _collect_configuration(
    inventory: Any,
    inventory_errors: Iterable[str],
    *,
    query_rows: Callable[[str], tuple[Any, str | None]],
    findings: FindingStore,
    manifest: SourceManifest,
    enabled: tuple[str, ...],
    excluded: Callable[[str, str], bool],
    deadline: float | None,
    cancelled: Callable[[], bool],
    on_findings: Callable[[list[dict[str, Any]]], None] | None = None,
    progress: dict[str, int],
    on_progress: Callable[[int], None] | None,
    on_diagnostics: Callable[[tuple[str, ...]], None] | None,
) -> ConfigurationResult:
    """One selected session; bounded key batches and separate query-response evidence."""
    reasons: set[str] = set()

    def note(reason: str) -> None:
        reasons.add(reason)
        if on_diagnostics is not None:
            on_diagnostics(tuple(sorted(reasons)))

    broken_responses: set[str] = set()
    bytes_scanned = 0
    stopped: str | None = None
    for source in ("configuration_schema", "table_configuration", "dictionary_catalog", "dictionary_sources"):
        manifest.declare("clickhouse." + source)

    def check() -> bool:
        nonlocal stopped
        if cancelled():
            stopped = "cancelled"
        elif deadline is not None and time.monotonic() >= deadline:
            stopped = "discover_time"
        if stopped:
            note(stopped)
            return False
        return True

    def denied(error: str | None) -> bool:
        # Local filesystem/socket failures and ambiguous prose do not prove a
        # server ACL denial. Both supported drivers retain code 497 in their
        # returned ClickHouse exception text; unrelated codes stay unknown.
        return bool(error and not isinstance(error, _LocalQueryError) and _SERVER_ACCESS_DENIED.match(error))

    def request(source: str, sql: str) -> tuple[Any, str | None]:
        nonlocal stopped
        if not check():
            return None, stopped
        manifest.request("clickhouse." + source, scope="fresh_configuration_query_responses")
        try:
            rows, error = query_rows(sql)
        except NestedSchedulerCancelled:
            stopped = "cancelled"
            rows, error = None, stopped
        except (OSError, ValueError, RuntimeError) as exc:
            rows, error = None, _LocalQueryError(str(exc))
        if error or rows is None:
            note(source + ":" + ("permission_denied" if denied(error) else "query_error"))
        return rows, error

    def finish(source: str, *, complete: bool, error: str | None = None, unsupported: bool = False) -> None:
        name = "clickhouse." + source
        if complete:
            manifest.read(name)
        manifest.finish(name, complete=complete, denied=denied(error), unsupported=unsupported)

    def iter_rows(rows: Any, source: str) -> Generator[Any, None, None]:
        nonlocal stopped
        try:
            iterator = iter(rows)
        except TypeError:
            note(source + ":invalid_response")
            broken_responses.add(source)
            return
        try:
            while check():
                try:
                    row = next(iterator)
                except StopIteration:
                    return
                except NestedSchedulerCancelled:
                    stopped = "cancelled"
                    note(stopped)
                    broken_responses.add(source)
                    return
                except (OSError, ValueError, RuntimeError):
                    note(source + ":read_incomplete")
                    broken_responses.add(source)
                    return
                yield row
        finally:
            close = getattr(iterator, "close", None)
            if callable(close):
                close()

    def schema(relation: str, required: tuple[str, ...], sample_key: tuple[str, str]) -> tuple[str, ...] | None:
        source = "table_configuration" if relation == "tables" else "dictionary_sources"
        table = inventory.get(("system", relation)) if hasattr(inventory, "get") else None
        column_failure = any(str(error).startswith("system.columns:") for error in inventory_errors)
        fields: dict[str, str] = {}
        wanted = frozenset(("database", "name", *required))
        known = table is not None and bool(table.columns) and not column_failure and not table.inventory_errors
        if known:
            assert table is not None
            fields = {column.name: column.type_name for column in table.columns if column.name in wanted}
        else:
            sql = (
                "SELECT name,type FROM system.columns WHERE database='system' AND table="
                + quote_literal(relation)
                + " ORDER BY position"
            )
            rows, error = request("configuration_schema", sql)
            valid = rows is not None and error is None
            if rows is not None:
                for row in iter_rows(rows, "configuration_schema"):
                    if not check():
                        valid = False
                        break
                    if (
                        not isinstance(row, (list, tuple))
                        or len(row) != 2
                        or not all(isinstance(value, str) and value for value in row)
                    ):
                        valid = False
                        continue
                    if row[0] not in wanted:
                        continue
                    if row[0] in fields:
                        valid = False
                        continue
                    fields[row[0]] = row[1]
            valid = valid and "configuration_schema" not in broken_responses and stopped is None
            finish("configuration_schema", complete=valid, error=error)
            if not valid and not denied(error):
                note(source + ":schema_unavailable")
                manifest.finish("clickhouse." + source, complete=False)
                return None
            if not fields or not valid:
                # SHOW visibility for system.columns can be narrower than
                # permission to SELECT the actual metadata fields. Obtain
                # server-confirmed types from one row of that same relation;
                # do not assume types from an empty or denied catalogue.
                names = ("database", "name", *required)
                rows, error = request(
                    "configuration_schema",
                    "SELECT "
                    + ",".join("toTypeName(" + name + ")" for name in names)
                    + " FROM system."
                    + relation
                    + " WHERE database="
                    + quote_literal(sample_key[0])
                    + " AND name="
                    + quote_literal(sample_key[1])
                    + " LIMIT 1",
                )
                probe_valid = rows is not None and error is None
                first: Any = None
                if rows is not None:
                    iterator = iter_rows(rows, "configuration_schema")
                    missing = object()
                    try:
                        first = next(iterator, missing)
                        tail = next(iterator, missing)
                    finally:
                        iterator.close()
                    probe_valid = bool(
                        probe_valid
                        and isinstance(first, (list, tuple))
                        and len(first) == len(names)
                        and all(type(value) is str and value == "String" for value in first)
                        and tail is missing
                    )
                probe_valid = probe_valid and "configuration_schema" not in broken_responses and stopped is None
                finish("configuration_schema", complete=probe_valid, error=error)
                if not probe_valid:
                    note(source + ":type_probe_unavailable")
                    manifest.finish("clickhouse." + source, complete=False)
                    return None
                fields = dict(zip(names, first, strict=True))
            known = True
        if not all(fields.get(name) == "String" for name in ("database", "name")):
            note(source + ":identity_schema_unavailable")
            manifest.finish("clickhouse." + source, complete=False)
            return None
        selected = tuple(name for name in required if fields.get(name) == "String")
        if len(selected) != len(required):
            note(source + ":unsupported_fields")
            manifest.finish("clickhouse." + source, complete=False, unsupported=True)
        return selected

    def keys() -> Iterator[tuple[str, str]]:
        for table in inventory:
            if not check():
                return
            if table.database not in _SYSTEM_DATABASES and not excluded(table.database, table.full_name):
                yield table.database, table.name

    def scan(database: str, name: str, field: str, value: str | DiskBackedText, source_kind: str) -> bool:
        nonlocal bytes_scanned
        try:
            matches, used, complete = _scan_portioned_value(value, "$", 65_536, _deadline=deadline)
            bytes_scanned += used
            progress["bytes_scanned"] = bytes_scanned
            if on_progress is not None:
                on_progress(bytes_scanned)
            matches = SpoolingSecretMatches(match for match in matches if detector_matches(match, enabled))
            for match in matches:
                if not check():
                    return False
                if not isinstance(match.value, (str, DiskBackedText)):
                    continue
                if (isinstance(match.value, str) and match.value == _SERVER_MASK) or (
                    isinstance(match.value, DiskBackedText)
                    and match.value.byte_length == len(_SERVER_MASK)
                    and match.value.digest == _SERVER_MASK_SHA256
                ):
                    # ClickHouse renders protected metadata arguments with
                    # this marker. Keep visibility partial instead of calling
                    # the placeholder a recovered password. Ordinary table
                    # values use the unchanged shared detector path.
                    note(source_kind + ":server_redacted")
                    continue
                identity = fingerprint(match.value)
                key = "value:" + identity
                location = {
                    "source_kind": source_kind,
                    "database": database,
                    "table": name,
                    "configuration_field": field,
                    "object_path": match.object_path,
                }
                previous = findings.get(key)
                now = time.time()
                item = previous or {
                    "type": match.detector,
                    "confidence": match.confidence,
                    **location,
                    "fingerprint": identity,
                    "value": match.value,
                    "occurrences": 0,
                    "location_count": 0,
                    "locations": [],
                    "first_seen": now,
                    "last_seen": now,
                }
                item["last_seen"] = now
                findings.record_location(key, item, location)
                if previous is None and on_findings is not None:
                    on_findings([findings[key]])
            return complete
        except (OSError, ValueError, TimeoutError):
            note(source_kind + ":scan_incomplete")
            return False

    def batches(
        relation: str, fields: tuple[str, ...], selected_keys: Iterable[tuple[str, str]], source: str, kind: str
    ) -> None:
        iterator = iter(selected_keys)
        while check():
            batch = tuple(islice(iterator, _BATCH_SIZE))
            if not batch:
                return
            expected = set(batch)
            seen: set[tuple[str, str]] = set()
            predicate = ",".join(
                "(" + quote_literal(database) + "," + quote_literal(name) + ")" for database, name in batch
            )
            sql = (
                "SELECT database,name,"
                + ",".join(fields)
                + " FROM system."
                + relation
                + " WHERE (database,name) IN ("
                + predicate
                + ") ORDER BY database,name"
            )
            rows, error = request(source, sql)
            valid = rows is not None and error is None
            if rows is not None:
                for row in iter_rows(rows, source):
                    if not check():
                        valid = False
                        break
                    if (
                        not isinstance(row, (list, tuple))
                        or len(row) != 2 + len(fields)
                        or not all(isinstance(value, str) and value for value in row[:2])
                    ):
                        valid = False
                        continue
                    key = (row[0], row[1])
                    if key not in expected or key in seen:
                        valid = False
                        continue
                    if not all(isinstance(value, (str, DiskBackedText)) for value in row[2:]):
                        valid = False
                        continue
                    seen.add(key)
                    for field, value in zip(fields, row[2:], strict=True):
                        if not scan(key[0], key[1], field, value, kind):
                            valid = False
            valid = valid and source not in broken_responses and stopped is None
            if seen != expected:
                valid = False
            finish(source, complete=valid, error=error)
            if not valid:
                note(source + ":incomplete_response")

    if check():
        table_keys = iter(keys())
        first_keys = tuple(islice(table_keys, _BATCH_SIZE))
        if first_keys:
            table_fields = schema("tables", ("create_table_query", "engine_full"), first_keys[0])
            if table_fields:
                batches(
                    "tables",
                    table_fields,
                    chain(first_keys, table_keys),
                    "table_configuration",
                    "table_configuration",
                )
    if check():
        rows, error = request(
            "dictionary_catalog", "SELECT database,name FROM system.dictionaries ORDER BY database,name"
        )
        valid = rows is not None and error is None
        selected = SpoolingRecords()
        with DiscoveryFrontier() as seen:
            if rows is not None:
                for row in iter_rows(rows, "dictionary_catalog"):
                    if not check():
                        valid = False
                        break
                    if (
                        not isinstance(row, (list, tuple))
                        or len(row) != 2
                        or not all(isinstance(value, str) and value for value in row)
                    ):
                        valid = False
                        continue
                    database, name = row
                    if not seen.claim(json.dumps([database, name], ensure_ascii=False)):
                        valid = False
                        continue
                    if database not in _SYSTEM_DATABASES and not excluded(database, database + "." + name):
                        selected.append({"database": database, "name": name})
        selected.finish()
        valid = valid and "dictionary_catalog" not in broken_responses and stopped is None
        finish("dictionary_catalog", complete=valid, error=error)
        if not valid:
            note("dictionary_catalog:incomplete_response")
        if selected and check():
            first_dictionary = selected[0]
            dictionary_fields = schema(
                "dictionaries", ("source",), (first_dictionary["database"], first_dictionary["name"])
            )
            if dictionary_fields:
                batches(
                    "dictionaries",
                    dictionary_fields,
                    ((row["database"], row["name"]) for row in selected),
                    "dictionary_sources",
                    "dictionary_source",
                )
    return ConfigurationResult(
        bool(reasons),
        stopped or ("configuration_incomplete" if reasons else None),
        bytes_scanned,
        tuple(sorted(reasons)),
    )


def collect_configuration(
    inventory: Any,
    inventory_errors: Iterable[str],
    *,
    query_rows: Callable[[str], tuple[Any, str | None]],
    findings: FindingStore,
    manifest: SourceManifest,
    enabled: tuple[str, ...],
    excluded: Callable[[str, str], bool],
    deadline: float | None,
    cancelled: Callable[[], bool],
    on_findings: Callable[[list[dict[str, Any]]], None] | None = None,
    on_progress: Callable[[int], None] | None = None,
    on_diagnostics: Callable[[tuple[str, ...]], None] | None = None,
) -> ConfigurationResult:
    """Retain completed source/findings evidence if the local disk reader fails."""
    progress = {"bytes_scanned": 0}
    try:
        return _collect_configuration(
            inventory,
            inventory_errors,
            query_rows=query_rows,
            findings=findings,
            manifest=manifest,
            enabled=enabled,
            excluded=excluded,
            deadline=deadline,
            cancelled=cancelled,
            on_findings=on_findings,
            progress=progress,
            on_progress=on_progress,
            on_diagnostics=on_diagnostics,
        )
    except (OSError, ValueError):
        owned = frozenset(
            "clickhouse." + name
            for name in (
                "configuration_schema",
                "table_configuration",
                "dictionary_catalog",
                "dictionary_sources",
            )
        )
        for row in manifest.result():
            if row["id"] in owned and row["requested"] > row["read"]:
                manifest.finish(row["id"], complete=False)
        if on_diagnostics is not None:
            on_diagnostics(("configuration_storage_failure",))
        return ConfigurationResult(
            True,
            "configuration_storage_failure",
            progress["bytes_scanned"],
            ("configuration_storage_failure",),
        )
