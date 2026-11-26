"""Owned, disk-backed snapshots of completed MongoDB data facts.

The runtime owns a checkpoint independently of the SDK worker. Cancellation
seals complete appended rows; pending RPC results never become evidence.
"""

from __future__ import annotations

import json
import operator
import sqlite3
import tempfile
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from typing import Any, SupportsIndex, overload

from ...discovery_spool import SpoolingRecords, SpoolingStrings

FAMILIES = frozenset({"collections", "indexes", "documents", "query_documents", "operation_results"})
_REQUEST_CONTEXT = "@request_context"
_COMMAND_REPLY = "@command_reply"
CAPABILITIES = (
    "can_list_collections",
    "can_count_documents",
    "can_list_indexes",
    "can_read_documents",
    "can_run_command",
)


@dataclass(frozen=True)
class Counts:
    successes: int = 0
    denials: int = 0
    unknown: int = 0

    def add(self, value: bool | None) -> Counts:
        return Counts(
            self.successes + int(value is True),
            self.denials + int(value is False),
            self.unknown + int(value is None),
        )

    def public(self) -> tuple[bool | None, dict[str, Any]]:
        failures = self.denials + self.unknown
        state = (
            "partial"
            if self.successes and failures
            else "allowed"
            if self.successes
            else "unknown"
            if self.unknown
            else "denied"
        )
        coverage: dict[str, Any] = {"state": state, "successes": self.successes, "failures": failures}
        if self.unknown:
            coverage["unverified"] = self.unknown
        return (True if self.successes else None if self.unknown else False), coverage


@dataclass(frozen=True)
class HighWater:
    ordinal: int
    counts: tuple[tuple[str, int], ...]
    outcomes: tuple[tuple[str, Counts], ...]
    # A snapshot contains fixed-size scalar counters, never row/SDK objects.


class _JournalStore(SpoolingRecords):
    """One temporary SQLite owner, append-only rows plus an indexed projection.

    Lifetime is existing SpoolingRecords lifetime: the last owner/view releases
    SQLite and its temporary directory. No worker needs to retain this object
    after the capsule transfers its producer reference to a sealed snapshot.
    """

    def __init__(self) -> None:
        super().__init__()
        assert self._db is not None
        self._db.execute(
            "CREATE TABLE projection (ordinal INTEGER PRIMARY KEY, family TEXT NOT NULL, database_name TEXT, "
            "scope TEXT NOT NULL, FOREIGN KEY(ordinal) REFERENCES records(ordinal))"
        )
        self._db.execute("CREATE INDEX projection_family_scope ON projection(family,scope,ordinal)")
        self._db.execute("CREATE INDEX projection_family_ordinal ON projection(family,ordinal)")
        self._db.execute("CREATE INDEX projection_family_database ON projection(family,database_name,ordinal)")

    def add(self, family: str, scope: str, row: dict[str, Any]) -> None:
        # Called under the capsule's local store lock, NEVER a runtime ledger
        # lock. A torn encoded row is invisible until a complete operation's
        # high-water advances. Existing disposable SQLite codec is reused.
        self.append(row)
        assert self._db is not None
        self._db.execute(
            "INSERT INTO projection(ordinal,family,scope,database_name) VALUES (?,?,?,?)",
            (self._count, family, scope, row.get("database")),
        )

    def read_single(self, family: str, high_water: int) -> Mapping[str, Any] | None:
        """Read a single owned context/reply, never flatten a data family."""
        with closing(sqlite3.connect(self._path)) as reader:
            row = reader.execute(
                "SELECT records.payload FROM projection JOIN records USING(ordinal) "
                "WHERE projection.family=? AND projection.ordinal<=? ORDER BY projection.ordinal LIMIT 1",
                (family, high_water),
            ).fetchone()
        if row is None:
            return None
        value = self._load_record(row[0])
        if not isinstance(value, Mapping):
            raise ValueError("checkpoint context/reply must be an object")
        return value


class PrefixRows(SpoolingRecords):
    """Read-only recognized disk container, bound to one sealed high-water.

    This list subclass is recognized by contains_spooled/iter_json_chunks and
    remains lazy through AuditRecord.from_mapping/to_dict. It does NOT copy the
    source DB or hold its producer capsule/SDK worker alive.
    """

    def __init__(self, owner: _JournalStore, high_water: HighWater, family: str) -> None:
        # Deliberately do not call the writable SpoolingRecords constructor.
        list.__init__(self)
        self._owner = owner
        self._high_water = high_water.ordinal
        self._family = family
        self._count = dict(high_water.counts)[family]
        self._disk_refs = owner._disk_refs
        self._spool_refs = owner._spool_refs

    def __del__(self) -> None:
        # No inherited destructor: only the actual _JournalStore may unlink.
        # Releasing this view drops a normal strong owner reference once.
        pass

    def finish(self) -> None:
        # The owner is already sealed/finished; views cannot close other views.
        pass

    def append(self, value: Any, *, sort_key: str = "") -> None:
        raise TypeError("completed-prefix views are read-only")

    def iter_scope(self, scope: str | None = None, *, reverse: bool = False) -> Iterator[Mapping[str, Any]]:
        clause = " AND projection.scope=?" if scope is not None else ""
        direction = "DESC" if reverse else "ASC"
        params: tuple[Any, ...] = (self._family, self._high_water)
        if scope is not None:
            params += (scope,)
        with closing(sqlite3.connect(self._owner._path)) as reader:
            for (payload,) in reader.execute(
                "SELECT records.payload FROM projection JOIN records USING(ordinal) "
                f"WHERE projection.family=? AND projection.ordinal<=?{clause} ORDER BY projection.ordinal {direction}",
                params,
            ):
                value = self._owner._load_record(payload)
                if not isinstance(value, Mapping):
                    raise ValueError("checkpoint row must be an object")
                yield value

    def __iter__(self) -> Iterator[Mapping[str, Any]]:
        return self.iter_scope()

    def iter_reversed(self) -> Iterator[Mapping[str, Any]]:
        return self.iter_scope(reverse=True)

    @overload
    def __getitem__(self, index: SupportsIndex, /) -> Mapping[str, Any]: ...

    @overload
    def __getitem__(self, index: slice, /) -> list[Mapping[str, Any]]: ...

    def __getitem__(self, index: SupportsIndex | slice, /) -> Mapping[str, Any] | list[Mapping[str, Any]]:
        if isinstance(index, slice):
            start, stop, step = index.indices(len(self))
            if step > 0:
                return list(islice(self, start, stop, step))
            return list(islice(reversed(self), len(self) - 1 - start, len(self) - 1 - stop, -step))
        position = operator.index(index)
        if position < 0:
            position += len(self)
        if position < 0 or position >= len(self):
            raise IndexError(position)
        return next(islice(self, position, position + 1))


@dataclass(frozen=True)
class SealedPrefix:
    owner: _JournalStore
    high_water: HighWater

    def fields(self, requested: frozenset[str]) -> dict[str, Any]:
        fields: dict[str, Any] = {
            family: PrefixRows(self.owner, self.high_water, family) if family in requested else []
            for family in FAMILIES
        }
        capabilities: dict[str, bool | None] = {key: None for key in CAPABILITIES}
        coverage: dict[str, dict[str, Any]] = {}
        for key, counts in self.high_water.outcomes:
            capabilities[key], coverage[key] = counts.public()
        fields.update(capabilities=capabilities, capability_coverage=coverage, partial=True)
        # can_list_databases/database_names/database_count are derived by the
        # module's explicit cached-database policy, never borrowed from another
        # actor's credential_capabilities or another selected DB.
        return fields


class MongoDataCheckpoint:
    """Local completed-fact journal owned by the coordinator, not its SDK.

    The factory receives a generation-bound, lock-free cancellation predicate
    from the runtime. No SDK calls, callbacks, formatting or sink I/O occurs
    under the credential ledger lock. One row is encoded once; snapshots keep
    fixed-size counts and lazy disk views rather than cumulative copies.
    """

    def __init__(
        self,
        cancelled: Callable[[], bool],
        *,
        requested: frozenset[str],
        database_names: list[str] | None,
        database_access: bool | None,
        show_databases: bool,
        render_limits: dict[str, int | None] | None = None,
        request_context: dict[str, Any] | None = None,
    ) -> None:
        self._cancelled = cancelled
        self._lock = threading.Lock()
        self._closed = False
        self._store: _JournalStore | None = None
        self._sealed: SealedPrefix | None = None
        self._counts = {family: 0 for family in FAMILIES}
        self._outcomes: dict[str, Counts] = {}
        self._working_counts = dict(self._counts)
        self._working_outcomes: dict[str, Counts] = {}
        self._mark = HighWater(0, tuple(self._counts.items()), ())
        self._storage_error: str | None = None
        self._requested = requested | {"operation_results"}
        self._database_access = database_access
        self._database_count = len(database_names) if isinstance(database_names, list) else None
        self._names: SpoolingStrings | None = None
        self._render_limits = dict(render_limits or {})
        self._command_requested = request_context is not None and request_context.get("nosql_command") is not None
        self._command_reply_staged = False
        try:
            self._store = _JournalStore()
            if request_context is not None:
                # Immutable input context is known before an operation starts.
                # It stays on disk, outside the runtime's plain auth metadata.
                self._store.add(_REQUEST_CONTEXT, "[]", request_context)
                self._mark = HighWater(self._store._count, tuple(self._counts.items()), ())
            if show_databases and isinstance(database_names, list):
                self._names = SpoolingStrings(database_names)
                self._names.finish()
        except Exception as exc:  # noqa: BLE001 - preserve auth if local disk fails
            self._storage_error = str(exc)

    def _add_locked(self, family: str, row: dict[str, Any], capability: str | None, ok: bool | None) -> None:
        store = self._store
        if store is None or self._storage_error is not None:
            return
        try:
            scope = json.dumps([row.get("database"), row.get("collection")], ensure_ascii=False)
            store.add(family, scope, row)
            counts = {**self._working_counts, family: self._working_counts[family] + 1}
            outcomes = self._working_outcomes
            if capability is not None:
                outcomes = {**outcomes, capability: outcomes.get(capability, Counts()).add(ok)}
            # These rows remain private until the complete operation group is
            # published. A seal during copying retains the prior high-water.
            self._working_counts, self._working_outcomes = counts, outcomes
        except Exception as exc:  # noqa: BLE001 - disk failure is not access denial
            # Disable future appends: a later mark must not expose a torn tail.
            self._storage_error = str(exc)

    def add(self, family: str, row: dict[str, Any]) -> None:
        if family not in FAMILIES or family == "operation_results":
            raise ValueError("invalid completed data family")
        if family not in self._requested:
            return
        with self._lock:
            if not self._closed and self._sealed is None and not self._cancelled():
                self._add_locked(family, row, None, None)

    def note(self, capability: str, ok: bool | None, row: dict[str, Any]) -> None:
        if capability not in CAPABILITIES or type(ok) not in (bool, type(None)):
            raise ValueError("invalid completed capability evidence")
        with self._lock:
            if not self._closed and self._sealed is None and not self._cancelled():
                self._add_locked("operation_results", row, capability, ok)

    def positive_prefix(self, capability: str) -> None:
        """A partial cursor returned rows without a completed operation row."""
        with self._lock:
            if not self._closed and self._sealed is None and not self._cancelled() and self._storage_error is None:
                outcomes = {
                    **self._working_outcomes,
                    capability: self._working_outcomes.get(capability, Counts()).add(True),
                }
                self._working_outcomes = outcomes

    def command_reply(self, result: Any, error: str | None) -> None:
        """Stage one completed command reply with its operation's commit mark."""
        with self._lock:
            if (
                self._closed
                or self._sealed is not None
                or self._cancelled()
                or self._storage_error is not None
                or self._store is None
                or not self._command_requested
                or self._command_reply_staged
            ):
                return
            try:
                self._store.add(_COMMAND_REPLY, "[]", {"result": result, "error": error})
                self._command_reply_staged = True
            except Exception as exc:  # noqa: BLE001 - keep the earlier complete mark
                self._storage_error = str(exc)

    def finish_operation(self) -> None:
        """Publish only the complete locally stored operation, never its tail."""
        with self._lock:
            if (
                not self._closed
                and self._sealed is None
                and not self._cancelled()
                and self._storage_error is None
                and self._store is not None
            ):
                self._counts, self._outcomes = self._working_counts, self._working_outcomes
                self._mark = HighWater(self._store._count, tuple(self._counts.items()), tuple(self._outcomes.items()))

    def materialize(self, record: dict[str, Any], output_format: str) -> dict[str, Any]:
        """Read locally, outside runtime locks, before the output sink closes."""
        with self._lock:
            if self._closed:
                return record
            if self._sealed is None and self._store is not None:
                owner, self._store = self._store, None
                owner.finish()
                self._sealed = SealedPrefix(owner, self._mark)
            fields = self._sealed.fields(self._requested) if self._sealed is not None else {}
            sealed = self._sealed
            read_errors: list[str] = []
            if sealed is not None:
                try:
                    context = sealed.owner.read_single(_REQUEST_CONTEXT, sealed.high_water.ordinal)
                except (OSError, sqlite3.Error, ValueError, KeyError) as exc:
                    context = None
                    read_errors.append(f"request context read: {exc}")
                if context is not None:
                    fields.update(context)
                try:
                    reply = sealed.owner.read_single(_COMMAND_REPLY, sealed.high_water.ordinal)
                except (OSError, sqlite3.Error, ValueError, KeyError) as exc:
                    reply = None
                    read_errors.append(f"command reply read: {exc}")
                if reply is not None:
                    fields["nosql_command_result"] = reply.get("result")
                    fields["nosql_command_error"] = reply.get("error")
            caps = fields.setdefault("capabilities", {key: None for key in CAPABILITIES})
            caps["can_list_databases"] = self._database_access
            fields.update(database_names=self._names, database_count=self._database_count, partial=True)
            errors = ([self._storage_error] if self._storage_error is not None else []) + read_errors
            storage_error = "; ".join(errors) if errors else None
        result = {**record, **fields, **self._render_limits}
        if storage_error is not None:
            result["data_checkpoint_error"] = storage_error
        if output_format == "txt" and sealed is not None:
            result["_stream_lines_file"] = _write_text_prefix(result, sealed)
            result["_mongodb_data_checkpoint_streamed"] = True
        return result

    def close(self) -> None:
        """Release producer/cache once even while an old SDK worker is blocked."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            owner, self._store = self._store, None
            self._sealed = None
            self._names = None
        if owner is not None:
            owner.finish()


def materialize_checkpoint(resource: Any, record: Any, output_format: str) -> Any:
    """Explicit Mongo spec adapter; no opaque resource enters AuditRecord.extra."""
    from ...audit_models import AuditRecord

    if not isinstance(resource, MongoDataCheckpoint):
        raise ValueError("invalid Mongo data checkpoint owner")
    payload = resource.materialize(record.to_dict(), output_format)
    return AuditRecord.from_mapping(payload, module=record.module, service=record.service)


def close_checkpoint(resource: Any) -> None:
    if isinstance(resource, MongoDataCheckpoint):
        resource.close()


def _limit(record: dict[str, Any], key: str) -> int | None:
    value = record.get(key)
    return max(0, value) if isinstance(value, int) and not isinstance(value, bool) else None


class _OwnedTextPath(str):
    """Keep cancellation TXT alive until its record dies, including emit errors."""

    _directory: tempfile.TemporaryDirectory[str]

    def __new__(cls, value: str, directory: tempfile.TemporaryDirectory[str]) -> _OwnedTextPath:
        result = super().__new__(cls, value)
        result._directory = directory
        return result

    def __del__(self) -> None:
        self._directory.cleanup()


def _write_text_prefix(record: dict[str, Any], sealed: SealedPrefix) -> str:
    """Use existing lines/preview palette, stream grouping via indexed SQLite.

    Only one row and one short formatted preview are retained at a time. The
    emitted-row table is disk-backed, so duplicates/residuals preserve existing
    grouped output without an object-count-sized Python dictionary or set.
    """
    from . import actions

    prefix = actions._nxc_prefix(record)
    directory = tempfile.TemporaryDirectory(prefix="redposture-mongo-frontier-")
    path = Path(directory.name) / "prefix.txt"
    handle = path.open("w", encoding="utf-8")
    views = {key: value for key, value in record.items() if isinstance(value, PrefixRows)}
    limits = {"collections": _limit(record, "show_collections_limit"), "indexes": _limit(record, "show_indexes_limit")}
    try:
        with handle, closing(sqlite3.connect(sealed.owner._path)) as db:
            db.execute("PRAGMA temp_store=FILE")
            db.execute("CREATE TEMP TABLE emitted (ordinal INTEGER PRIMARY KEY)")
            cutoffs: dict[str, int] = {}
            for family, view in views.items():
                limit = limits.get(family)
                if limit is None or limit >= len(view):
                    cutoffs[family] = sealed.high_water.ordinal
                elif limit == 0:
                    cutoffs[family] = 0
                else:
                    row = db.execute(
                        "SELECT ordinal FROM projection WHERE family=? AND ordinal<=? ORDER BY ordinal LIMIT 1 OFFSET ?",
                        (family, sealed.high_water.ordinal, limit - 1),
                    ).fetchone()
                    cutoffs[family] = row[0] if row else 0

            def line(value: str) -> None:
                handle.write(value + "\n")

            def rows(
                family: str, *, scope: str | None = None, database: str | None = None
            ) -> Iterator[tuple[int, Any]]:
                if family not in views:
                    return
                clauses = ["projection.family=?", "projection.ordinal<=?", "emitted.ordinal IS NULL"]
                params: list[Any] = [family, cutoffs[family]]
                if scope is not None:
                    clauses.append("projection.scope=?")
                    params.append(scope)
                if database is not None:
                    clauses.append("projection.database_name=?")
                    params.append(database)
                query = (
                    "SELECT projection.ordinal,records.payload FROM projection JOIN records USING(ordinal) "
                    "LEFT JOIN emitted ON emitted.ordinal=projection.ordinal WHERE "
                    + " AND ".join(clauses)
                    + " ORDER BY projection.ordinal"
                )
                for ordinal, payload in db.execute(query, params):
                    yield ordinal, sealed.owner._load_record(payload)

            def emit_row(family: str, ordinal: int, row: dict[str, Any]) -> None:
                db.execute("INSERT OR IGNORE INTO emitted(ordinal) VALUES (?)", (ordinal,))
                if family == "collections":
                    helper = actions._format_collections_detail_records
                elif family == "indexes":
                    helper = actions._format_indexes_detail_records
                else:
                    helper = actions._format_documents_detail_records
                payload = {"host": record.get("host"), "port": record.get("port"), family: [row]}
                for value in helper(payload, "txt")[1:]:
                    line(value)

            def emit_collection(ordinal: int, row: dict[str, Any]) -> None:
                emit_row("collections", ordinal, row)
                scope = json.dumps([row.get("database"), row.get("collection")], ensure_ascii=False)
                for family in ("indexes", "documents"):
                    for child_ordinal, child in rows(family, scope=scope):
                        emit_row(family, child_ordinal, child)

            names = record.get("database_names")
            name_limit = _limit(record, "show_databases_limit")
            if isinstance(names, list):
                shown = min(len(names), name_limit) if name_limit is not None else len(names)
                suffix = f" (showing:{shown} of {len(names)})" if shown < len(names) else ""
                line(f"{prefix} [*] Databases{suffix}")
            for family, title in (
                ("collections", "Collections"),
                ("indexes", "Indexes"),
                ("documents", "Dump Documents"),
            ):
                if family in views and len(views[family]):
                    count = len(views[family])
                    limit = limits.get(family)
                    shown = min(count, limit) if limit is not None else count
                    suffix = f" (showing:{shown} of {count})" if shown < count else ""
                    line(f"{prefix} [*] {title}{suffix}")
            if isinstance(names, list):
                for name in islice(names, name_limit):
                    line(f"{prefix} {name}")
                    for ordinal, row in rows("collections", database=name):
                        emit_collection(ordinal, row)
            for ordinal, row in rows("collections"):
                emit_collection(ordinal, row)
            for family in ("indexes", "documents"):
                for ordinal, row in rows(family):
                    emit_row(family, ordinal, row)
            query_rows = record.get("query_documents")
            if isinstance(query_rows, PrefixRows) and len(query_rows):
                line(f"{prefix} [*] Query")
                for row in query_rows:
                    for value in actions._format_query_detail_records({**record, "query_documents": [row]}, "txt")[1:]:
                        line(value)
            failures = 0
            first_failures: list[dict[str, Any]] = []
            operations = record.get("operation_results")
            if isinstance(operations, PrefixRows):
                for row in operations:
                    if row.get("ok") is False:
                        failures += 1
                        if len(first_failures) < 20:
                            first_failures.append(dict(row))
            if failures:
                values = actions._format_partial_operation_records(
                    {**record, "operation_results": first_failures}, "txt"
                )
                if values:
                    line(f"{prefix} [!] partial MongoDB data: {failures} operation(s) failed")
                    for value in values[1:]:
                        line(value)
                    if failures > 20:
                        line(f"{prefix} [!] ... {failures - 20} more failed operation(s)")
            command = record.get("nosql_command")
            response = record.get("nosql_command_result")
            command_error = record.get("nosql_command_error")
            if command is not None:
                database = str(record.get("nosql_command_database") or "admin")
                command_preview = actions._document_preview(command or {}, 160)
                line(f"{prefix} [*] Mongo Command database={database} command={command_preview}")
                if command_error:
                    line(f"{prefix} [!] command failed err={actions._clip(str(command_error), 160)}")
                elif response is not None:
                    line(f"{prefix} {actions._document_preview(response, 240)}")
        return _OwnedTextPath(str(path), directory)
    except BaseException:
        handle.close()
        directory.cleanup()
        raise
