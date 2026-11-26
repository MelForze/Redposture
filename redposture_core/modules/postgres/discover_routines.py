"""Read only visible reconstructed definitions on an already selected socket."""

from __future__ import annotations

import re
import time
from collections.abc import Iterator, Mapping
from typing import Any

from ...discovery_json import DiskJSONDocument
from ...discovery_values import DiskBackedText
from ...storage_discovery import DiscoveryCollector

SOURCE = "postgres.stored_program_sources"
QUERY = (
    "SELECT pg_catalog.row_to_json(t)::text FROM ("
    "SELECT pg_catalog.current_database() AS database, p.oid::text AS object_id, "
    "n.nspname AS schema_name, p.proname AS routine_name, p.prokind::text AS kind, l.lanname AS language, "
    "CASE WHEN p.prokind IN ('f', 'p', 'w') THEN pg_catalog.pg_get_functiondef(p.oid) END AS definition "
    "FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace "
    "JOIN pg_catalog.pg_language l ON l.oid = p.prolang "
    "WHERE p.prokind IN ('f', 'p', 'w') AND l.lanname NOT IN ('internal', 'c') "
    "AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_' ORDER BY p.oid) AS t"
)


def discover(sock: Any, *, database_name: str, collector: DiscoveryCollector) -> None:
    from . import actions

    collector.declare_sources("stored_program_sources")
    args = collector.ctx.args
    if getattr(collector, "_postgres_connection_catalogues_restricted_scope", False) or any(
        getattr(args, name, None)
        for name in ("tables", "table", "columns", "column", "sql_cmd", "table_targets", "table_columns")
    ):
        return
    if not collector.allowed():
        return
    sqlstate: str | None = None
    streamed: Any = None
    streamed_ready = False

    def partial(reason: str) -> None:
        collector.partial(SOURCE, reason)
        emit = getattr(collector.ctx, "debug_emit", None)
        if callable(emit):
            emit(f"postgres stored_program_sources database={database_name} reason={reason}")

    def decode(chunks: Iterator[bytes]) -> Any:
        document = DiskJSONDocument(deadline=collector.deadline)
        try:
            for chunk in chunks:
                if not collector.charge(len(chunk)):
                    raise ValueError("byte_budget")
                document.feed(chunk)
            return document.finish()
        finally:
            document.close()

    def field(column: int, chunks: Iterator[bytes]) -> None:
        nonlocal streamed, streamed_ready
        if column == 0:
            streamed = decode(chunks)
            streamed_ready = True

    def error(state: str | None, _message: str) -> None:
        nonlocal sqlstate
        sqlstate = state

    with collector.source_attempt(
        SOURCE, scope="visible_non_system_definitions_on_existing_database_socket"
    ) as evidence:

        def inspect(row: list[Any]) -> bool | str:
            nonlocal streamed, streamed_ready
            try:
                if len(row) != 1 or row[0] is None:
                    partial("invalid definition DataRow")
                    return True
                if streamed_ready:
                    value = streamed
                elif isinstance(row[0], DiskBackedText):
                    value = decode(part.encode("utf-8") for part in row[0].iter_text_chunks())
                elif isinstance(row[0], str):
                    value = decode(iter((row[0].encode("utf-8"),)))
                else:
                    partial("invalid definition JSON field")
                    return True
                oid = value.get("object_id") if isinstance(value, Mapping) else None
                schema = value.get("schema_name") if isinstance(value, Mapping) else None
                name = value.get("routine_name") if isinstance(value, Mapping) else None
                language = value.get("language") if isinstance(value, Mapping) else None
                kind = value.get("kind") if isinstance(value, Mapping) else None
                if (
                    not isinstance(value, Mapping)
                    or value.get("database") != database_name
                    or not isinstance(oid, str)
                    or re.fullmatch(r"[1-9][0-9]{0,9}", oid) is None
                    or int(oid) > 4294967295
                    or not isinstance(schema, str)
                    or not schema
                    or schema.startswith("pg_")
                    or schema == "information_schema"
                    or not isinstance(name, str)
                    or not name
                    or kind not in ("f", "p", "w")
                    or not isinstance(language, str)
                    or not language
                    or language in ("internal", "c")
                ):
                    partial("invalid or out-of-scope definition identity")
                    return True
                definition = value.get("definition")
                if isinstance(definition, DiskBackedText):
                    prefix = next(definition.iter_text_chunks(max_chars=64), "")
                else:
                    prefix = definition[:64] if isinstance(definition, str) else ""
                expected = "CREATE OR REPLACE PROCEDURE " if kind == "p" else "CREATE OR REPLACE FUNCTION "
                if not prefix.startswith(expected):
                    partial(f"object {oid}: definition unavailable or malformed")
                    return True
                if not collector.add(
                    f"catalog.{database_name}.pg_catalog.pg_proc.{oid}",
                    {"definition": definition},
                    charge=False,
                    prefer_specific=True,
                    location={
                        "source_kind": "stored_program_definition",
                        "object": f"pg_catalog.pg_proc.{oid}",
                        "database": database_name,
                        "schema": schema,
                        "routine": name,
                        "routine_kind": kind,
                        "language": language,
                        "catalogue": "pg_catalog.pg_proc",
                        "object_id": oid,
                        "locator_kind": "catalogue_oid",
                    },
                ):
                    return "time_budget" if time.monotonic() >= collector.deadline else "byte_budget"
                evidence.accept()
                return True
            finally:
                streamed = None
                streamed_ready = False
                for item in row:
                    if isinstance(item, DiskBackedText):
                        item.close()

        try:
            _, query_error = actions._pg_query_rows(
                sock,
                QUERY,
                on_row=inspect,
                max_data_bytes=lambda: collector.remaining if collector.allowed() else 0,
                retain_rows=False,
                deadline=collector.deadline,
                stream_data_rows=True,
                on_data_field=field,
                on_error=error,
            )
        except (OSError, ValueError) as exc:
            partial(str(exc) or type(exc).__name__)
            return
        if query_error:
            evidence.status = 403 if sqlstate == "42501" else None
            evidence.unsupported = sqlstate in {"42P01", "42703", "42883"}
            reason = f"SQLSTATE {sqlstate}: {query_error}" if sqlstate else query_error
            partial("access_denied: " + reason if evidence.status == 403 else reason)
        else:
            evidence.accept(0)
