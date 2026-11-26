"""Allowlisted metadata SELECTs on the already selected Oracle connection."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Mapping
from typing import Any

from ...clients.oracle import OracleReadBudgetError, oracle_read_denied
from ...discovery_frontier import DiscoveryFrontier
from ...discovery_paths import json_discovery_path
from ...discovery_text import _Value
from ...discovery_values import DiskBackedText
from ...scheduler import NestedSchedulerCancelled
from .source_literals import scan as scan_sql

FAMILIES = ("stored_program_sources", "scheduler_job_definitions", "scheduler_job_arguments", "legacy_job_definitions")
_TYPES = frozenset({"PROCEDURE", "FUNCTION", "PACKAGE", "PACKAGE BODY", "TYPE", "TYPE BODY", "TRIGGER"})
_SOURCE = (
    "select owner, name, type, origin_con_id, line, text, "
    "max(line) over (partition by owner, name, type, origin_con_id) as source_last_line, "
    "count(*) over (partition by owner, name, type, origin_con_id) as source_line_count "
    "from SYS.ALL_SOURCE where type in ('PROCEDURE', 'FUNCTION', 'PACKAGE', 'PACKAGE BODY', 'TYPE', 'TYPE BODY', 'TRIGGER')"
    "{where} order by owner, name, type, origin_con_id, line"
)
_SOURCE_LEGACY = (
    "select owner, name, type, line, text, "
    "max(line) over (partition by owner, name, type) as source_last_line, "
    "count(*) over (partition by owner, name, type) as source_line_count "
    "from SYS.ALL_SOURCE where type in ('PROCEDURE', 'FUNCTION', 'PACKAGE', 'PACKAGE BODY', 'TYPE', 'TYPE BODY', 'TRIGGER')"
    "{where} order by owner, name, type, line"
)
_JOBS = (
    "select owner, job_name, job_type, job_action, program_owner, program_name, repeat_interval, comments "
    "from SYS.ALL_SCHEDULER_JOBS{where} order by owner, job_name"
)
_ARGS = (
    "select owner, job_name, argument_name, argument_position, argument_type, value "
    "from SYS.ALL_SCHEDULER_JOB_ARGS{where} order by owner, job_name, argument_position"
)
_LEGACY = "select job, log_user, priv_user, schema_user, what, interval from SYS.USER_JOBS{where} order by job"


def _owner(schema: str | None) -> str | None:
    if schema is None:
        return None
    if re.fullmatch(r'"(?:[^"]|"")+"', schema):
        return schema[1:-1].replace('""', '"')
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9_$#]*", schema):
        return schema.upper()
    raise ValueError("invalid_oracle_schema_selector")


def _identifier(value: Any) -> bool:
    return isinstance(value, str) and bool(value) and "\x00" not in value and len(value) <= 128


def _text(value: Any) -> bool:
    return isinstance(value, (str, DiskBackedText))


def _positive(value: Any) -> bool:
    return type(value) is int and value > 0


class _NoLiveContext:
    live_emit = None
    live_discovery_value = None

    def __init__(self, ctx: Any) -> None:
        self._ctx = ctx

    def __getattr__(self, name: str) -> Any:
        return getattr(self._ctx, name)


def discover(
    client: Any,
    collector: Any,
    *,
    database: str | None,
    schema: str | None = None,
    table: str | None = None,
    query: str | None = None,
) -> None:
    """Do not expand a table/query selection into unrelated metadata reads."""
    collector.declare_sources(*FAMILIES)
    if table or query:
        return
    stream = getattr(client, "iter_query_rows", None)
    if not callable(stream):
        return
    try:
        selected = _owner(schema)
    except ValueError as exc:
        collector.partial("oracle/stored_sources", str(exc))
        return
    if not isinstance(database, str) or not database:
        collector.partial("oracle/stored_sources", "verified_database_context_unavailable")
        return
    original_ctx = collector.ctx
    if not callable(getattr(original_ctx, "live_emit_ack", None)):
        collector.ctx = _NoLiveContext(original_ctx)

    def check() -> None:
        if not collector.allowed():
            raise OracleReadBudgetError("discover_time")

    def partial(source: str, reason: str) -> None:
        collector.partial("oracle." + source, reason)
        debug = getattr(collector.ctx, "debug_emit", None)
        if callable(debug):
            debug(f"Oracle metadata source={source} reason={reason}")

    def checkpoint() -> None:
        callback = getattr(collector, "checkpoint_definition", None)
        if callable(callback):
            callback()

    def add(
        view: str,
        identity: tuple[Any, ...],
        column: str,
        value: Any,
        location: dict[str, Any],
        *,
        sql: bool = False,
        field_name: str | None = None,
        already_charged: bool = False,
    ) -> None:
        check()
        if not already_charged:
            chunks = (
                value.iter_text_chunks()
                if isinstance(value, DiskBackedText)
                else (value[i : i + 65536] for i in range(0, len(value), 65536))
            )
            for chunk in chunks:
                check()
                if not collector.charge(len(chunk.encode("utf-8"))):
                    raise OracleReadBudgetError("discover_time")
        path = json_discovery_path((database, view, *identity, column.lower()), source="catalog")
        physical = {"database": database, "catalogue": view, "object": view, "column": column, **location}

        def inspect(current: Any, label: str | None = None, start: int = 0, end: int = 0, kind: str = "value") -> None:
            check()
            if sql and label is not None and re.search(r"(?:^|_)password_schemes$", label, re.I):
                # UTL_SMTP's NON_CLEARTEXT_PASSWORD_SCHEMES names protocols,
                # not a credential. Still inspect its literal for real tokens.
                label = None
            if not collector.add(
                path,
                current,
                charge=False,
                field_name=label,
                completed_text=sql and kind in {"literal", "comment"},
                location={
                    **physical,
                    **({"literal_start_char": start, "literal_end_char": end, "literal_kind": kind} if sql else {}),
                },
            ):
                raise OracleReadBudgetError("discover_time")

        if sql:
            scan_sql(
                value, check=check, emit=inspect, partial=lambda reason: partial(str(location["source_kind"]), reason)
            )
        else:
            inspect(value, field_name)

    def run(source: str, sql: str, row: Callable[[Any, Any], None], *, fallback_sql: str | None = None) -> None:
        check()
        rows: Any = None
        with collector.source_attempt(
            "oracle." + source, scope="visible_returned_objects_on_selected_database_and_owner"
        ) as evidence:
            try:
                rows = iter(
                    stream(
                        sql,
                        {"owner": selected} if selected is not None else {},
                        deadline=collector.deadline,
                        remaining_bytes=lambda: collector.remaining,
                    )
                )
                while True:
                    check()
                    try:
                        value = next(rows)
                    except StopIteration:
                        evidence.complete = True
                        break
                    except Exception as exc:
                        if fallback_sql is None or not re.search(
                            r'\bORA-00904:\s*"?ORIGIN_CON_ID"?\s*:', str(exc), re.I
                        ):
                            raise
                        # Pre-12c dictionaries have no origin column. Retry
                        # only this precise parse failure before any row.
                        close = getattr(rows, "close", None)
                        if callable(close):
                            close()
                        rows = iter(
                            stream(
                                fallback_sql,
                                {"owner": selected} if selected is not None else {},
                                deadline=collector.deadline,
                                remaining_bytes=lambda: collector.remaining,
                            )
                        )
                        fallback_sql = None
                        continue
                    fallback_sql = None
                    check()
                    row(value, evidence)
            except NestedSchedulerCancelled:
                raise
            except Exception as exc:
                reason = str(exc).strip() or type(exc).__name__
                if oracle_read_denied(exc):
                    evidence.status = 403
                    reason = "access_denied: " + reason
                evidence.unsupported = bool(re.search(r"ORA-0(?:0942|0904)\b", str(exc).upper()))
                partial(source, reason)
            finally:
                close = getattr(rows, "close", None)
                if callable(close):
                    try:
                        close()
                    except NestedSchedulerCancelled:
                        raise
                    except Exception as exc:
                        partial(source, "cursor_cleanup: " + (str(exc) or type(exc).__name__))

    def owner_matches(value: Any) -> bool:
        return _identifier(value) and (selected is None or value == selected)

    current: tuple[str, str, str, int | None] | None = None
    builder: _Value | None = None
    expected_last: Any
    next_line = expected_last = 0
    valid = False
    completed = False

    try:
        with DiscoveryFrontier() as seen:

            def stored(value: Any, evidence: Any) -> None:
                nonlocal current, builder, next_line, expected_last, valid, completed
                if (
                    not isinstance(value, Mapping)
                    or not owner_matches(value.get("owner"))
                    or not _identifier(value.get("name"))
                    or value.get("type") not in _TYPES
                ):
                    partial(FAMILIES[0], "invalid_or_out_of_scope_source_identity")
                    return
                origin = value.get("origin_con_id")
                if isinstance(origin, str) and re.fullmatch(r"(?:0|[1-9][0-9]{0,9})", origin):
                    origin = int(origin)
                if "origin_con_id" in value and (type(origin) is not int or origin < 0):
                    partial(FAMILIES[0], "invalid_source_origin")
                    return
                key = (value["owner"], value["name"], value["type"], origin)
                if key != current:
                    if builder is not None:
                        builder.close()
                        builder = None
                    if current is not None and not completed:
                        partial(FAMILIES[0], "incomplete_source_object")
                    current, next_line, expected_last, completed = key, 1, value.get("source_last_line"), False
                    valid = seen.claim(json.dumps(key, ensure_ascii=False))
                    if valid:
                        builder = _Value(65536)
                text = value.get("text")
                if (
                    completed
                    or not valid
                    or not _positive(value.get("line"))
                    or value.get("line") != next_line
                    or not _positive(expected_last)
                    or value.get("source_last_line") != expected_last
                    or not _positive(value.get("source_line_count"))
                    or value.get("source_line_count") != expected_last
                    or (text is not None and not _text(text))
                ):
                    valid = False
                    partial(FAMILIES[0], "invalid_or_noncontiguous_source_lines")
                    return
                assert builder is not None
                chunks = text.iter_text_chunks() if isinstance(text, DiskBackedText) else (text or "",)
                for chunk in chunks:
                    check()
                    if not collector.charge(len(chunk.encode("utf-8"))):
                        raise OracleReadBudgetError("discover_time")
                    builder.append(chunk)
                next_line += 1
                if next_line == expected_last + 1:
                    definition = builder.finish()
                    builder.close()
                    builder = None
                    completed = True
                    evidence.accept()
                    checkpoint()
                    try:
                        add(
                            "SYS.ALL_SOURCE",
                            (*key[:3], *((f"origin_con_id={origin}",) if origin is not None else ())),
                            "TEXT",
                            definition,
                            {
                                "source_kind": FAMILIES[0],
                                "owner": key[0],
                                "object_name": key[1],
                                "object_type": key[2],
                                **({"origin_con_id": origin} if origin is not None else {}),
                                "first_line": 1,
                                "last_line": expected_last,
                            },
                            sql=True,
                            already_charged=True,
                        )
                    finally:
                        if isinstance(definition, DiskBackedText):
                            definition.close()

            where = " and owner = :owner" if selected is not None else ""
            run(FAMILIES[0], _SOURCE.format(where=where), stored, fallback_sql=_SOURCE_LEGACY.format(where=where))
            if current is not None and not completed:
                partial(FAMILIES[0], "incomplete_source_object")
                assert collector.source_manifest is not None
                collector.source_manifest.finish("oracle." + FAMILIES[0], complete=False)

        def job(value: Any, evidence: Any) -> None:
            if (
                not isinstance(value, Mapping)
                or not owner_matches(value.get("owner"))
                or not _identifier(value.get("job_name"))
                or value.get("job_type")
                not in {
                    None,
                    "PLSQL_BLOCK",
                    "STORED_PROCEDURE",
                    "EXECUTABLE",
                    "CHAIN",
                    "SQL_SCRIPT",
                    "BACKUP_SCRIPT",
                    "EXTERNAL_SCRIPT",
                }
            ):
                partial(FAMILIES[1], "invalid_or_out_of_scope_job_model")
                return
            fields = ("job_action", "repeat_interval", "comments", "program_owner", "program_name")
            if any(field not in value or (value[field] is not None and not _text(value[field])) for field in fields):
                partial(FAMILIES[1], "invalid_job_definition_fields")
                return
            if value["job_type"] is None and not (value["program_owner"] and value["program_name"]):
                partial(FAMILIES[1], "job_action_or_program_identity_unavailable")
                return
            evidence.accept()
            checkpoint()
            for field in ("job_action", "repeat_interval", "comments"):
                if value[field] is not None:
                    add(
                        "SYS.ALL_SCHEDULER_JOBS",
                        (value["owner"], value["job_name"]),
                        field.upper(),
                        value[field],
                        {
                            "source_kind": FAMILIES[1],
                            "owner": value["owner"],
                            "job_name": value["job_name"],
                            "job_type": value["job_type"],
                        },
                        sql=field == "repeat_interval"
                        or field == "job_action"
                        and value["job_type"] in {"PLSQL_BLOCK", "SQL_SCRIPT"},
                    )

        run(FAMILIES[1], _JOBS.format(where=" where owner = :owner" if selected is not None else ""), job)

        def argument(value: Any, evidence: Any) -> None:
            if (
                not isinstance(value, Mapping)
                or not owner_matches(value.get("owner"))
                or not _identifier(value.get("job_name"))
                or not _positive(value.get("argument_position"))
                or not _text(value.get("argument_type"))
                or value.get("argument_name") is not None
                and not _identifier(value["argument_name"])
                or "value" not in value
                or value["value"] is not None
                and not _text(value["value"])
            ):
                partial(FAMILIES[2], "invalid_or_out_of_scope_argument_model")
                return
            if value["value"] is None:
                return  # ANYDATA/non-string arguments are not coerced or read.
            evidence.accept()
            checkpoint()
            add(
                "SYS.ALL_SCHEDULER_JOB_ARGS",
                (value["owner"], value["job_name"], value["argument_position"]),
                "VALUE",
                value["value"],
                {
                    "source_kind": FAMILIES[2],
                    "owner": value["owner"],
                    "job_name": value["job_name"],
                    "argument_position": value["argument_position"],
                    "argument_name": value["argument_name"],
                },
                field_name=value["argument_name"],
            )

        run(FAMILIES[2], _ARGS.format(where=" where owner = :owner" if selected is not None else ""), argument)

        def legacy(value: Any, evidence: Any) -> None:
            if (
                not isinstance(value, Mapping)
                or not owner_matches(value.get("schema_user"))
                or not _positive(value.get("job"))
                or not _identifier(value.get("log_user"))
                or not _identifier(value.get("priv_user"))
                or any(
                    field not in value or value[field] is not None and not _text(value[field])
                    for field in ("what", "interval")
                )
            ):
                partial(FAMILIES[3], "invalid_or_out_of_scope_legacy_job_model")
                return
            evidence.accept()
            checkpoint()
            for field in ("what", "interval"):
                if value[field] is not None:
                    add(
                        "SYS.USER_JOBS",
                        (value["schema_user"], value["job"]),
                        field.upper(),
                        value[field],
                        {
                            "source_kind": FAMILIES[3],
                            "owner": value["schema_user"],
                            "job_id": value["job"],
                            "log_user": value["log_user"],
                            "priv_user": value["priv_user"],
                        },
                        sql=True,
                    )

        run(FAMILIES[3], _LEGACY.format(where=" where schema_user = :owner" if selected is not None else ""), legacy)
    finally:
        if builder is not None:
            builder.close()
        collector.ctx = original_ctx
