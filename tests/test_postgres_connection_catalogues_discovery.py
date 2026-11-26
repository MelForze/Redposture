"""Controlled framed-row adapter regressions.

This verifies parsing/source semantics, never actual vendor ACL policy.
All identities/values are QA-only; no connection to a real service is used.
"""

from __future__ import annotations

import hashlib
import json
import struct
from contextlib import nullcontext
from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.postgres import actions as pg
from redposture_core.modules.postgres import policy
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.storage_discovery import DiscoveryCollector
from tests.test_postgres_discovery_stream import Wire, row

KINDS = ("foreign_server_options", "user_mapping_options", "subscription_conninfo")
FIELDS = ("srvoptions", "umoptions", "subconninfo")
READY = b"Z\x00\x00\x00\x05I"


class CapturingWire(Wire):
    def __init__(self, body: bytes) -> None:
        super().__init__(body)
        self.queries: list[str] = []

    def sendall(self, body: bytes) -> None:
        assert body[:1] == b"Q"
        query = body[5:-1].decode()
        assert query.startswith("SELECT ")
        assert not any(word in query.upper() for word in ("SET ROLE", "GRANT ", "CREATE ", "ALTER ", "DECRYPT"))
        self.queries.append(query)


def result_row(kind: int, value: Any, **changes: Any) -> dict[str, Any]:
    names = {"subname": "qa-subscription"} if kind == 2 else {"srvname": "qa-server"}
    return {"database": "qa", "object_id": "123", **names, FIELDS[kind]: value, **changes}


def frames(values: list[dict[str, Any]]) -> bytes:
    return b"".join(row(json.dumps(value).encode()) for value in values) + READY


def error_frame(state: str, cause: str) -> bytes:
    payload = b"SERROR\x00C" + state.encode() + b"\x00M" + cause.encode() + b"\x00\x00"
    return b"E" + struct.pack(">i", len(payload) + 4) + payload + READY


def collector() -> DiscoveryCollector:
    return DiscoveryCollector(
        "postgres",
        SimpleNamespace(host="qa.invalid", port=5432, args=SimpleNamespace(discover_time=30)),
        {"status": "valid_credentials"},
    )


def execute(body: bytes) -> tuple[CapturingWire, dict[str, Any]]:
    wire = CapturingWire(body)
    current = collector()
    # Agreed candidate interface, not existing production or native ACL proof.
    cast(Any, pg)._pg_discover_connection_catalogues(wire, database_name="qa", discovery_collector=current)
    return wire, current.result()


def sources(report: dict[str, Any]) -> dict[str, Any]:
    return {item["id"]: item for item in report["sources"]}


@pytest.mark.parametrize("kind", [0, 1, 2])
def test_catalogue_reads_exact_visible_content_with_stable_place(kind: int) -> None:
    secret = "qa-native-catalogue-password!42"
    value = "postgresql://dummy:" + secret + "@db.invalid/qa" if kind == 2 else ["password=" + secret]
    expected = value if kind == 2 else secret
    body = b"".join(frames([result_row(index, value)]) if index == kind else READY for index in range(3))
    wire, report = execute(body)
    assert sources(report)["postgres." + KINDS[kind]]["read"] == 1
    assert sources(report)["postgres." + KINDS[kind]]["complete"] is True
    assert any(finding["value"] == expected for finding in report["findings"])
    assert all(
        "qa" in finding["object_path"] and "123" in finding["object_path"] and FIELDS[kind] in finding["object_path"]
        for finding in report["findings"]
    )
    assert len(wire.queries) == 3
    assert "pg_catalog.pg_user_mappings" in wire.queries[1] and "pg_catalog.pg_user_mapping " not in wire.queries[1]
    assert "subdbid" in wire.queries[2] and "current_database()" in wire.queries[2]


def test_empty_catalogues_complete_without_inventing_content_objects() -> None:
    wire, report = execute(READY * 3)
    assert report["status"] == "complete" and not report["findings"]
    assert len(wire.queries) == 3
    assert all(
        sources(report)["postgres." + kind]["read"] == 0 and sources(report)["postgres." + kind]["complete"]
        for kind in KINDS
    )


@pytest.mark.parametrize("kind,value", [(0, []), (1, []), (2, "")])
def test_visible_empty_configuration_is_a_read_without_a_finding(kind: int, value: Any) -> None:
    body = b"".join(frames([result_row(index, value)]) if index == kind else READY for index in range(3))
    _, report = execute(body)
    assert sources(report)["postgres." + KINDS[kind]]["read"] == 1
    assert sources(report)["postgres." + KINDS[kind]]["complete"] is True
    assert report["status"] == "complete" and not report["findings"]


def test_optional_server_options_null_does_not_scan_secret_like_metadata() -> None:
    _, report = execute(frames([result_row(0, None, srvname="password=qa-metadata-only!42")]) + READY * 2)
    assert sources(report)["postgres.foreign_server_options"]["read"] == 1
    assert sources(report)["postgres.foreign_server_options"]["complete"] is True
    assert report["status"] == "complete" and not report["findings"]


def test_hidden_mapping_null_is_unknown_not_empty_or_proven_denial() -> None:
    _, report = execute(READY + frames([result_row(1, None)]) + READY)
    source = sources(report)["postgres.user_mapping_options"]
    assert source["read"] == 0 and source["denied"] == 0 and source["complete"] is False
    assert report["status"] == "partial" and not report["findings"]


def test_libpq_keyword_conninfo_preserves_full_carrier_and_exact_place() -> None:
    value = "host=127.0.0.1 port=1 user=qa_dummy password='qa-dsn-secret!42' dbname=qa"
    _, report = execute(READY * 2 + frames([result_row(2, value)]))
    assert [item["value"] for item in report["findings"]] == [value]
    assert report["findings"][0]["object_path"] == "$.catalog.qa.pg_catalog.pg_subscription.123.subconninfo"
    assert sources(report)["postgres.subscription_conninfo"]["read"] == 1


@pytest.mark.parametrize(
    "state,denied,unsupported", [("42501", 1, False), ("42P01", 0, True), ("42703", 0, True), ("XX000", 0, False)]
)
def test_sqlstate_not_localized_message_controls_denied_and_unsupported(
    state: str, denied: int, unsupported: bool
) -> None:
    _, report = execute(error_frame(state, "QA localized cause without English classification") + READY * 2)
    source = sources(report)["postgres.foreign_server_options"]
    assert source["read"] == 0 and source["denied"] == denied and source["unsupported"] is unsupported
    assert source["complete"] is False and report["status"] in {"partial", "unavailable"}


@pytest.mark.parametrize("bad", [False, {}, [False]])
def test_malformed_options_preserve_valid_completed_prefix(bad: Any) -> None:
    _, report = execute(
        frames([result_row(0, ["password=qa-prefix-secret!42"]), result_row(0, bad, object_id="456")]) + READY * 2
    )
    source = sources(report)["postgres.foreign_server_options"]
    assert source["read"] == 1 and source["complete"] is False
    assert any(finding["value"] == "qa-prefix-secret!42" for finding in report["findings"])


@pytest.mark.parametrize("kind,value", [(1, [False]), (2, [])])
def test_other_catalogue_content_types_are_not_silently_accepted(kind: int, value: Any) -> None:
    body = b"".join(frames([result_row(index, value)]) if index == kind else READY for index in range(3))
    _, report = execute(body)
    assert sources(report)["postgres." + KINDS[kind]]["read"] == 0
    assert sources(report)["postgres." + KINDS[kind]]["complete"] is False
    assert report["status"] == "partial" and not report["findings"]


def test_foreign_database_row_is_not_secret_scanned() -> None:
    _, report = execute(frames([result_row(0, ["password=qa-out-of-scope-secret!42"], database="other")]) + READY * 2)
    assert report["status"] == "partial" and not report["findings"]
    assert sources(report)["postgres.foreign_server_options"]["read"] == 0


def test_completed_row_survives_late_frame_failure_without_more_queries() -> None:
    body = (
        row(json.dumps(result_row(0, ["password=qa-prefix-secret!42"])).encode())
        + b"D\x00\x00\x00\x20\x00\x01\x00\x00\x00\x12short"
    )
    wire, report = execute(body)
    assert len(wire.queries) == 1
    assert sources(report)["postgres.foreign_server_options"]["read"] == 1
    assert sources(report)["postgres.foreign_server_options"]["complete"] is False
    assert any(finding["value"] == "qa-prefix-secret!42" for finding in report["findings"])


def test_long_conninfo_retains_full_value_on_disk_and_exact_catalogue_place(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pg, "_PG_MAX_MESSAGE_SIZE", 1024)
    value = "postgresql://dummy:" + "Qa9-value-" * 150000 + "tail@db.invalid/qa"
    wire, report = execute(READY * 2 + frames([result_row(2, value)]))
    finding = next(item for item in report["findings"] if isinstance(item["value"], DiskBackedText))
    assert finding["value"].digest == hashlib.sha256(value.encode()).hexdigest()
    assert "subconninfo" in finding["object_path"] and "123" in finding["object_path"]
    assert max(wire.requested) <= 65536
    assert sources(report)["postgres.subscription_conninfo"]["read"] == 1


def test_cancel_preserves_completed_object_without_subsequent_catalogue_query(monkeypatch: pytest.MonkeyPatch) -> None:
    wire = CapturingWire(frames([result_row(0, ["password=qa-prefix-secret!42"])]))
    current = collector()
    stopped = False
    add = current.add

    def record_then_cancel(*args: Any, **kwargs: Any) -> bool:
        nonlocal stopped
        accepted = add(*args, **kwargs)
        stopped = True
        return accepted

    current.ctx.cancelled = lambda: stopped
    monkeypatch.setattr(current, "add", record_then_cancel)
    with pytest.raises(NestedSchedulerCancelled):
        cast(Any, pg)._pg_discover_connection_catalogues(wire, database_name="qa", discovery_collector=current)
    report = current.result()
    assert len(wire.queries) == 1
    assert sources(report)["postgres.foreign_server_options"]["read"] == 1
    assert any(finding["value"] == "qa-prefix-secret!42" for finding in report["findings"])


@pytest.mark.parametrize("callback", [False, True])
def test_error_callback_is_optional_and_preserves_existing_query_result(callback: bool) -> None:
    wire = CapturingWire(error_frame("42501", "QA localized server cause"))
    seen: list[tuple[str | None, str]] = []
    kwargs = {"on_error": lambda state, message: seen.append((state, message))} if callback else {}
    values, error = pg._pg_query_rows(cast(Any, wire), "SELECT 1", **kwargs)
    assert values == [] and error == "QA localized server cause"
    assert seen == ([("42501", "QA localized server cause")] if callback else [])


@pytest.mark.parametrize(
    "flags,database",
    [
        (["--table", "public.settings"], "qa"),
        (["--table", "public.settings", "--column", "password"], "qa"),
        (["--table", "other.public.settings"], "other"),
        (["--sql-cmd", "SELECT 1"], "qa"),
    ],
)
def test_actual_cli_selection_leaves_global_catalogues_unrequested_without_partial(
    flags: list[str], database: str
) -> None:
    args = parse_args(["postgres", "-t", "qa.invalid:5432", "--discover", "--database", database, *flags])
    errors: list[str] = []
    assert policy.validate_args(args, SimpleNamespace(error=errors.append)) is None
    assert not errors
    current = DiscoveryCollector(
        "postgres", SimpleNamespace(host="qa.invalid", port=5432, args=args), {"status": "valid_credentials"}
    )
    # Completed selected source is a local carrier control, not upstream SQL proof.
    current.mark_accessible_source()
    wire = CapturingWire(b"")
    cast(Any, pg)._pg_discover_connection_catalogues(wire, database_name=database, discovery_collector=current)
    report = current.result()
    assert wire.queries == [] and report["status"] == "complete" and report["partial_reasons"] == []
    assert all(
        sources(report)["postgres." + kind]["requested"] == 0
        and sources(report)["postgres." + kind]["read"] == 0
        and not sources(report)["postgres." + kind]["complete"]
        for kind in KINDS
    )


def test_existing_per_database_caller_uses_exact_supplied_socket_for_new_catalogues() -> None:
    wire = CapturingWire(READY * 4)
    current = collector()
    pg._pg_collect_database_artifacts(
        cast(Any, wire),
        database_name="qa",
        include_database_prefix=False,
        show_tables=False,
        show_row_counts=False,
        show_columns=False,
        table_targets=[],
        table_columns=[],
        dump_table_rows=False,
        dump_row_limit=None,
        discovery_collector=current,
    )
    assert len(wire.queries) == 4 and wire.position == len(wire.body)
    assert all(sources(current.result())["postgres." + kind]["complete"] for kind in KINDS)
    assert "pg_catalog.pg_get_functiondef" in wire.queries[-1] and "pg_catalog.pg_proc" in wire.queries[-1]
    routine_source = sources(current.result())["postgres.stored_program_sources"]
    assert routine_source["read"] == 0 and routine_source["complete"] is True


@pytest.mark.parametrize("operation", ["execute", "os_read"])
@pytest.mark.parametrize("interrupted", [False, True])
def test_startup_catalogues_are_last_after_optional_actions_even_on_interruption(
    monkeypatch: pytest.MonkeyPatch, operation: str, interrupted: bool
) -> None:
    from redposture_core.modules.postgres import session
    from redposture_core.shell_capture import CommandResult

    events: list[str] = []
    body = (
        row(json.dumps(result_row(0, ["password=qa-completed-prefix!42"])).encode())
        + b"D\x00\x00\x00\x20\x00\x01\x00\x00\x00\x12short"
        if interrupted
        else READY * 4
    )

    class OrderedWire(CapturingWire):
        def sendall(self, payload: bytes) -> None:
            events.append("catalogue")
            super().sendall(payload)

    wire = OrderedWire(body)
    authenticated = pg._PgSession(True, "scram-sha-256", "17.0", credential_verified=True)

    def own_session(*_args: Any, **kwargs: Any) -> Any:
        assert kwargs["username"] == "qa_reader" and kwargs["password"] == "dummy-password"
        assert kwargs["database"] == "qa"
        return nullcontext((wire, authenticated))

    monkeypatch.setattr(session, "session_scope", own_session)
    monkeypatch.setattr(pg, "_collect_postgres_privileges", lambda _sock: (False, False, False, 0, None))
    monkeypatch.setattr(pg, "_pg_server_implementation", lambda *_a, **_k: {})
    monkeypatch.setattr(pg, "_pg_query_databases", lambda _sock: (["qa"], None))
    monkeypatch.setattr(pg, "_pg_query_readable_tables", lambda _sock: ([], None))

    def executed(_sock: Any, _command: str) -> CommandResult:
        assert _sock is wire and wire.queries == [], "no action RPC may follow a streaming catalogue"
        events.append("execute")
        return CommandResult(stdout=b"qa", exit_code=0)

    def os_read(_sock: Any, _path: str) -> Any:
        assert _sock is wire and wire.queries == [], "no action RPC may follow a streaming catalogue"
        events.append("os_read")
        return ["qa"], None, "controlled-read", []

    monkeypatch.setattr(pg, "_pg_try_execute_command_bytes", executed)
    monkeypatch.setattr(pg, "_pg_try_read_server_file", os_read)
    flags = ["--execute", "printf qa"] if operation == "execute" else ["--os-read", "/qa/owned-fixture"]
    args = parse_args(["postgres", "-t", "qa.invalid:5432", "--discover", "--database", "qa", *flags])
    errors: list[str] = []
    assert policy.validate_args(args, SimpleNamespace(error=errors.append)) is None
    ctx = SimpleNamespace(host="qa.invalid", port=5432, args=args)
    record = pg._audit_postgres_host(
        "qa.invalid",
        5432,
        1,
        0,
        "qa_reader",
        "dummy-password",
        False,
        "qa",
        False,
        False,
        False,
        False,
        [],
        {},
        [],
        True,
        None,
        "printf qa" if operation == "execute" else None,
        None,
        os_read_path="/qa/owned-fixture" if operation == "os_read" else None,
        discover_ctx=ctx,
        discover_implicit_dump=True,
    )
    assert events == [operation] + ["catalogue"] * (1 if interrupted else 4)
    assert record["credential_verified"] is True and record["effective_username"] == "qa_reader"
    assert record["can_read_tables"] is False
    report = record["content_discovery"]
    assert report["status"] == ("partial" if interrupted else "complete")
    if interrupted:
        assert sources(report)["postgres.foreign_server_options"]["read"] == 1
        assert any(item["value"] == "qa-completed-prefix!42" for item in report["findings"])
