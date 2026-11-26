"""Own framed catalogue definitions, not routine invocation or native ACL proof."""

from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.postgres import actions as pg
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.storage_discovery import DiscoveryCollector
from tests.test_postgres_connection_catalogues_discovery import READY, CapturingWire, error_frame, frames
from tests.test_postgres_discovery_stream import row

SOURCE = "postgres.stored_program_sources"
SECRET = "qa-routine-only-secret!42"


def value(**changes: Any) -> dict[str, Any]:
    return {
        "database": "qa",
        "object_id": "123",
        "schema_name": "app",
        "routine_name": "settings",
        "kind": "f",
        "language": "sql",
        "definition": "CREATE OR REPLACE FUNCTION app.settings() RETURNS text LANGUAGE sql AS $$ SELECT 'password="
        + SECRET
        + "' $$;",
        **changes,
    }


def context(**args: Any) -> Any:
    return SimpleNamespace(host="qa.invalid", port=5432, args=SimpleNamespace(discover_time=30, **args))


def execute(body: bytes, *, ctx: Any = None) -> tuple[CapturingWire, DiscoveryCollector, dict[str, Any]]:
    wire = CapturingWire(body)
    collector = DiscoveryCollector("postgres", ctx or context(), {"status": "valid_credentials"})
    helper = getattr(pg, "_pg_discover_stored_programs", None)
    assert callable(helper), "missing selected-database stored-program definition reader"
    helper(cast(Any, wire), database_name="qa", discovery_collector=collector)
    return wire, collector, collector.result()


def source(report: dict[str, Any]) -> dict[str, Any]:
    return next(item for item in report["sources"] if item["id"] == SOURCE)


@pytest.mark.parametrize(
    "kind,language,definition",
    [
        ("f", "sql", value()["definition"]),
        (
            "f",
            "plpgsql",
            "CREATE OR REPLACE FUNCTION app.settings() RETURNS text LANGUAGE plpgsql AS $$ BEGIN RETURN 'password="
            + SECRET
            + "'; END $$;",
        ),
        (
            "f",
            "sql",
            "CREATE OR REPLACE FUNCTION app.settings() RETURNS text LANGUAGE sql BEGIN ATOMIC SELECT 'password="
            + SECRET
            + "'; END;",
        ),
        (
            "p",
            "plpgsql",
            "CREATE OR REPLACE PROCEDURE app.settings() LANGUAGE plpgsql AS $$ BEGIN RAISE NOTICE 'password="
            + SECRET
            + "'; END $$;",
        ),
        (
            "w",
            "plpgsql",
            "CREATE OR REPLACE FUNCTION app.settings() RETURNS integer LANGUAGE plpgsql WINDOW AS $$ BEGIN RETURN 1; /* password="
            + SECRET
            + " */ END $$;",
        ),
    ],
)
def test_complete_reconstructed_definition_is_scanned(kind: str, language: str, definition: str) -> None:
    wire, _, report = execute(frames([value(kind=kind, language=language, definition=definition)]))
    assert any(SECRET in str(f["value"]) for f in report["findings"])
    assert source(report)["read"] == 1 and source(report)["complete"] is True
    assert len(wire.queries) == 1
    query = wire.queries[0]
    assert "pg_catalog.pg_get_functiondef" in query and "prosrc" not in query
    assert "p.prokind IN ('f', 'p', 'w')" in query and "'internal', 'c'" in query
    assert all(".123.definition" in f["object_path"] for f in report["findings"])
    location = report["findings"][0]["locations"][0]
    assert location["database"] == "qa" and location["schema"] == "app" and location["routine"] == "settings"
    assert location["object_id"] == "123" and location["source_kind"] == "stored_program_definition"


def test_empty_visible_catalogue_is_complete_read_zero() -> None:
    _, _, report = execute(READY)
    assert not report["findings"] and source(report)["read"] == 0 and source(report)["complete"] is True


@pytest.mark.parametrize("arg", ["table", "tables", "columns", "column", "sql_cmd", "table_targets", "table_columns"])
def test_explicit_data_scope_never_expands_to_routines(arg: str) -> None:
    wire, _, report = execute(b"", ctx=context(**{arg: "owned-selection"}))
    assert not wire.queries and not report["findings"]
    assert source(report)["requested"] == source(report)["read"] == 0 and source(report)["complete"] is False


@pytest.mark.parametrize(
    "changes",
    [
        {"database": "other"},
        {"object_id": "0"},
        {"object_id": "4294967296"},
        {"schema_name": "pg_catalog"},
        {"schema_name": "information_schema"},
        {"routine_name": ""},
        {"kind": "a"},
        {"language": "c"},
        {"language": "internal"},
        {"definition": None},
        {"definition": ""},
        {"definition": []},
        {"definition": "unrelated password=" + SECRET},
    ],
)
def test_foreign_or_malformed_definition_is_not_a_read(changes: dict[str, Any]) -> None:
    _, _, report = execute(frames([value(**changes)]))
    assert not report["findings"] and source(report)["read"] == 0 and source(report)["complete"] is False


@pytest.mark.parametrize(
    "state,denied,unsupported", [("42501", 1, False), ("42703", 0, True), ("42883", 0, True), ("XX000", 0, False)]
)
def test_sqlstate_controls_source_outcome(state: str, denied: int, unsupported: bool) -> None:
    _, _, report = execute(error_frame(state, "owned complete server cause"))
    current = source(report)
    assert current["read"] == 0 and current["denied"] == denied and current["unsupported"] is unsupported
    assert current["complete"] is False
    assert any("owned complete server cause" in reason for reason in report["partial_reasons"])


def test_valid_definition_before_malformed_row_is_retained() -> None:
    _, _, report = execute(frames([value(), value(object_id="456", definition=None)]))
    assert source(report)["read"] == 1 and source(report)["complete"] is False
    assert any(SECRET in str(f["value"]) for f in report["findings"])


def test_valid_definition_before_late_frame_failure_is_retained() -> None:
    body = row(json.dumps(value()).encode()) + b"D\x00\x00\x00\x20\x00\x01\x00\x00\x00\x12short"
    wire, _, report = execute(body)
    assert len(wire.queries) == 1 and source(report)["read"] == 1 and source(report)["complete"] is False
    assert any(SECRET in str(f["value"]) for f in report["findings"])


def test_deadline_before_start_is_unrequested() -> None:
    ctx = context()
    ctx.discovery_started_at = 0
    wire, _, report = execute(b"", ctx=ctx)
    assert not wire.queries and source(report)["read"] == 0 and source(report)["requested"] == 0
    assert "discover_time" in report["partial_reasons"]


def test_long_definition_value_is_full_on_disk(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pg, "_PG_MAX_MESSAGE_SIZE", 1024)
    secret = "Qa9-long-" * 200000
    definition = (
        "CREATE OR REPLACE FUNCTION app.settings() RETURNS text LANGUAGE sql AS $$ SELECT 'password=" + secret + "' $$;"
    )
    wire, _, report = execute(frames([value(definition=definition)]))
    finding = next(f for f in report["findings"] if isinstance(f["value"], DiskBackedText))
    assert finding["value"].digest == hashlib.sha256(secret.encode()).hexdigest()
    assert finding["object_path"] == "$.catalog.qa.pg_catalog.pg_proc.123.definition.password"
    assert max(wire.requested) <= 65536 and source(report)["complete"] is True


def test_cancel_before_start_never_sends_query() -> None:
    ctx = context()
    ctx.cancelled = lambda: True
    with pytest.raises(NestedSchedulerCancelled):
        execute(b"", ctx=ctx)


def test_same_existing_socket_wrapper_reads_definitions_after_connection_catalogues() -> None:
    wire = CapturingWire(READY * 3 + frames([value()]))
    current = DiscoveryCollector("postgres", context(), {"status": "valid_credentials"})
    pg._pg_discover_connection_catalogues_retaining_prefix(
        cast(Any, wire), database_name="qa", discovery_collector=current
    )
    report = current.result()
    assert len(wire.queries) == 4 and "pg_get_functiondef" in wire.queries[-1]
    assert source(report)["read"] == 1 and source(report)["complete"] is True


def test_no_new_definition_query_after_old_catalogue_framing_failure() -> None:
    wire = CapturingWire(b"D\x00\x00\x00\x20\x00\x01\x00\x00\x00\x12short")
    current = DiscoveryCollector("postgres", context(), {"status": "valid_credentials"})
    pg._pg_discover_connection_catalogues_retaining_prefix(
        cast(Any, wire), database_name="qa", discovery_collector=current
    )
    report = current.result()
    assert len(wire.queries) == 1
    assert source(report)["requested"] == source(report)["read"] == 0


def test_exact_spaced_schema_and_routine_names_are_locators_not_scanned_metadata() -> None:
    _, _, report = execute(frames([value(schema_name=" app ", routine_name=" settings ")]))
    location = report["findings"][0]["locations"][0]
    assert location["schema"] == " app " and location["routine"] == " settings "


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_actual_runner_retains_completed_routine_after_later_row_cancel(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any, fmt: str
) -> None:
    from contextlib import nullcontext
    from dataclasses import replace

    from redposture_core.audit_models import AuditRecord
    from redposture_core.cli_args import parse_args
    from redposture_core.data_discovery import prepare_discovery_request
    from redposture_core.modules.postgres import session, stage
    from redposture_core.stage_runtime import AuditCommandPlan, AuditCommandRunner, AuditCredentialRun

    first = row(json.dumps(value()).encode())
    stop_at = len(READY * 3 + first)
    stopped = False

    class CancelWire(CapturingWire):
        def recv(self, size: int) -> bytes:
            nonlocal stopped
            if self.position >= stop_at:
                stopped = True
            return super().recv(size)

    wire = CancelWire(READY * 3 + first + frames([value(object_id="456")]))
    authenticated = pg._PgSession(True, "scram-sha-256", "17.0", credential_verified=True)
    monkeypatch.setattr(session, "session_scope", lambda *_a, **_k: nullcontext((wire, authenticated)))
    monkeypatch.setattr(pg, "_collect_postgres_privileges", lambda _s: (False, False, False, 0, None))
    monkeypatch.setattr(pg, "_pg_server_implementation", lambda *_a, **_k: {})
    monkeypatch.setattr(pg, "_pg_query_databases", lambda _s: (["qa"], None))
    monkeypatch.setattr(pg, "_pg_query_readable_tables", lambda _s: ([], None))
    args = parse_args(
        [
            "postgres",
            "-t",
            "qa.invalid:5432",
            "-u",
            "qa_reader",
            "-p",
            "dummy-password",
            "--database",
            "qa",
            "--discover",
            "--format",
            fmt,
            "--no-color",
            "--workers",
            "1",
        ]
    )
    prepare_discovery_request(args)
    stage._normalize_postgres_action_args(args)
    args._disable_async_detection = True
    original = stage.build_postgres_spec(args)
    assert original.data is not None
    actual_data = original.data

    def detect(ctx: Any) -> AuditRecord:
        return AuditRecord.from_mapping(
            {"host": ctx.host, "port": ctx.port, "status": "auth_required", "is_postgres": True, "auth_required": True},
            module="postgres",
        )

    def auth(_ctx: Any, prior: AuditRecord) -> AuditRecord:
        return AuditRecord.from_mapping(
            {
                **prior.to_dict(),
                "status": "valid_credentials",
                "credential_verified": True,
                "credential_verification": "verified",
                "startup_complete": True,
                "provided_credentials": True,
                "provided_username": "qa_reader",
                "provided_password": "dummy-password",
                "effective_username": "qa_reader",
            },
            module="postgres",
        )

    def data(ctx: Any, prior: AuditRecord) -> AuditRecord:
        return actual_data(replace(ctx, cancelled=lambda: stopped), prior)

    spec = replace(original, detect=detect, detect_async=None, async_detect_sync_hook=None, auth=auth, data=data)
    output = tmp_path / ("saved." + fmt)
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _s: None)
    result = runner.run_plan(
        AuditCommandPlan(
            targets_by_port={5432: ("qa.invalid",)},
            workers=1,
            output_path=str(output),
            output_format=fmt,
            credential_runs=(AuditCredentialRun(username="qa_reader", password="dummy-password", source="provided"),),
        )
    )
    assert result.record_count == 1 and len(wire.queries) == 4
    saved = output.read_text()
    assert SECRET in saved and "\x1b" not in saved
    payload = result.records[0]
    assert payload["credential_verified"] is True and payload["effective_username"] == "qa_reader"
    assert payload["cancelled"] is True and payload["partial"] is True
    report = payload["content_discovery"]
    assert report["status"] == "partial" and source(report)["read"] == 1 and source(report)["complete"] is False
    assert any(SECRET in str(f["value"]) for f in report["findings"])
    if fmt == "json":
        parsed = json.loads(saved)
        assert any(SECRET in f["value"] for f in parsed["content_discovery"]["findings"])


def test_complete_definition_without_secret_does_not_scan_identity_metadata() -> None:
    _, _, report = execute(
        frames(
            [
                value(
                    routine_name="password=" + SECRET,
                    definition="CREATE OR REPLACE FUNCTION app.settings() RETURNS integer LANGUAGE sql AS $$ SELECT 1 $$;",
                )
            ]
        )
    )
    assert source(report)["read"] == 1 and source(report)["complete"] is True and not report["findings"]


def test_old_catalogue_denial_does_not_invent_routine_denial() -> None:
    wire = CapturingWire(error_frame("42501", "owned foreign server denial") + READY * 2 + frames([value()]))
    current = DiscoveryCollector("postgres", context(), {"status": "valid_credentials"})
    pg._pg_discover_connection_catalogues_retaining_prefix(
        cast(Any, wire), database_name="qa", discovery_collector=current
    )
    report = current.result()
    assert len(wire.queries) == 4
    assert source(report)["read"] == 1 and source(report)["denied"] == 0 and source(report)["complete"] is True


def test_existing_database_socket_is_used_without_new_connection(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("no new socket allowed")

    monkeypatch.setattr(pg, "_pg_open_socket", forbidden)
    wire = CapturingWire(READY * 3 + frames([value(database="other_owned_db")]))
    current = DiscoveryCollector("postgres", context(), {"status": "valid_credentials"})
    pg._pg_discover_connection_catalogues_retaining_prefix(
        cast(Any, wire), database_name="other_owned_db", discovery_collector=current
    )
    report = current.result()
    assert len(wire.queries) == 4 and source(report)["read"] == 1
    assert report["findings"][0]["locations"][0]["database"] == "other_owned_db"
