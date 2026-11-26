"""Real data/runner frontier, no native network/auth claim."""

from __future__ import annotations

import json
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.data_discovery import prepare_discovery_request
from redposture_core.modules.postgres import actions as pg
from redposture_core.modules.postgres import session, stage
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.stage_runtime import AuditCommandPlan, AuditCommandRunner, AuditCredentialRun
from redposture_core.storage_discovery import DiscoveryCollector
from tests.test_postgres_connection_catalogues_discovery import CapturingWire, frames, result_row, sources
from tests.test_postgres_discovery_stream import row

TABLE_SECRET = "qa-table-before-cancel!42"
CATALOGUE_SECRET = "qa-catalogue-before-cancel!42"
READY = b"Z\x00\x00\x00\x05I"


def prepare(monkeypatch: pytest.MonkeyPatch, *, database: str = "qa") -> tuple[CapturingWire, Any]:
    body = (
        row(json.dumps({"password": TABLE_SECRET}).encode())
        + READY
        + frames([result_row(0, ["password=" + CATALOGUE_SECRET], database=database)])
    )
    wire = CapturingWire(body)
    stopped = False
    add = DiscoveryCollector.add

    def add_then_cancel(self: DiscoveryCollector, path: Any, value: Any, **kwargs: Any) -> bool:
        nonlocal stopped
        ok = add(self, path, value, **kwargs)
        if str(path).startswith("catalog."):
            stopped = True
        return ok

    authenticated = pg._PgSession(True, "scram-sha-256", "17.0", credential_verified=True)
    monkeypatch.setattr(DiscoveryCollector, "add", add_then_cancel)
    monkeypatch.setattr(session, "session_scope", lambda *_a, **_k: nullcontext((wire, authenticated)))
    monkeypatch.setattr(pg, "_collect_postgres_privileges", lambda _sock: (False, False, True, 1, None))
    monkeypatch.setattr(pg, "_pg_server_implementation", lambda *_a, **_k: {})
    monkeypatch.setattr(pg, "_pg_query_databases", lambda _sock: ([database], None))
    monkeypatch.setattr(pg, "_pg_query_readable_tables", lambda _sock: (["public.settings"], None))
    return wire, lambda: stopped


@pytest.mark.parametrize("output_format", ["json", "txt"])
def test_actual_runtime_saved_output_retains_completed_prefix_after_catalogue_cancel(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, output_format: str
) -> None:
    wire, cancelled = prepare(monkeypatch)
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
            output_format,
            "--no-color",
            "--workers",
            "1",
        ]
    )
    prepare_discovery_request(args)
    stage._normalize_postgres_action_args(args)
    args._disable_async_detection = True

    def detect(ctx: Any) -> AuditRecord:
        return AuditRecord.from_mapping(
            {"host": ctx.host, "port": ctx.port, "status": "auth_required", "is_postgres": True, "auth_required": True},
            module="postgres",
        )

    def auth(ctx: Any, prior: AuditRecord) -> AuditRecord:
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

    original = stage.build_postgres_spec(args)
    assert original.data is not None
    data = original.data

    def actual_data_with_controlled_cancel(ctx: Any, prior: AuditRecord) -> AuditRecord:
        # Only the stop signal is controlled; real PG data hook/caller/framer run.
        return data(replace(ctx, cancelled=cancelled), prior)

    spec = replace(
        original,
        detect=detect,
        detect_async=None,
        async_detect_sync_hook=None,
        auth=auth,
        data=actual_data_with_controlled_cancel,
    )
    output = tmp_path / ("saved." + output_format)
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _line: None)
    result = runner.run_plan(
        AuditCommandPlan(
            targets_by_port={5432: ("qa.invalid",)},
            workers=1,
            output_path=str(output),
            output_format=output_format,
            credential_runs=(AuditCredentialRun(username="qa_reader", password="dummy-password", source="provided"),),
        )
    )
    assert result.record_count == 1
    payload = result.records[0]
    report = payload["content_discovery"]
    assert payload["credential_verified"] is True and payload["effective_username"] == "qa_reader"
    assert report["status"] == "partial"
    assert {item["value"] for item in report["findings"]} == {TABLE_SECRET, CATALOGUE_SECRET}
    assert sources(report)["postgres.table_rows"]["read"] == 1
    assert sources(report)["postgres.foreign_server_options"]["read"] == 1
    assert any("cancelled" in reason for reason in report["partial_reasons"])
    assert len(wire.queries) == 2, "No query after the completed table and first catalogue"
    saved = output.read_text()
    assert "\x1b" not in saved
    if output_format == "json":
        stored = next(item for item in (json.loads(line) for line in saved.splitlines()) if item.get("is_postgres"))
        assert {item["value"] for item in stored["content_discovery"]["findings"]} == {TABLE_SECRET, CATALOGUE_SECRET}
    else:
        assert TABLE_SECRET in saved and CATALOGUE_SECRET in saved


def test_remote_database_catalogue_cancel_retains_returned_artifacts_and_skips_startup_action(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wire, cancelled = prepare(monkeypatch, database="other")
    startup = CapturingWire(b"")
    authenticated = pg._PgSession(True, "scram-sha-256", "17.0", credential_verified=True)
    monkeypatch.setattr(session, "session_scope", lambda *_a, **_k: nullcontext((startup, authenticated)))
    monkeypatch.setattr(pg, "_pg_query_databases", lambda _sock: (["postgres", "other"], None))
    monkeypatch.setattr(pg, "_pg_query_accessible_databases", lambda _sock: (["postgres", "other"], None))
    monkeypatch.setattr(
        pg, "_pg_query_readable_tables", lambda sock: (["public.settings"] if sock is wire else [], None)
    )
    closed: list[bool] = []

    @contextmanager
    def remote(*_args: Any, **_kwargs: Any) -> Any:
        try:
            yield wire
        finally:
            closed.append(True)

    # Remote cleanup may send Terminate; it is not an optional data/action RPC.
    send = wire.sendall
    monkeypatch.setattr(wire, "sendall", lambda payload: None if payload[:1] == b"X" else send(payload))
    monkeypatch.setattr(wire, "close", lambda: closed.append(True), raising=False)
    monkeypatch.setattr(pg, "_pg_open_socket", remote)
    monkeypatch.setattr(pg, "_pg_startup_and_auth", lambda *_a, **_k: authenticated)

    def forbidden_action(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("startup action invoked after remote catalogue cancellation")

    monkeypatch.setattr(pg, "_pg_try_execute_command_bytes", forbidden_action)
    args = parse_args(["postgres", "-t", "qa.invalid:5432", "--discover", "--execute", "printf qa"])
    prepare_discovery_request(args)
    ctx = SimpleNamespace(host="qa.invalid", port=5432, args=args, cancelled=cancelled)
    result = pg._audit_postgres_host(
        "qa.invalid",
        5432,
        1,
        0,
        "qa_reader",
        "dummy-password",
        False,
        None,
        False,
        False,
        False,
        False,
        [],
        {},
        [],
        True,
        None,
        "printf qa",
        None,
        discover_ctx=ctx,
        discover_implicit_dump=True,
    )
    assert closed and not startup.queries and len(wire.queries) == 2
    report = result["content_discovery"]
    assert report["status"] == "partial"
    assert {item["value"] for item in report["findings"]} == {TABLE_SECRET, CATALOGUE_SECRET}
    assert result["credential_verified"] is True and result["execute_attempted"] is False


def test_cancellation_in_legacy_table_phase_is_not_misrepresented_as_completed_catalogue_data(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    prepare(monkeypatch)
    args = SimpleNamespace(discover=True, discover_time=30)
    ctx = SimpleNamespace(host="qa.invalid", port=5432, args=args, cancelled=lambda: True)
    with pytest.raises(NestedSchedulerCancelled):
        pg._audit_postgres_host(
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
            None,
            None,
            discover_ctx=ctx,
            discover_implicit_dump=True,
        )
