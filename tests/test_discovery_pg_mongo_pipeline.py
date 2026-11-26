"""Pipeline and legacy-producer controls for unavailable backend reads.

The PG native typed pipeline and direct legacy record producer remain distinct.
Mongo's sync bridge calls the actual native async detector; only its transport
client is controlled. No mocked service verdict or external RPC is introduced.
"""

from __future__ import annotations

import asyncio
import json
from contextlib import contextmanager
from dataclasses import replace

import pytest
from pymongo.errors import OperationFailure

from redposture_core.data_discovery import inspect_record, prepare_discovery_request
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun
from tests.test_mongodb_database_gate_evidence import HELLO
from tests.test_postgres_startup_evidence import Socket, error
from tests.test_stage_mongodb import _args as mongo_args
from tests.test_stage_postgres import _postgres_args


def test_actual_typed_pg_startup_unknown_never_becomes_successful_empty_discovery(monkeypatch):
    from redposture_core.modules.postgres import actions, stage

    peers = []
    closed = []
    response = error("08P01", "no authentication method is found")

    @contextmanager
    def opened(*_args, **_options):
        sock = Socket(response)
        peers.append(sock)
        try:
            yield sock
        finally:
            closed.append(sock)

    def no_data_query(*_args, **_options):
        pytest.fail("a rejected startup cannot issue SQL content queries")

    monkeypatch.setattr(actions, "_pg_open_socket", opened)
    monkeypatch.setattr(actions, "_pg_query_rows", no_data_query)
    monkeypatch.setattr("redposture_core.stage_runtime.web_panels.detect_panel", lambda *_args: None)
    args = _postgres_args(command="postgres", discover=True, sslmode="disable", no_color=True, workers=1)
    prepare_discovery_request(args)
    stage._normalize_postgres_action_args(args)
    spec = stage.build_postgres_spec(args)
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _line: None)
    try:
        outcome = runner._run_target_pipeline("127.0.0.1", 5432, None, (), None)
        record = outcome.record.to_dict()
        assert outcome.detected and record["is_postgres"] is True, {
            key: record.get(key) for key in ("status", "error", "error_kind", "sqlstate")
        }
        assert record["status"] == "unknown_auth"
        assert record["sqlstate"] == "08P01"
        assert record["error_kind"] == "auth_configuration_error"
        assert record.get("credential_verified") is not True
        assert record["content_discovery"]["status"] == "unavailable"
        assert record["content_discovery"]["bytes_inspected"] == 0
        assert list(record["content_discovery"]["findings"]) == []
        assert any(
            trace["stage_name"] == "data" and trace["result"] in {"skip", "skipped", "error"}
            for trace in record["stages"]
        )
        # Typed startup records may omit table_dumps entirely: that is an
        # existing safe counterexample, not a new default-empty reproduction.
        assert peers and all(sock.sent for sock in peers)
        assert all(not packet.startswith(b"Q") for sock in peers for packet in sock.sent)
    finally:
        runner._close_all_lifecycle_states()
    assert closed == peers


def test_actual_legacy_pg_producer_empty_buffer_uses_explicit_skip_evidence(monkeypatch):
    """LEGACY PRODUCER + real generic fallback; no handcrafted module spec."""
    from redposture_core.modules.postgres import actions

    peers, closed = [], []
    response = error("08P01", "no authentication method is found")

    @contextmanager
    def opened(*_args, **_options):
        peer = Socket(response)
        peers.append(peer)
        try:
            yield peer
        finally:
            closed.append(peer)

    def no_data_query(*_args, **_options):
        pytest.fail("an unknown startup cannot issue SQL content queries")

    monkeypatch.setattr(actions, "_pg_open_socket", opened)
    monkeypatch.setattr(actions, "_pg_query_rows", no_data_query)
    record = actions.host_stage(
        host="127.0.0.1",
        port=5432,
        timeout=1.0,
        retries=0,
        username=None,
        password=None,
        defcreds=False,
        database="postgres",
        show_databases=False,
        show_tables=False,
        show_row_counts=False,
        show_columns=False,
        table_targets=[],
        table_targets_by_database={},
        table_columns=[],
        dump_table_rows=True,
        dump_row_limit=None,
        execute_command=None,
        sql_command=None,
        run_deep_checks=True,
        debug=False,
        debug_emit=None,
        discover_ctx=None,
        discover_implicit_dump=True,
        session_cache=None,
    )
    assert record["is_postgres"] is True and record["status"] == "unknown_auth"
    assert record["sqlstate"] == "08P01" and record["error_kind"] == "auth_configuration_error"
    assert record["table_dumps"] == []
    assert record.get("credential_verified") is not True
    assert any(
        trace["stage_name"] == "data" and trace["result"] == "skip" and trace["error"] == "startup rejected"
        for trace in record["stages"]
    )
    report = inspect_record("postgres", record)
    assert report["status"] == "unavailable" and report["bytes_inspected"] == 0
    assert list(report["findings"]) == []
    assert any("data_stage_" in reason and reason.endswith("startup rejected") for reason in report["partial_reasons"])
    assert peers and closed == peers
    assert all(peer.sent for peer in peers)
    assert all(not packet.startswith(b"Q") for peer in peers for packet in peer.sent)


def test_actual_native_mongo_detection_then_missing_sdk_does_not_complete_default_documents(monkeypatch):
    from redposture_core.clients import mongodb as driver
    from redposture_core.modules.mongodb import actions, async_detect, stage

    calls = []
    loads = []
    native_proofs = []
    sdk_reason = "pymongo is required; owned missing SDK control"

    class Native:
        async def hello(self):
            calls.append("hello")
            return dict(HELLO)

        async def server_info(self):
            calls.append("buildInfo")
            return {"version": "7.0.43"}

        async def list_database_names(self):
            calls.append("listDatabases")
            raise OperationFailure("owned anonymous listing denied", code=13)

        async def close(self):
            calls.append("close")

    def missing_sdk():
        loads.append("missing")
        raise driver.MongoDependencyError(sdk_reason)

    def forbidden_find(*_args, **_options):
        pytest.fail("missing SDK must not issue a document read")

    monkeypatch.setattr(async_detect, "open_client", lambda *_args, **_options: Native())
    monkeypatch.setattr(driver, "_load_pymongo", missing_sdk)
    monkeypatch.setattr(actions.MongoAuditClient, "find_documents", forbidden_find)
    monkeypatch.setattr("redposture_core.stage_runtime.web_panels.detect_panel", lambda *_args: None)
    args = mongo_args(
        command="mongodb", username="reader", password="owned-password", discover=True, workers=1, no_color=True
    )
    prepare_discovery_request(args)
    stage._normalize_mongodb_action_args(args)
    spec = stage.build_mongodb_spec(args)

    def native_detection(ctx):
        # Use the actual detector and its lifecycle bootstrap publication.
        proof = asyncio.run(async_detect.detect(ctx, None))
        native_proofs.append(proof.to_dict())
        return proof

    spec = replace(spec, detect=native_detection, detect_async=None)
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _line: None)
    try:
        outcome = runner._run_target_pipeline(
            "127.0.0.1",
            27017,
            None,
            (AuditCredentialRun(username="reader", password="owned-password"),),
            None,
        )
        record = outcome.record.to_dict()
        assert outcome.detected and record["is_mongodb"] is True
        assert native_proofs and native_proofs[0]["hello"] == HELLO
        assert native_proofs[0]["is_mongodb"] is True and native_proofs[0]["auth_required"] is True
        # The latest SDK read has no HELLO payload. Existing runtime preserves
        # the completed service verdict, not every earlier raw data field.
        assert record["detection_preserved"] is True
        assert record["detected_status"] == native_proofs[0]["status"]
        assert record["status"] == "fail"
        assert record["error"] == record["deep_error"] == sdk_reason
        assert record.get("auth_required") is not False
        assert record.get("provided_credentials_ok") is None
        assert record.get("credential_state") in {None, "unverified"}
        assert not any(
            value is True for key, value in (record.get("capabilities") or {}).items() if key.startswith("can_")
        )
        assert loads, "the real SDK factory must be reached and fail, not a supplied fake service verdict"
        assert calls == ["hello", "buildInfo", "listDatabases", "close"]
        assert record.get("credential_state") != "invalid"
        assert not any(attempt.get("ok") is False for attempt in record.get("credential_attempts", []))
        assert record["content_discovery"]["status"] == "unavailable"
        assert record["content_discovery"]["bytes_inspected"] == 0
        assert list(record["content_discovery"]["findings"]) == []
        assert any(
            trace["stage_name"] == "data" and trace["result"] in {"skip", "skipped", "error"}
            for trace in record["stages"]
        )
        saved = json.dumps(record)
        assert "missing SDK control" in saved
        assert "\\u001b" not in saved and "object at 0x" not in saved
    finally:
        runner._close_all_lifecycle_states()
