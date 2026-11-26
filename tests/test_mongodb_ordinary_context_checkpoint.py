"""Owned ordinary request/reply context must not leak into plain auth state."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing

import pytest

from redposture_core.discovery_values import DiskBackedText, iter_json_chunks
from redposture_core.modules.mongodb import actions, completed_data
from redposture_core.stage_runtime import _copy_completed_frontier_metadata
from tests.test_mongodb_completed_data_checkpoint import commit_count, runner_fixture


def owner(context):
    return completed_data.MongoDataCheckpoint(
        lambda: False,
        requested=frozenset({"collections", "documents"}),
        database_names=["app"],
        database_access=True,
        show_databases=False,
        request_context=context,
    )


def note_command(checkpoint, ok=True, error=None):
    row = {"operation": "run_command", "ok": ok, "database": "app"}
    if error is not None:
        row["error"] = error
    checkpoint.note("can_run_command", ok, row)


def test_query_context_is_written_once_and_keeps_original_nested_value():
    query = {"marker": {"$in": ["first", "last"]}}
    projection = {"_id": 0, "marker": 1}
    checkpoint = owner({"query_filter": query, "projection": projection})
    try:
        query["marker"]["$in"].append("late-mutation")
        projection["_id"] = 1
        commit_count(checkpoint, "a", 0)
        commit_count(checkpoint, "b", 1)
        result = checkpoint.materialize({}, "json")
        assert result["query_filter"] == {"marker": {"$in": ["first", "last"]}}
        assert result["projection"] == {"_id": 0, "marker": 1}
        assert result["capabilities"]["can_read_documents"] is None
        with closing(sqlite3.connect(checkpoint._sealed.owner._path)) as db:
            assert (
                db.execute(
                    "SELECT count(*) FROM projection WHERE family=?", (completed_data._REQUEST_CONTEXT,)
                ).fetchone()[0]
                == 1
            )
    finally:
        checkpoint.close()


@pytest.mark.parametrize("reply", [{}, {"ok": 1, "objects": 0, "rows": [], "nested": {"zero": 0}}])
def test_command_response_is_exact_raw_value_not_array_or_body_inferred_permission(reply):
    checkpoint = owner({"nosql_command": {"dbStats": 1}, "nosql_command_database": "app"})
    try:
        note_command(checkpoint)
        checkpoint.command_reply(reply, None)
        checkpoint.finish_operation()
        result = checkpoint.materialize({}, "json")
        public = json.loads("".join(iter_json_chunks(result)))
        assert public["nosql_command_result"] == reply
        assert isinstance(public["nosql_command_result"], dict)
        assert public["nosql_command"] == {"dbStats": 1} and public["nosql_command_database"] == "app"
        assert public["capabilities"]["can_run_command"] is True
        assert public["capabilities"]["can_count_documents"] is None
        assert public["capabilities"]["can_read_documents"] is None
        assert len(public["operation_results"]) == 1
    finally:
        checkpoint.close()


def test_command_response_commits_with_operation_and_ignores_torn_tail():
    checkpoint = owner({"nosql_command": {"dbStats": 1}, "nosql_command_database": "app"})
    try:
        commit_count(checkpoint, "prior", 1)
        note_command(checkpoint)
        checkpoint.command_reply({"ok": 1, "must_not_appear": True}, None)
        result = checkpoint.materialize({}, "json")
        assert result.get("nosql_command_result") is None
        assert result["nosql_command"] == {"dbStats": 1}
        assert result["capabilities"]["can_run_command"] is None
        assert len(result["operation_results"]) == len(result["collections"]) == 1
    finally:
        checkpoint.close()


def test_command_reply_is_single_owned_operation_not_overwritten_by_late_value():
    checkpoint = owner({"nosql_command": {"dbStats": 1}, "nosql_command_database": "app"})
    try:
        note_command(checkpoint)
        checkpoint.command_reply({"first": 1}, None)
        checkpoint.command_reply({"late": 2}, None)
        checkpoint.finish_operation()
        result = checkpoint.materialize({}, "json")
        assert result["nosql_command_result"] == {"first": 1}
        with closing(sqlite3.connect(checkpoint._sealed.owner._path)) as db:
            assert (
                db.execute(
                    "SELECT count(*) FROM projection WHERE family=?", (completed_data._COMMAND_REPLY,)
                ).fetchone()[0]
                == 1
            )
    finally:
        checkpoint.close()


def test_unrequested_reply_does_not_create_result_or_permission():
    checkpoint = owner({"query_filter": {}})
    try:
        checkpoint.command_reply({"ok": 1, "objects": 100}, None)
        checkpoint.finish_operation()
        result = checkpoint.materialize({}, "json")
        assert result.get("nosql_command_result") is None
        assert result["capabilities"]["can_run_command"] is None
        assert not list(result["operation_results"])
    finally:
        checkpoint.close()


def test_completed_command_denial_keeps_its_error_without_read_grant():
    checkpoint = owner({"nosql_command": {"dbStats": 1}, "nosql_command_database": "app"})
    try:
        error = "authorization denied " + "FULL-LOCAL-REASON-" * 20
        note_command(checkpoint, False, error)
        checkpoint.command_reply(None, error)
        checkpoint.finish_operation()
        result = checkpoint.materialize({}, "json")
        assert result["nosql_command_error"] == error and result["nosql_command_result"] is None
        assert result["capabilities"]["can_run_command"] is False
        assert result["capabilities"]["can_read_documents"] is None
    finally:
        checkpoint.close()


@pytest.mark.parametrize("after_write", [False, True])
def test_command_storage_failure_keeps_prior_mark_and_full_partial_reason(monkeypatch, after_write):
    checkpoint = owner({"nosql_command": {"dbStats": 1}, "nosql_command_database": "app"})
    try:
        commit_count(checkpoint, "prior", 1)
        note_command(checkpoint)
        original = completed_data._JournalStore.add

        def fail(store, family, scope, row):
            if family == completed_data._COMMAND_REPLY:
                if after_write:
                    original(store, family, scope, row)
                raise OSError("owned response storage failed FULL-REPLY-END")
            return original(store, family, scope, row)

        monkeypatch.setattr(completed_data._JournalStore, "add", fail)
        checkpoint.command_reply({"ok": 1}, None)
        checkpoint.finish_operation()
        result = checkpoint.materialize({}, "json")
        assert result["data_checkpoint_error"] == "owned response storage failed FULL-REPLY-END"
        assert result["partial"] is True and result.get("nosql_command_result") is None
        assert result["capabilities"]["can_run_command"] is None
        assert len(result["collections"]) == len(result["operation_results"]) == 1
    finally:
        checkpoint.close()


def test_owned_reply_codec_survives_original_disk_value_and_capsule_close():
    checkpoint = owner({"nosql_command": {"dbStats": 1}, "nosql_command_database": "app"})
    value = DiskBackedText()
    text = "retained-response-value-" * 4000
    value.append_text(text)
    value.finish()
    note_command(checkpoint)
    checkpoint.command_reply({"ok": 1, "source": value}, None)
    checkpoint.finish_operation()
    result = checkpoint.materialize({}, "json")
    checkpoint.close()
    value.close()
    result = json.loads("".join(iter_json_chunks(result)))
    assert (
        hashlib.sha256(result["nosql_command_result"]["source"].encode()).hexdigest()
        == hashlib.sha256(text.encode()).hexdigest()
    )


def test_anonymous_plain_frontier_does_not_validate_submitted_identity_or_embed_request_values():
    template = {
        "host": "owned",
        "port": 27017,
        "service": "mongodb",
        "database": "app",
        "query_filter": {"password": "input"},
        "projection": {"password": 1},
    }
    attempts = [
        {
            "username": "ghost",
            "password": "maybe",
            "ok": None,
            "credential_state": "unverified",
            "credential_capabilities": {},
            "source": "provided",
        }
    ]
    frontier = actions._mongodb_anonymous_data_frontier(
        template, attempts, hello={"ok": 1, "maxWireVersion": 21}, version="7.0.43"
    )
    assert frontier["status"] == "open_no_auth" and frontier["auth_required"] is False
    assert frontier["provided_credentials_ok"] is None and frontier["effective_username"] is None
    assert frontier["credential_capabilities"] == {} and frontier["credential_attempts"][0]["ok"] is None
    assert all(value is None for value in frontier["capabilities"].values())
    assert "query_filter" not in frontier and "projection" not in frontier and "nosql_command_result" not in frontier
    assert _copy_completed_frontier_metadata(frontier) == frontier
    assert attempts[0]["ok"] is None and "invalid_credentials_anonymous" not in actions._MONGODB_DEEP_STATUSES


@pytest.mark.parametrize("failed_family", [completed_data._REQUEST_CONTEXT, completed_data._COMMAND_REPLY])
def test_optional_disk_context_read_failure_does_not_drop_completed_public_prefix(monkeypatch, failed_family):
    runner, _key, _record, actor, _closed = runner_fixture(project=completed_data.materialize_checkpoint)
    checkpoint = runner._completed_data_opener("127.0.0.1", 27017)(
        actor,
        lambda stop: completed_data.MongoDataCheckpoint(
            stop,
            requested=frozenset({"collections"}),
            database_names=["app"],
            database_access=True,
            show_databases=False,
            request_context={"nosql_command": {"dbStats": 1}, "nosql_command_database": "app"},
        ),
    )
    reason = "owned optional context reader failed " + "full-readable-prefix-" * 20 + "READ-END"
    try:
        commit_count(checkpoint, "prior", 1)
        note_command(checkpoint)
        checkpoint.command_reply({"ok": 1, "objects": 0}, None)
        checkpoint.finish_operation()
        original = completed_data._JournalStore.read_single

        def fail(store, family, high_water):
            if family == failed_family:
                raise OSError(reason)
            return original(store, family, high_water)

        monkeypatch.setattr(completed_data._JournalStore, "read_single", fail)
        cancelled = runner._cancelled_credential_records()[0][0]
        debug: list[str] = []
        record = runner._resolve_completed_data_record(cancelled, "json", debug.append)
        public = json.loads("".join(iter_json_chunks(record.to_dict())))
        assert public.get("collections") == [{"database": "app", "collection": "prior", "documents": 1}]
        assert public["capabilities"]["can_count_documents"] is True
        assert public["provided_credentials_ok"] is True and public["partial"] is True
        assert reason in public["data_checkpoint_error"] and any(reason in value for value in debug)
        assert public["capabilities"]["can_run_command"] is True
        if failed_family == completed_data._REQUEST_CONTEXT:
            assert public["nosql_command_result"] == {"ok": 1, "objects": 0}
        else:
            assert public["nosql_command"] == {"dbStats": 1}
            assert public.get("nosql_command_result") is None
    finally:
        checkpoint.close()
        runner._close_all_lifecycle_states()
