"""Prepared only: direct checkpoint storage/ownership and opt-in contracts."""

from __future__ import annotations

import gc
import hashlib
import json
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from redposture_core import stage_runtime as runtime
from redposture_core.audit_models import AuditRecord
from redposture_core.discovery_spool import contains_spooled
from redposture_core.discovery_values import DiskBackedText, iter_json_chunks
from redposture_core.modules.mongodb import actions, completed_data
from tests.test_mongodb_data_cancellation_projection import _setup
from tests.test_mongodb_metadata_auth_route import run


def checkpoint(*, stopped=None, requested=None, names=None):
    return completed_data.MongoDataCheckpoint(
        stopped or (lambda: False),
        requested=frozenset(requested or {"collections", "indexes", "documents", "query_documents"}),
        database_names=names,
        database_access=True if names is not None else None,
        show_databases=names is not None,
    )


def operation(kind, collection="a", **extra):
    return {"operation": kind, "ok": True, "database": "app", "collection": collection, **extra}


def commit_count(owner, collection="a", count=0):
    owner.note("can_count_documents", True, operation("count_documents", collection))
    owner.add("collections", {"database": "app", "collection": collection, "documents": count})
    owner.finish_operation()


def test_committed_zero_is_count_proof_not_document_read():
    owner = checkpoint()
    try:
        commit_count(owner)
        result = owner.materialize({}, "json")
        assert list(result["collections"]) == [{"database": "app", "collection": "a", "documents": 0}]
        assert result["capabilities"]["can_count_documents"] is True
        assert result["capabilities"]["can_read_documents"] is None
        assert contains_spooled(result)
        assert json.loads("".join(iter_json_chunks(result)))["collections"][0]["documents"] == 0
    finally:
        owner.close()


def test_completed_empty_find_has_read_proof_with_no_fabricated_documents():
    owner = checkpoint()
    try:
        owner.note("can_read_documents", True, operation("find_documents"))
        owner.finish_operation()
        result = owner.materialize({}, "json")
        assert list(result["documents"]) == []
        assert result["capabilities"]["can_read_documents"] is True
        assert list(result["operation_results"]) == [operation("find_documents")]
    finally:
        owner.close()


def test_torn_operation_tail_is_not_published_as_completed_find():
    owner = checkpoint()
    try:
        commit_count(owner)
        owner.note("can_read_documents", True, operation("find_documents", "b"))
        owner.add("documents", {"database": "app", "collection": "b", "document": {"pending": True}})
        # Seal before finish_operation, as cancellation during disk append.
        result = owner.materialize({}, "json")
        assert len(result["collections"]) == 1
        assert list(result["documents"]) == []
        assert result["capabilities"]["can_read_documents"] is None
        assert not any(row["operation"] == "find_documents" for row in result["operation_results"])
    finally:
        owner.close()


@pytest.mark.parametrize("failure_phase", ["before_write", "after_write"])
def test_storage_failure_keeps_old_mark_and_never_exposes_failed_tail(monkeypatch, failure_phase):
    owner = checkpoint()
    reason = "SQLite storage failed " + "complete-local-cause-" * 20 + "DISK-END"
    try:
        commit_count(owner)
        original = completed_data._JournalStore.add

        def fail(store, family, scope, row):
            if failure_phase == "after_write":
                original(store, family, scope, row)
            raise OSError(reason)

        monkeypatch.setattr(completed_data._JournalStore, "add", fail)
        owner.note("can_read_documents", True, operation("find_documents", "failed"))
        owner.add("documents", {"database": "app", "collection": "failed", "document": {"not_committed": 1}})
        owner.finish_operation()
        monkeypatch.setattr(completed_data._JournalStore, "add", original)
        commit_count(owner, "later", 3)
        result = owner.materialize({"provided_credentials_ok": True}, "json")
        assert result["provided_credentials_ok"] is True and result["partial"] is True
        assert result["data_checkpoint_error"] == reason
        assert [row["collection"] for row in result["collections"]] == ["a"]
        assert list(result["documents"]) == []
        assert len(result["operation_results"]) == 1
        assert result["capabilities"]["can_read_documents"] is None
    finally:
        owner.close()


def test_cancelled_before_group_commit_does_not_invent_success():
    stopped = threading.Event()
    owner = checkpoint(stopped=stopped.is_set)
    try:
        commit_count(owner)
        owner.note("can_read_documents", True, operation("find_documents", "b"))
        owner.add("documents", {"database": "app", "collection": "b", "document": {"pending": 1}})
        stopped.set()
        owner.finish_operation()
        result = owner.materialize({}, "json")
        assert len(result["collections"]) == 1 and len(result["documents"]) == 0
        assert result["capabilities"]["can_read_documents"] is None
    finally:
        owner.close()


def test_positive_partial_cursor_prefix_and_later_unknown_are_separate():
    owner = checkpoint()
    try:
        owner.add("documents", {"database": "app", "collection": "a", "document": {"_id": 1}})
        owner.positive_prefix("can_read_documents")
        owner.note(
            "can_read_documents",
            None,
            operation("find_documents", ok=False, access_state="unknown", error="getMore reset FULL-END"),
        )
        owner.finish_operation()
        result = owner.materialize({}, "json")
        assert len(result["documents"]) == 1 and result["capabilities"]["can_read_documents"] is True
        assert result["capability_coverage"]["can_read_documents"] == {
            "state": "partial",
            "successes": 1,
            "failures": 1,
            "unverified": 1,
        }
        assert list(result["operation_results"])[0]["access_state"] == "unknown"
    finally:
        owner.close()


def test_exact_database_names_are_disk_owned_and_not_borrowed_from_selected_db():
    names = [" metadata-db ", "other"]
    owner = checkpoint(names=names)
    try:
        names.append("late-mutation")
        result = owner.materialize({"database": "selected-unlisted"}, "json")
        assert list(result["database_names"]) == [" metadata-db ", "other"]
        assert result["database_count"] == 2 and result["capabilities"]["can_list_databases"] is True
        assert result["capabilities"]["can_list_collections"] is None
    finally:
        owner.close()


def test_sealed_codec_view_outlives_capsule_and_original_disk_text():
    owner = checkpoint()
    source = DiskBackedText()
    text = "full-owned-value-" * 5000
    source.append_text(text)
    source.finish()
    owner.add("documents", {"database": "app", "collection": "a", "document": {"secret": source}})
    owner.note("can_read_documents", True, operation("find_documents"))
    owner.finish_operation()
    result = owner.materialize({}, "json")
    owner.close()
    owner.close()
    source.close()
    owner.add("documents", {"database": "wrong", "collection": "late", "document": {"bad": True}})
    decoded = json.loads("".join(iter_json_chunks(result)))
    assert len(decoded["documents"]) == 1
    assert (
        hashlib.sha256(decoded["documents"][0]["document"]["secret"].encode()).hexdigest()
        == hashlib.sha256(text.encode()).hexdigest()
    )


def test_cardinality_grows_on_disk_with_constant_snapshot_shape():
    owner = checkpoint()
    try:
        for index in range(1000):
            commit_count(owner, f"c{index}", index)
        result = owner.materialize({}, "json")
        assert len(result["collections"]) == 1000 and len(result["operation_results"]) == 1000
        assert len(owner._mark.counts) == len(completed_data.FAMILIES)
        assert len(owner._mark.outcomes) == 1
        assert [row["documents"] for row in islice_rows(result["collections"], 3)] == [0, 1, 2]
        assert next(reversed(result["collections"]))["documents"] == 999
    finally:
        owner.close()


def islice_rows(rows, count):
    from itertools import islice

    return islice(rows, count)


def test_cancelled_text_is_streamed_without_materializing_grouped_lists(tmp_path, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    owner = checkpoint()
    try:
        commit_count(owner, count=1)
        owner.note("can_read_documents", True, operation("find_documents"))
        owner.add("documents", {"database": "app", "collection": "a", "document": {"_id": "row-a"}})
        owner.finish_operation()
        result = owner.materialize({"host": "127.0.0.1", "port": 27017}, "txt")
        path = result["_stream_lines_file"]
        raw = Path(path).read_text()
        assert result["_mongodb_data_checkpoint_streamed"] is True
        assert "row-a" in raw and "app.a" in raw and "\x1b" not in raw
        assert actions._format_documents_detail_records(result, "txt") == []
        owner.close()
        assert Path(path).exists()
        del result, path
        gc.collect()
        assert not list(tmp_path.glob("redposture-mongo-frontier-*"))
    finally:
        owner.close()


@pytest.mark.parametrize("implicit_discover", [False, True])
def test_auth_only_and_bare_implicit_discover_do_not_open_checkpoint(monkeypatch, implicit_discover):
    peers, _calls, _options = _setup(monkeypatch, "find")
    original_open = actions._open_client

    def open_client(*args, **kwargs):
        client = original_open(*args, **kwargs)
        monkeypatch.setattr(client, "find_documents", lambda *_args, **_options: [])
        return client

    monkeypatch.setattr(actions, "_open_client", open_client)
    monkeypatch.setattr(actions, "_open_metadata_client", open_client)
    opened = []
    ctx = SimpleNamespace(
        args=SimpleNamespace(_discover_implicit_dump=implicit_discover),
        publish_completed_frontier=lambda _payload: True,
        cancelled=lambda: False,
        open_completed_data_checkpoint=lambda *args: opened.append(args),
    )
    result = run(
        credential_candidates=[{"username": "reader", "password": "correct", "default": False}],
        database="app",
        dump_documents=implicit_discover,
        audit_ctx=ctx,
    )
    assert result["provided_credentials_ok"] is True
    assert opened == [] and peers and all(peer.closes == 1 for peer in peers)


def runner_fixture(*, project=None):
    closed: list[object] = []
    calls: list[str] = []
    spec = runtime.ModuleAuditSpec(
        module="mongodb",
        label="MONGODB",
        default_port=27017,
        preserve_completed_frontier=True,
        materialize_completed_data_checkpoint=project or (lambda resource, record, fmt: record),
        close_completed_data_checkpoint=lambda resource: closed.append(resource),
        is_detected=lambda record: record.extra.get("is_mongodb") is True,
    )
    runner = runtime.AuditCommandRunner(args=SimpleNamespace(debug=False), spec=spec, emit_line=calls.append)
    payload = {
        "host": "127.0.0.1",
        "port": 27017,
        "module": "mongodb",
        "service": "mongodb",
        "is_mongodb": True,
        "status": "valid_credentials",
        "auth_db": "admin",
        "provided_username": "reader",
        "provided_password": "correct",
        "effective_username": "reader",
        "provided_credentials_ok": True,
    }
    record = AuditRecord.from_mapping(payload, module="mongodb", service="mongodb")
    key = runtime._credential_job_key()
    runner._active_credential_ledgers[key] = {
        "detect": record,
        "frontier": record,
        "generation": object(),
        "candidates": (),
        "current": None,
        "attempts": [],
        "debug_count": 0,
    }
    return runner, key, record, payload, closed


@pytest.mark.parametrize("changed", ["username", "password", "auth_db"])
def test_runtime_actor_isolation_rejects_before_factory(changed):
    runner, _key, _record, payload, closed = runner_fixture()
    if changed == "username":
        payload["provided_username"] = payload["effective_username"] = " reader "
    elif changed == "password":
        payload["provided_password"] = "different"
    else:
        payload["auth_db"] = "other"
    factories = []
    try:
        result = runner._completed_data_opener("127.0.0.1", 27017)(payload, lambda stop: factories.append(stop))
        assert result is None and factories == [] and closed == []
    finally:
        runner._close_all_lifecycle_states()


def test_runtime_replaced_generation_closes_rejected_resource_outside_lock():
    runner, key, _record, payload, closed = runner_fixture()
    resource = object()
    checked = []

    def factory(stop):
        checked.append(not runner._credential_ledger_lock._is_owned())
        runner._active_credential_ledgers[key]["generation"] = object()
        return resource

    try:
        assert runner._completed_data_opener("127.0.0.1", 27017)(payload, factory) is None
        assert checked == [True] and closed == [resource]
    finally:
        runner._close_all_lifecycle_states()


def test_runtime_owner_close_stops_old_generation_after_event_clear():
    runner, _key, _record, payload, closed = runner_fixture()
    predicates = []
    resource = object()

    def factory(stop):
        predicates.append(stop)
        return resource

    assert runner._completed_data_opener("127.0.0.1", 27017)(payload, factory) is resource
    assert predicates[0]() is False
    runner._close_all_lifecycle_states()
    runner._audit_cancelled.clear()
    assert predicates[0]() is True and closed == [resource]
    runner._close_all_lifecycle_states()
    assert closed == [resource]


def test_completed_handoff_cleanup_is_not_lost_if_finalize_never_runs():
    runner, key, record, payload, closed = runner_fixture()
    resource = object()
    assert runner._completed_data_opener("127.0.0.1", 27017)(payload, lambda stop: resource) is resource
    with runner._credential_ledger_lock:
        ledger = runner._active_credential_ledgers.pop(key)
        runner._completed_data_checkpoints[id(record)] = ledger.pop("data_checkpoint")
    runner._close_all_lifecycle_states()
    assert closed == [resource] and runner._completed_data_checkpoints == {}


def test_projector_failure_preserves_auth_and_emits_complete_debug_cause():
    reason = "local checkpoint projector failed " + "uncut-cause-" * 30 + "PROJECT-END"
    checked = []

    def project(resource, record, output_format):
        checked.append(not runner._credential_ledger_lock._is_owned())
        raise OSError(reason)

    runner, _key, _record, payload, closed = runner_fixture(project=project)
    resource = object()
    assert runner._completed_data_opener("127.0.0.1", 27017)(payload, lambda stop: resource) is resource
    rows = runner._cancelled_credential_records()
    debug: list[str] = []
    try:
        result = runner._resolve_completed_data_record(rows[0][0], "json", debug.append)
        assert result.extra["provided_credentials_ok"] is True and result.extra["partial"] is True
        assert result.extra["data_checkpoint_error"] == reason
        assert checked == [True] and closed == [resource]
        assert len(debug) == 1 and reason in debug[0] and "PROJECT-END" in debug[0]
    finally:
        runner._close_all_lifecycle_states()
