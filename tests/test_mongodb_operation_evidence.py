"""Prepared only: actual operation failures are not automatically ACL denials."""

from __future__ import annotations

import json
from typing import Any, cast

import pytest
from pymongo.errors import OperationFailure

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.mongodb import MongoAuditClient
from redposture_core.modules.mongodb import actions
from redposture_core.scheduler import NestedSchedulerCancelled

DETAIL = "controlled operation detail " + "unabridged-" * 24 + "END-OF-REASON"
FIELDS = {"indexes": "can_list_indexes", "find": "can_read_documents", "command": "can_run_command"}
OPERATIONS = {"indexes": "list_indexes", "find": "find_documents", "command": "run_command"}


def _fault(kind: str) -> Exception:
    if kind == "code13":
        return OperationFailure(DETAIL, 13)
    if kind == "timeout":
        return TimeoutError("timed out: " + DETAIL)
    if kind == "reset":
        return ConnectionResetError("connection reset: " + DETAIL)
    if kind == "code50":
        return OperationFailure("execution limit: " + DETAIL, 50)
    return OperationFailure("not authorized misleading text: " + DETAIL, 50)


def _options(operation: str | None) -> dict[str, Any]:
    return dict(
        database_names=["app"],
        selected_database="app",
        collection_targets=[],
        collection_targets_by_database={},
        show_databases=False,
        show_collections=False,
        show_indexes=operation == "indexes",
        dump_documents=operation == "find",
        dump_limit=5,
        query_filter=None,
        projection=None,
        nosql_command={"dbStats": 1} if operation == "command" else None,
    )


def _run(operation: str | None, fault: Exception | None):
    calls = []

    class Client:
        def list_collection_names(self, database):
            assert database == "app"
            calls.append("list_collections")
            return ["items"]

        def count_documents(self, database, collection):
            assert (database, collection) == ("app", "items")
            calls.append("count_documents")
            return 0

        def list_indexes(self, database, collection):
            assert (database, collection) == ("app", "items")
            calls.append("list_indexes")
            if fault:
                raise fault
            return []

        def find_documents(self, database, collection, **options):
            assert (database, collection) == ("app", "items")
            assert options == {"query": {}, "projection": None, "limit": 5}
            calls.append("find_documents")
            if fault:
                raise fault
            return []

        def run_command(self, database, command):
            assert database == "app" and command == {"dbStats": 1}
            calls.append("run_command")
            if fault:
                raise fault
            return {"ok": 1, "objects": 0}

    return actions._collect_mongodb_data(cast(Any, Client()), **_options(operation)), calls


def _public(result):
    record = {"host": "qa.invalid", "port": 27017, "is_mongodb": True, "status": "valid_credentials", **result}
    model = AuditRecord.from_mapping(record, module="mongodb", service="mongodb")
    encoded = actions._format_record(model.to_dict(), "json")
    assert "\x1b" not in encoded and "object at" not in encoded
    return json.loads(encoded)


@pytest.mark.parametrize("operation", ["indexes", "find", "command"])
@pytest.mark.parametrize("fault_kind", ["code13", "timeout", "reset", "code50", "code50_misleading"])
def test_operation_failure_distinguishes_actual_denial_from_unavailable(operation, fault_kind):
    result, calls = _run(operation, _fault(fault_kind))
    public = _public(result)
    field = FIELDS[operation]
    expected = False if fault_kind == "code13" else None
    assert public["capabilities"][field] is expected, public
    coverage = public["capability_coverage"][field]
    assert coverage["state"] == ("denied" if expected is False else "unknown")
    assert coverage["successes"] == 0
    assert coverage["failures"] == 1  # Existing counter means unsuccessful operations, including unknown.
    assert coverage.get("unverified", 0) == (0 if expected is False else 1)
    row = next(row for row in public["operation_results"] if row["operation"] == OPERATIONS[operation])
    assert row["ok"] is False
    assert row.get("access_state") == (None if expected is False else "unknown")
    expected_error = actions.normalize_mongodb_error(_fault(fault_kind))
    assert row["error"] == public["query_error"] == expected_error
    assert calls == ["list_collections", "count_documents", OPERATIONS[operation]]
    assert public["capabilities"]["can_count_documents"] is True
    assert public["capabilities"]["can_read_documents"] is (expected if operation == "find" else None)


@pytest.mark.parametrize("operation", ["indexes", "find", "command"])
def test_completed_empty_operation_is_positive_proof(operation):
    result, calls = _run(operation, None)
    public = _public(result)
    assert public["capabilities"][FIELDS[operation]] is True
    assert public["capability_coverage"][FIELDS[operation]]["state"] == "allowed"
    assert public["indexes"] == public["documents"] == []
    assert public["nosql_command_result"] == ({"ok": 1, "objects": 0} if operation == "command" else None)
    assert calls[-1] == OPERATIONS[operation]


def test_unrequested_operation_capabilities_stay_null_without_coverage():
    result, calls = _run(None, None)
    public = _public(result)
    assert calls == ["list_collections", "count_documents"]  # Selected DB metadata is still requested.
    assert all(public["capabilities"][field] is None for field in FIELDS.values())
    assert all(field not in public["capability_coverage"] for field in FIELDS.values())


@pytest.mark.parametrize("operation", ["indexes", "find", "command"])
def test_operation_cancellation_propagates_without_permission_verdict(operation):
    with pytest.raises(NestedSchedulerCancelled, match="END-OF-REASON"):
        _run(operation, NestedSchedulerCancelled(DETAIL))


@pytest.mark.parametrize("fault_kind", ["code13", "timeout", "reset", "code50"])
def test_sdk_cursor_completed_prefix_stays_readable_and_cleanup_runs(fault_kind):
    closed = []
    calls = []
    document = {"_id": "owned-first", "note": "полный completed prefix"}

    class Cursor:
        def limit(self, value):
            assert value == 5
            return self

        def __iter__(self):
            yield document
            raise _fault(fault_kind)

        def close(self):
            closed.append("cursor")

    class Collection:
        def estimated_document_count(self):
            calls.append("count")
            return 2

        def find(self, query, projection):
            assert query == {} and projection is None
            calls.append("find")
            return Cursor()

    class Database:
        def list_collection_names(self):
            return ["items"]

        def __getitem__(self, collection):
            assert collection == "items"
            return Collection()

    class Raw:
        def __getitem__(self, database):
            assert database == "app"
            return Database()

    result = actions._collect_mongodb_data(MongoAuditClient(Raw()), **_options("find"))
    public = _public(result)
    assert closed == ["cursor"] and calls == ["count", "find"]
    assert public["documents"] == [{"database": "app", "collection": "items", "document": document}]
    assert public["capabilities"]["can_read_documents"] is True
    coverage = public["capability_coverage"]["can_read_documents"]
    assert coverage["state"] == "partial" and public["partial"] is True
    assert coverage["successes"] == 1
    assert coverage["failures"] == 1
    assert coverage.get("unverified", 0) == (0 if fault_kind == "code13" else 1)
    assert public["capabilities"]["can_count_documents"] is True
