"""Completed counting and requested document retrieval are separate evidence."""

from __future__ import annotations

import asyncio
from typing import Any, cast

import pytest
from pymongo.errors import OperationFailure

from redposture_core.clients.async_mongodb_detect import AsyncMongoDetectClient
from redposture_core.clients.mongodb import MongoAuditClient
from redposture_core.modules.mongodb import actions, async_detect


def _options(**extra: Any) -> dict[str, Any]:
    return {
        "database_names": ["app"],
        "selected_database": "app",
        "collection_targets": ["items"],
        "collection_targets_by_database": {"app": ["items"]},
        "show_databases": False,
        "show_collections": True,
        "show_indexes": False,
        "dump_documents": False,
        "dump_limit": None,
        "query_filter": None,
        "projection": None,
        **extra,
    }


@pytest.mark.parametrize("count_mode", ["estimated", "exact_fallback"])
@pytest.mark.parametrize("read_mode", ["not_requested", "denied", "success", "empty_success"])
def test_successful_count_is_not_a_completed_document_read(count_mode, read_mode):
    calls = []
    closed = []
    documents = [{"_id": 1, "name": "first"}, {"_id": 2, "name": "second"}]

    class Cursor:
        def limit(self, _value):
            return self

        def __iter__(self):
            return iter([] if read_mode == "empty_success" else documents)

        def close(self):
            closed.append("cursor")

    class Collection:
        def estimated_document_count(self):
            calls.append("estimated_document_count")
            if count_mode == "exact_fallback":
                raise OperationFailure("estimated count unsupported", code=59)
            return 2

        def count_documents(self, query):
            calls.append("count_documents")
            assert query == {}
            return 2

        def find(self, query, projection):
            calls.append("find")
            assert query == {} and projection is None
            if read_mode == "denied":
                # Controlled later denial, e.g. ACL revoked after a successful
                # count. This does not pretend count uses MongoDB collStats.
                raise OperationFailure("find forbidden for selected actor", code=13)
            return Cursor()

    class Database:
        def __getitem__(self, collection):
            assert collection == "items"
            return Collection()

    class Raw:
        def __getitem__(self, database):
            assert database == "app"
            return Database()

    result = actions._collect_mongodb_data(
        MongoAuditClient(Raw()), **_options(dump_documents=read_mode != "not_requested")
    )
    expected_read = None if read_mode == "not_requested" else read_mode != "denied"
    # This is the primary behavioral regression; assert it before the new
    # separate count capability so a missing field does not hide the old mixup.
    assert result["capabilities"]["can_read_documents"] is expected_read
    assert result["capabilities"].get("can_count_documents") is True
    assert result["collections"] == [{"database": "app", "collection": "items", "documents": 2}]
    assert result["capability_coverage"]["can_count_documents"]["state"] == "allowed"
    if read_mode == "not_requested":
        assert "can_read_documents" not in result["capability_coverage"]
    else:
        assert result["capability_coverage"]["can_read_documents"]["state"] == (
            "denied" if read_mode == "denied" else "allowed"
        )
    assert result["documents"] == (
        [{"database": "app", "collection": "items", "document": doc} for doc in documents]
        if read_mode == "success"
        else []
    )
    count_calls = ["estimated_document_count"] + (["count_documents"] if count_mode == "exact_fallback" else [])
    assert calls == count_calls + ([] if read_mode == "not_requested" else ["find"])
    assert closed == (["cursor"] if read_mode in {"success", "empty_success"} else [])
    assert [row["operation"] for row in result["operation_results"]] == ["count_documents"] + (
        [] if read_mode == "not_requested" else ["find_documents"]
    )
    assert result["operation_results"][0]["ok"] is True
    if read_mode == "denied":
        assert result["operation_results"][1]["ok"] is False
        assert result["query_error"] == "authorization denied" and result["partial"] is True


def test_denied_count_does_not_claim_an_unrequested_read_was_denied():
    calls = []

    class Client:
        def count_documents(self, database, collection):
            assert (database, collection) == ("app", "items")
            calls.append("count_documents")
            raise OperationFailure("count forbidden", code=13)

    result = actions._collect_mongodb_data(cast(Any, Client()), **_options())
    assert result["capabilities"]["can_read_documents"] is None
    assert result["capabilities"].get("can_count_documents") is False
    assert result["collections"] == [{"database": "app", "collection": "items", "documents": None}]
    assert result["capability_coverage"]["can_count_documents"]["state"] == "denied"
    assert "can_read_documents" not in result["capability_coverage"]
    assert calls == ["count_documents"]


def test_sync_native_metadata_counting_keeps_document_read_unrequested():
    calls = []

    class Collection:
        def estimated_document_count(self):
            calls.append("estimated_document_count")
            return 0

    class Database:
        def list_collection_names(self):
            calls.append("list_collection_names")
            return ["items"]

        def __getitem__(self, collection):
            assert collection == "items"
            return Collection()

    class Raw:
        def __getitem__(self, database):
            assert database == "app"
            return Database()

    class AsyncCollection:
        async def estimated_document_count(self):
            return Collection().estimated_document_count()

    class AsyncDatabase:
        async def list_collection_names(self):
            return Database().list_collection_names()

        def __getitem__(self, collection):
            assert collection == "items"
            return AsyncCollection()

    class AsyncRaw:
        def __getitem__(self, database):
            assert database == "app"
            return AsyncDatabase()

    sync = actions._collect_mongodb_data(
        MongoAuditClient(Raw()),
        **_options(collection_targets=[], collection_targets_by_database={}, show_collections=False),
    )
    sync_calls = calls[:]
    calls.clear()
    native = asyncio.run(async_detect._anonymous_data(AsyncMongoDetectClient(AsyncRaw()), ["app"], "app"))
    assert sync == native
    assert sync["capabilities"]["can_read_documents"] is None
    assert sync["capabilities"].get("can_count_documents") is True
    assert sync["capability_coverage"]["can_count_documents"]["state"] == "allowed"
    assert "can_read_documents" not in sync["capability_coverage"]
    assert calls == sync_calls == ["list_collection_names", "estimated_document_count"]
