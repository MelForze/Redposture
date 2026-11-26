"""Metadata reporting keeps failures distinct from permission denials."""

import asyncio
from typing import Any, cast

import pytest

from redposture_core.modules.mongodb import actions, async_detect


class CodedError(RuntimeError):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


@pytest.mark.parametrize(
    ("faults", "field", "value", "state", "unknowns", "partial"),
    [
        ({"catalog": TimeoutError("timed out")}, "can_list_collections", None, "unknown", 1, False),
        ({"catalog": RuntimeError("not authorized")}, "can_list_collections", False, "denied", 0, False),
        ({"catalog": CodedError(13, "request rejected")}, "can_list_collections", False, "denied", 0, False),
        ({"catalog": CodedError(50, "timed out")}, "can_list_collections", None, "unknown", 1, False),
        (
            {"a": TimeoutError("timed out"), "b": TimeoutError("timed out")},
            "can_count_documents",
            None,
            "unknown",
            2,
            True,
        ),
        ({"b": TimeoutError("timed out")}, "can_count_documents", True, "partial", 1, True),
        (
            {"a": RuntimeError("not authorized"), "b": TimeoutError("timed out")},
            "can_count_documents",
            None,
            "unknown",
            1,
            True,
        ),
        (
            {"a": RuntimeError("not authorized"), "b": RuntimeError("not authorized")},
            "can_count_documents",
            False,
            "denied",
            0,
            True,
        ),
    ],
)
def test_metadata_failure_preserves_scope_state_and_sync_native_parity(faults, field, value, state, unknowns, partial):
    calls = []

    class Sync:
        def list_collection_names(self, database):
            calls.append(("list", database))
            if "catalog" in faults:
                raise faults["catalog"]
            return ["a", "b"]

        def count_documents(self, database, collection):
            calls.append(("count", database, collection))
            if collection in faults:
                raise faults[collection]
            return 0

    class Native:
        async def list_collection_names(self, database):
            return Sync().list_collection_names(database)

        async def count_documents(self, database, collection):
            return Sync().count_documents(database, collection)

    sync = actions._collect_mongodb_data(
        cast(Any, Sync()),
        database_names=["example"],
        selected_database="example",
        collection_targets=[],
        collection_targets_by_database={},
        show_databases=False,
        show_collections=False,
        show_indexes=False,
        dump_documents=False,
        dump_limit=None,
        query_filter=None,
        projection=None,
    )
    sync_calls = calls[:]
    calls.clear()
    native = asyncio.run(async_detect._anonymous_data(Native(), ["example"], "example"))
    assert native == sync and calls == sync_calls
    assert sync["database_count"] == 1 and sync["capabilities"]["can_list_databases"] is True
    assert sync["capabilities"]["can_read_documents"] is None
    assert "can_read_documents" not in sync["capability_coverage"]
    assert sync["capabilities"][field] is value
    assert sync["capability_coverage"][field]["state"] == state
    assert sync["capability_coverage"][field].get("unverified", 0) == unknowns
    assert sync["partial"] is partial
    uncertain = [row for row in sync["operation_results"] if row.get("access_state") == "unknown"]
    assert len(uncertain) == unknowns
    assert all(row["ok"] is False and row["error"] == "connection timeout" for row in uncertain)
    assert "connection timeout" in sync["query_error"] if unknowns else "authorization denied" in sync["query_error"]
