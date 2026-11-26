"""Server ACL evidence is separate from local I/O and ambiguous error prose."""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_clickhouse_configuration_sources import _ReturnedCatalog, _run


@pytest.mark.parametrize(
    "failure,denied",
    [
        (PermissionError(13, "Permission denied", "/owned/qa/spool"), False),
        (OSError(1, "Operation not permitted"), False),
        (RuntimeError("Code: 497. DB::Exception: Not enough privileges (ACCESS_DENIED)"), False),
        ("[Errno 13] Permission denied reading local spool", False),
        ("permission denied", False),
        ("local inspection of required grant metadata failed", False),
        ("Code: 210. DB::Exception: Socket failure reading privilege metadata", False),
        ("Code: 4970. DB::Exception: privilege metadata unavailable", False),
        (None, False),
        ("Code: 497. DB::Exception: ACCESS_DENIED", True),
        ("Code: 497. DB::Exception: Not enough privileges (ACCESS_DENIED)", True),
        ("Received ClickHouse exception, code: 497, server response: ACCESS_DENIED", True),
    ],
)
def test_configuration_access_error_requires_server_acl_evidence(failure: Any, denied: bool) -> None:
    class Query(_ReturnedCatalog):
        def __call__(self, sql: str) -> Any:
            if "FROM system.tables" in sql and "create_table_query" in sql:
                self.calls.append(sql)
                if isinstance(failure, BaseException):
                    raise failure
                return None, failure
            return super().__call__(sql)

    query = Query()
    report = _run(query)
    source = next(row for row in report["sources"] if row["id"] == "clickhouse.table_configuration")
    assert source["requested"] == 1 and source["read"] == 0
    assert source["complete"] is False and source["unsupported"] is False
    assert source["denied"] == int(denied)
    assert report["status"] == "partial"
    assert report["findings"] == []
    assert sum("create_table_query" in sql and "FROM system.tables" in sql for sql in query.calls) == 1
