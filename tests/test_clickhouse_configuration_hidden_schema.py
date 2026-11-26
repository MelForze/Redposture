"""Metadata visibility may differ from permission to project configuration."""

from __future__ import annotations

from typing import Any

import pytest

from tests.test_clickhouse_configuration_sources import URI, _ReturnedCatalog, _run


@pytest.mark.parametrize(
    "probe,error,expected",
    [
        ([["String", "String", "String", "String"]], None, True),
        ([], None, False),
        ([["String", "String", "String"]], None, False),
        ([["String", "String", "String", None]], None, False),
        ([[True, "String", "String", "String"]], None, False),
        ([["UInt64", "String", "String", "String"]], None, False),
        ([["String"] * 4, ["String"] * 4], None, False),
        (None, "Code: 497. DB::Exception: ACCESS_DENIED", False),
    ],
)
def test_hidden_column_catalog_requires_exact_type_probe_before_config_projection(
    probe: Any, error: str | None, expected: bool
) -> None:
    class Query(_ReturnedCatalog):
        def __call__(self, sql: str) -> Any:
            if sql.startswith("SELECT toTypeName("):
                self.calls.append(sql)
                assert (
                    sql
                    == "SELECT toTypeName(database),toTypeName(name),toTypeName(create_table_query),toTypeName(engine_full) FROM system.tables WHERE database='app' AND name='kept' LIMIT 1"
                )
                return probe, error
            if sql.startswith("SELECT name,type FROM system.columns"):
                self.calls.append(sql)
                return [], None
            rows, problem = super().__call__(sql)
            if "FROM system.columns" in sql:
                rows = [row for row in rows if row[0] != "system"]
            return rows, problem

    query = Query()
    report = _run(query)
    assert any(finding["value"] == URI for finding in report["findings"]) is expected
    assert sum(sql.startswith("SELECT toTypeName(") for sql in query.calls) == 1
    projected = [sql for sql in query.calls if sql.startswith("SELECT database,name,create_table_query,engine_full")]
    assert len(projected) == int(expected)
    source = next(row for row in report["sources"] if row["id"] == "clickhouse.table_configuration")
    assert source["requested"] == source["read"] == int(expected)
    assert source["complete"] is expected
    if not expected:
        assert report["status"] == "partial"
