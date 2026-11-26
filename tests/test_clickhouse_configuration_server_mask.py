"""ClickHouse's returned metadata mask is not the original secret."""

from __future__ import annotations

from typing import Any

import pytest

from redposture_core.data_discovery import _scan_portioned_value
from redposture_core.discovery_values import DiskBackedText
from tests.test_clickhouse_configuration_sources import _ReturnedCatalog, _run

MASKED = "CREATE DICTIONARY app.kept(id UInt64) PRIMARY KEY id SOURCE(CLICKHOUSE(PASSWORD '[HIDDEN]'))"


@pytest.mark.parametrize("field", ["create_table_query", "engine_full", "dictionary_source"])
@pytest.mark.parametrize("disk", [False, True])
def test_configuration_server_mask_is_partial_visibility_without_false_finding(field: str, disk: bool) -> None:
    value: Any = MASKED
    if disk:
        value = DiskBackedText()
        value.append_text(MASKED)
        value.finish()

    class Query(_ReturnedCatalog):
        def __call__(self, sql: str) -> Any:
            if "FROM system.tables" in sql and "create_table_query" in sql:
                self.calls.append(sql)
                return [
                    [
                        "app",
                        "kept",
                        value if field == "create_table_query" else "",
                        value if field == "engine_full" else "",
                    ]
                ], None
            if "FROM system.dictionaries" in sql and "source" in sql:
                self.calls.append(sql)
                return [["app", "qa-dictionary", value]], None
            return super().__call__(sql)

    try:
        report = _run(Query(dictionary=field == "dictionary_source"))
        assert not report["findings"], "a vendor-rendered mask is not a recovered password"
        source_id = (
            "clickhouse.dictionary_sources" if field == "dictionary_source" else "clickhouse.table_configuration"
        )
        source = next(row for row in report["sources"] if row["id"] == source_id)
        assert source["requested"] == source["read"] == 1 and source["complete"] is True
        assert report["status"] == "partial"
        assert any("server_redacted" in reason for reason in report["configuration_diagnostics"])
    finally:
        if disk:
            value.close()


def test_mask_rule_does_not_change_ordinary_literal_scanning() -> None:
    matches, _used, complete = _scan_portioned_value('password="[HIDDEN]"', "$", 65536)
    assert complete
    assert any(match.value == "[HIDDEN]" for match in matches)
