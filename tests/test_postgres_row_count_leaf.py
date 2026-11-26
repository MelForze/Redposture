"""Four-case selected COUNT projection supplement; no new SQL policy."""

from __future__ import annotations

import json

import pytest

from redposture_core.modules.postgres import actions


@pytest.mark.parametrize(
    "raw,error", [("0", None), ("2", None), (None, "permission denied"), (None, "connection timeout - full-tail")]
)
def test_selected_count_leaf_keeps_zero_positive_or_unknown_with_exact_scope(monkeypatch, raw, error):
    calls = []

    def query(_sock, sql):
        calls.append(sql)
        return ([[raw]] if raw is not None else []), error

    monkeypatch.setattr(actions, "_pg_query_rows", query)
    tables, columns, counts, dumps, readable, aggregate_error = actions._pg_collect_database_artifacts(
        object(),
        database_name="selected db",
        include_database_prefix=True,
        show_tables=False,
        show_row_counts=True,
        show_columns=False,
        table_targets=["public.known"],
        table_columns=[],
        dump_table_rows=False,
        dump_row_limit=None,
    )
    assert tables is None and columns == [] and dumps == [] and readable is None
    assert aggregate_error is None  # Per-table failure belongs to that selected table record.
    assert counts == [
        {
            "database": "selected db",
            "table": '"selected db".public.known',
            "row_count": int(raw) if raw is not None else None,
            "error": error,
        }
    ]
    assert calls == ['SELECT COUNT(*) FROM "public"."known"']
    record = {"host": "qa.invalid", "port": 5432, "show_row_counts": True, "table_row_counts": counts}
    encoded = actions._format_table_row_count_detail_records(record, "json")
    assert len(encoded) == 1
    assert json.loads(encoded[0])["row_count"] == (int(raw) if raw is not None else None)
    text = "\n".join(actions._format_table_row_count_detail_records(record, "txt"))
    assert "\x1b" not in text + "".join(encoded)
    assert error in text if error else f"rows:{int(raw)}" in text
