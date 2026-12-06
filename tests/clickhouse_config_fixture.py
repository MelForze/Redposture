"""Configuration metadata returned by the synthetic app.events catalogue."""

from __future__ import annotations


def app_events_configuration(query: str) -> tuple[list[list[str]], str | None]:
    if query == "SELECT name,type FROM system.columns WHERE database='system' AND table='tables' ORDER BY position":
        return [[field, "String"] for field in ("database", "name", "create_table_query", "engine_full")], None
    if query.startswith("SELECT database,name,create_table_query,engine_full FROM system.tables "):
        assert "('app','events')" in query
        return [["app", "events", "", ""]], None
    assert query == "SELECT database,name FROM system.dictionaries ORDER BY database,name", query
    return [], None
