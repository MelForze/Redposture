"""Exact extra configuration responses for existing content-only fake catalogues.

Only the new finite SELECT shapes are handled. Ordinary query branches, source
faults, row geometry and memory assertions remain in their original fixtures.
"""

from __future__ import annotations

import ast
import re
from typing import Any


def returned_configuration_response(sql: str) -> tuple[Any, None] | None:
    if sql == "SELECT name,type FROM system.columns WHERE database='system' AND table='tables' ORDER BY position":
        return [[name, "String"] for name in ("database", "name", "create_table_query", "engine_full")], None
    if sql == "SELECT database,name FROM system.dictionaries ORDER BY database,name":
        return [], None
    prefix = "SELECT database,name,create_table_query,engine_full FROM system.tables WHERE (database,name) IN ("
    suffix = ") ORDER BY database,name"
    if sql.startswith(prefix) and sql.endswith(suffix):
        predicate = sql[len(prefix) : -len(suffix)]
        pairs = re.findall(r"\(('(?:\\.|[^'\\])*'),('(?:\\.|[^'\\])*')\)", predicate)
        assert 0 < len(pairs) <= 256
        assert ",".join("(" + left + "," + right + ")" for left, right in pairs) == predicate
        return ([ast.literal_eval(database), ast.literal_eval(name), "", ""] for database, name in pairs), None
    return None


def empty_configuration_response(sql: str) -> tuple[Any, None]:
    response = returned_configuration_response(sql)
    assert response is not None, "unexpected SQL in configuration-only fixture: " + sql
    return response
