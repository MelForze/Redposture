"""Remaining PostgreSQL metadata must preserve exact names and uncertainty."""

from __future__ import annotations

import json
from typing import Any

import pytest

from redposture_core.modules.postgres import actions as pg


def test_column_metadata_keeps_significant_identifier_whitespace(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pg, "_pg_query_rows", lambda *_args: ([[" spaced column "], ["ID"]], None))
    table, columns, error = pg._pg_query_table_columns(object(), "public.orders")
    assert (table, columns, error) == ("public.orders", [" spaced column ", "ID"], None)
    assert pg._pg_query_table_columns(object(), "public.orders", only_columns=[" spaced column "])[1] == [
        " spaced column "
    ]


@pytest.mark.parametrize("damaged", [[None], [], ["extra", "cell"], [7], [True], [""], {"name": "pretend"}])
def test_malformed_column_metadata_cannot_certify_empty_or_complete_catalogue(
    monkeypatch: pytest.MonkeyPatch, damaged: Any
) -> None:
    monkeypatch.setattr(pg, "_pg_query_rows", lambda *_args: ([damaged], None))
    _table, columns, error = pg._pg_query_table_columns(object(), "public.orders")
    assert columns is None and error and "column" in error
    monkeypatch.setattr(pg, "_pg_query_rows", lambda *_args: ([["safe"], damaged], None))
    _table, columns, error = pg._pg_query_table_columns(object(), "public.orders")
    assert columns == ["safe"] and error and "column" in error


def test_interrupted_column_metadata_keeps_completed_prefix_and_full_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    reason = "controlled metadata reset: " + "complete-detail-" * 40
    monkeypatch.setattr(pg, "_pg_query_rows", lambda *_args: ([["safe"]], reason))
    assert pg._pg_query_table_columns(object(), "public.orders") == ("public.orders", ["safe"], reason)
    table, columns, error = pg._pg_query_table_columns(object(), "public.orders", only_columns=["missing"])
    assert table == "public.orders" and columns is None and error and reason in error
    assert "no matching columns" in error


def test_repeated_column_metadata_is_deduplicated_but_remains_incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pg, "_pg_query_rows", lambda *_args: ([["safe"], ["safe"]], None))
    _table, columns, error = pg._pg_query_table_columns(object(), "public.orders")
    assert columns == ["safe"] and error and "repeated" in error


_ACL_MARKERS = {
    "sequence": "FROM pg_class c",
    "column": "FROM pg_attribute a",
    "function": "FROM pg_proc p",
    "default": "FROM pg_default_acl d",
}


def _acl_query(monkeypatch: pytest.MonkeyPatch, kind: str, rows: list[Any], error: str | None = None) -> None:
    def query(_sock: Any, sql: str) -> tuple[list[Any], str | None]:
        return (rows, error) if _ACL_MARKERS[kind] in sql else ([], None)

    monkeypatch.setattr(pg, "_pg_query_rows", query)


@pytest.mark.parametrize("kind", list(_ACL_MARKERS))
@pytest.mark.parametrize(
    "damaged", [[None, "SELECT"], ["object", None], ["short"], ["object", "SELECT", "extra"], [7, "SELECT"]]
)
def test_malformed_acl_row_is_not_a_complete_empty_inventory(
    monkeypatch: pytest.MonkeyPatch, kind: str, damaged: Any
) -> None:
    _acl_query(monkeypatch, kind, [damaged])
    inventory = pg._pg_collect_acl_inventory(object())
    assert inventory["count"] == 0 and inventory["records"] == []
    assert inventory["partial"] is True and kind in inventory["errors"]
    assert pg._pg_effective_read_status(False, inventory) is None


@pytest.mark.parametrize("kind", list(_ACL_MARKERS))
def test_interrupted_acl_keeps_prefix_and_full_reason(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    reason = "controlled ACL reset: " + "full-detail-" * 40
    privilege = {"sequence": "USAGE,SELECT", "column": "SELECT", "function": "EXECUTE", "default": "SELECT to reader"}[
        kind
    ]
    _acl_query(monkeypatch, kind, [[" exact object ", privilege]], reason)
    inventory = pg._pg_collect_acl_inventory(object())
    assert inventory["count"] == 1 and inventory["partial"] is True
    assert inventory["records"] == [{"object_type": kind, "object": " exact object ", "privileges": privilege}]
    assert inventory["errors"][kind] == reason
    assert pg._pg_effective_read_status(False, inventory) is (True if kind == "column" else None)


def test_column_acl_without_effective_privileges_is_a_valid_negative_row(monkeypatch: pytest.MonkeyPatch) -> None:
    # attacl can exist for another role, while the current role has no rights.
    _acl_query(monkeypatch, "column", [["app.orders.private", ""]])
    inventory = pg._pg_collect_acl_inventory(object())
    assert inventory == {
        "count": 0,
        "records": [],
        "partial": False,
        "errors": {},
        "truncated": [],
        "limit_per_class": pg._PG_ACL_ITEMS,
    }
    assert pg._pg_effective_read_status(False, inventory) is False


@pytest.mark.parametrize("kind", ["sequence", "function", "default"])
def test_non_column_acl_requires_nonempty_privilege_proof(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    _acl_query(monkeypatch, kind, [["app.object", ""]])
    inventory = pg._pg_collect_acl_inventory(object())
    assert inventory["partial"] is True and kind in inventory["errors"]


@pytest.mark.parametrize(
    "value,observed,assessment", [(None, None, "unknown"), (0, False, "not_observed"), (2, True, "review_required")]
)
def test_inventory_only_privesc_observation_preserves_unknown(
    monkeypatch: pytest.MonkeyPatch, value: int | None, observed: bool | None, assessment: str
) -> None:
    reason = "controlled inventory unavailable: " + "complete-cause-" * 40
    monkeypatch.setattr(pg, "_pg_privesc_role_flag", lambda *_args: (False, None))
    monkeypatch.setattr(pg, "_pg_privesc_role_membership", lambda *_args: (False, None))
    monkeypatch.setattr(pg, "_pg_privesc_function_executable", lambda *_args: (False, None))
    monkeypatch.setattr(pg, "_pg_query_rows", lambda *_args: ([["public.safe_definer"]], None))
    monkeypatch.setattr(pg, "_pg_query_scalar_int", lambda *_args: (value, reason if value is None else None))

    def boolean(_sock: Any, sql: str) -> tuple[bool | None, str | None]:
        if "has_database_privilege" in sql:
            return (None if value is None else bool(value)), reason if value is None else None
        return False, None

    monkeypatch.setattr(pg, "_pg_query_scalar_bool", boolean)
    checks, _summary = pg._pg_collect_privesc_checks(object(), False)
    for check in checks:
        if check["id"] not in {"security_definer_accessible", "database_create_privilege"}:
            continue
        assert check["vulnerable"] is (None if value is None else False)
        assert check["observed"] is observed and check["assessment"] == assessment
        assert check["error"] == (reason if value is None else None)
    encoded = pg._format_privesc_detail_records(
        {"host": "qa.invalid", "port": 5432, "privesc_check": True, "privesc_checks": checks}, "json"
    )
    payload = json.loads(encoded[0])
    assert "\x1b" not in encoded[0] and "object at" not in encoded[0]
    assert {item["id"] for item in payload["checks"]} >= {"security_definer_accessible", "database_create_privilege"}
