"""Typed ClickHouse metadata must not invent grants, zeros or complete lists."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import Mock

import pytest

from redposture_core.modules.clickhouse import actions as ch


def _session(protocol: str = "native", client: Any = None) -> ch._ChSession:
    return ch._ChSession(protocol, client or Mock(), "reader", "correct", "app")


@pytest.mark.parametrize("rows", [[[True]], [[False]], [[-1]], [[1.5]], [["2"]], [[1, 2]], [[1], [2]], {"count": 1}])
def test_database_count_requires_one_nonnegative_sdk_integer(monkeypatch: pytest.MonkeyPatch, rows: Any) -> None:
    monkeypatch.setattr(ch, "_query_rows", lambda *_args: (rows, None))
    count, error = ch._query_database_count(_session())
    assert count is None and error


@pytest.mark.parametrize("count", [0, 3, 2**63 + 1])
def test_complete_database_integer_count_is_preserved(monkeypatch: pytest.MonkeyPatch, count: int) -> None:
    monkeypatch.setattr(ch, "_query_rows", lambda *_args: ([[count]], None))
    assert ch._query_database_count(_session()) == (count, None)


@pytest.mark.parametrize(
    "rows", [None, [], [[]], [[None]], [[2]], [[-1]], [["0"]], [["False"]], [[True]], [[False]], [[1, 0]], [[1], [0]]]
)
def test_malformed_check_grant_is_unknown_without_fallback_or_fabricated_allow(
    monkeypatch: pytest.MonkeyPatch, rows: Any
) -> None:
    query = Mock(return_value=(rows, None))
    monkeypatch.setattr(ch, "_query_rows", query)
    session = _session()
    readable, error = ch._check_table_read_access(session, "app", "orders")
    assert readable is None and error
    query.assert_called_once()
    assert session.check_grant_supported is not False


@pytest.mark.parametrize("value,readable", [(0, False), (1, True)])
def test_complete_check_grant_uint8_model_keeps_both_verdicts(
    monkeypatch: pytest.MonkeyPatch, value: int, readable: bool
) -> None:
    monkeypatch.setattr(ch, "_query_rows", lambda *_args: ([[value]], None))
    assert ch._check_table_read_access(_session(), "app", "orders") == (readable, None)


def _catalogue(kind: str, session: ch._ChSession) -> tuple[list[str] | None, str | None]:
    if kind == "database":
        return ch._query_database_names(session)
    if kind == "table":
        return ch._query_visible_tables(session)
    return ch._query_table_columns(session, "app", "orders")


@pytest.mark.parametrize("kind", ["database", "table", "column"])
@pytest.mark.parametrize("damage", ["missing", "empty-row", "null", "number", "extra-cell"])
def test_typed_catalogue_damage_never_certifies_empty_or_complete(
    monkeypatch: pytest.MonkeyPatch, kind: str, damage: str
) -> None:
    valid = ["app", "orders"] if kind == "table" else [" exact name "]
    damaged = {
        "missing": None,
        "empty-row": [],
        "null": ["app", None] if kind == "table" else [None],
        "number": ["app", 7] if kind == "table" else [7],
        "extra-cell": [*valid, "unexpected"],
    }[damage]
    monkeypatch.setattr(ch, "_query_rows", lambda *_args: (None if damage == "missing" else [damaged], None))
    names, error = _catalogue(kind, _session())
    assert names is None and error
    monkeypatch.setattr(ch, "_query_rows", lambda *_args: ([valid, damaged], None))
    names, error = _catalogue(kind, _session())
    assert names == (["app.orders"] if kind == "table" else [" exact name "]) and error


@pytest.mark.parametrize("kind", ["database", "table", "column"])
def test_interrupted_catalogue_keeps_exact_completed_prefix_and_full_error(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    reason = "controlled metadata interrupted: " + "complete-cause-" * 40
    valid = ["app", "orders"] if kind == "table" else [" exact name "]
    monkeypatch.setattr(ch, "_query_rows", lambda *_args: ([valid], reason))
    assert _catalogue(kind, _session()) == (["app.orders"] if kind == "table" else [" exact name "], reason)


@pytest.mark.parametrize("kind", ["database", "table", "column"])
def test_complete_empty_catalogue_is_distinct_from_unavailable(monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    monkeypatch.setattr(ch, "_query_rows", lambda *_args: ([], None))
    assert _catalogue(kind, _session()) == ([], None)


@pytest.mark.parametrize("rows", [[[]], [[None]], [[7]], [["GRANT", "SELECT", None]]])
def test_malformed_show_grants_cannot_prove_absent_rights(monkeypatch: pytest.MonkeyPatch, rows: Any) -> None:
    monkeypatch.setattr(ch, "_query_rows", lambda *_args: (rows, None))
    grants, error = ch._query_show_grants(_session())
    assert grants is None and error


def test_incomplete_grants_keep_direct_positive_but_not_an_unproven_denial(monkeypatch: pytest.MonkeyPatch) -> None:
    reason = "controlled grants interrupted: " + "complete-detail-" * 40
    monkeypatch.setattr(ch, "_query_database_names", lambda *_args: (["app"], None))
    monkeypatch.setattr(ch, "_query_show_grants", lambda *_args: (["GRANT SELECT ON app.orders TO reader"], reason))
    monkeypatch.setattr(ch, "_query_rows", lambda *_args: ([["metadata"]], None))
    read, _execute, admin, _count, _names, error = ch._collect_capabilities(_session(), probe_execute=False)
    assert read is True and admin is None and error and reason in error


def test_partial_database_names_do_not_become_an_exact_capability_count(monkeypatch: pytest.MonkeyPatch) -> None:
    reason = "controlled database list interrupted"
    monkeypatch.setattr(ch, "_query_database_names", lambda *_args: (["app"], reason))
    monkeypatch.setattr(ch, "_query_show_grants", lambda *_args: (["GRANT USAGE ON *.* TO reader"], None))
    monkeypatch.setattr(ch, "_query_rows", lambda *_args: ([], None))
    _read, _execute, _admin, count, names, error = ch._collect_capabilities(_session(), probe_execute=False)
    assert count is None and names == ["app"] and error and reason in error


def test_partial_visible_tables_keep_checked_positive_sibling(monkeypatch: pytest.MonkeyPatch) -> None:
    reason = "controlled table catalogue interrupted"
    monkeypatch.setattr(ch, "_query_visible_tables", lambda *_args: (["app.orders"], reason))
    checked = Mock(return_value=(True, None))
    monkeypatch.setattr(ch, "_check_table_read_access", checked)
    tables, access, truncated, errors = ch._query_readable_tables(_session(), detailed=True)
    assert tables == ["app.orders"] and access == [{"table": "app.orders", "readable": True}]
    assert truncated is False and reason in errors
    checked.assert_called_once()


def test_missing_http_result_matrix_is_unavailable_not_empty_catalogue() -> None:
    client = SimpleNamespace(query=lambda _sql: SimpleNamespace(result_rows=None))
    names, error = ch._query_database_names(_session("http", client))
    assert names is None and error


def test_documented_http_matrix_sequence_is_not_discarded() -> None:
    # QueryResult's public Matrix contract is Sequence[Sequence[Any]].
    client = SimpleNamespace(query=lambda _sql: SimpleNamespace(result_rows=(("app",),)))
    assert ch._query_database_names(_session("http", client)) == (["app"], None)


def test_native_scalar_row_is_not_fabricated_into_a_valid_completed_row() -> None:
    client = SimpleNamespace(execute=lambda _sql: [(1, "a"), 2])
    assert ch._query_rows(_session("native", client), "SELECT 1") == ([[1, "a"]], "invalid query result row")


def test_incomplete_database_presentation_does_not_recreate_an_exact_count() -> None:
    record = {"database_count": None, "database_names": ["app"], "action_statuses": {"databases": "partial"}}
    suffix = ch._caps_suffix(record)
    assert "(DBs:1)" not in suffix and ("DBs:unknown" in suffix or "DBs:1+" in suffix)


@pytest.mark.parametrize("table_read,table_error", [(False, None), ("unknown", "controlled table probe timeout")])
def test_whole_table_probe_does_not_erase_known_selected_column_grant(
    monkeypatch: pytest.MonkeyPatch, table_read: bool | str, table_error: str | None
) -> None:
    # read_capability includes GRANT SELECT(id); full-table CHECK GRANT SELECT
    # can correctly deny SELECT * while that narrower user-data read remains.
    monkeypatch.setattr(ch, "_collect_capabilities", Mock(return_value=(True, None, False, 1, None, None)))
    monkeypatch.setattr(
        ch,
        "_query_readable_tables",
        Mock(
            return_value=(
                [],
                [{"table": "app.orders", "readable": table_read}],
                False,
                [table_error] if table_error else [],
            )
        ),
    )
    result = ch._run_clickhouse_actions_on_session(
        _session(),
        database="app",
        show_tables=True,
        show_columns=False,
        table_targets=[],
        table_columns=[],
        dump_table_rows=False,
        dump_row_limit=3,
        execute_command=None,
        sql_command=None,
    )
    assert result["read_capability"] is True
    assert result["table_access"] == [{"table": "app.orders", "readable": table_read}]


def test_provided_identity_preserves_spaces_and_does_not_alias_a_default_pair() -> None:
    candidates = ch._build_credential_candidates(" admin ", "admin", True)
    assert candidates[0] == (" admin ", "admin", "provided")
    assert ("admin", "admin", "default") in candidates
    assert len(candidates) == 16
    for empty in (None, ""):
        assert ch._build_credential_candidates(empty, "", False) == [("default", "", "provided")]
    assert ch._build_credential_candidates("   ", " p ", False) == [("   ", " p ", "provided")]


def test_ordered_batch_deduplicates_only_exact_identities_and_keeps_default_semantics() -> None:
    candidates = [
        {"username": " reader ", "password": " p "},
        {"username": "reader", "password": " p "},
        {"username": " reader ", "password": " p "},
        {"username": "Reader", "password": " p "},
        {"username": "   ", "password": " p "},
        {"username": None, "password": ""},
        {"username": "", "password": ""},
        {"username": None, "password": None},
    ]
    assert ch._normalize_credential_candidates(None, None, True, candidates) == [
        (" reader ", " p ", "provided"),
        ("reader", " p ", "provided"),
        ("Reader", " p ", "provided"),
        ("   ", " p ", "provided"),
        ("default", "", "provided"),
    ]


@pytest.mark.parametrize("protocol", ["native", "http"])
def test_audit_passes_the_exact_provided_identity_to_the_client(monkeypatch: pytest.MonkeyPatch, protocol: str) -> None:
    client = Mock()
    opened = Mock(return_value=client)
    monkeypatch.setattr(ch, "_open_clickhouse_client", opened)
    monkeypatch.setattr(ch, "_collect_capabilities", lambda *_args, **_kwargs: (False, None, False, 0, None, None))
    monkeypatch.setattr(ch, "_read_clickhouse_version", lambda *_args: "24.8.14.39")
    record = ch._audit_clickhouse_host_on_protocol(
        host="127.0.0.1",
        port=9000,
        timeout=1.0,
        retries=0,
        username=" reader ",
        password=" p ",
        defcreds=False,
        database="default",
        protocol=protocol,
        show_databases=False,
        show_tables=False,
        show_columns=False,
        table_targets=[],
        table_columns=[],
        dump_table_rows=False,
        execute_command=None,
        sql_command=None,
    )
    assert [call.args[4:6] for call in opened.call_args_list] == [("default", ""), (" reader ", " p ")]
    assert record["provided_username"] == record["effective_username"] == " reader "
    assert record["provided_password"] == record["effective_password"] == " p "
    assert record["provided_credentials_ok"] is True
