"""Capabilities require typed complete scalar/catalogue and sample evidence."""

from __future__ import annotations

import json

import pytest

from redposture_core.console import Console
from redposture_core.modules.postgres import actions


@pytest.mark.parametrize("value", ["-1", "-42", "true", "2.0", None, True, {}, ["1"]])
def test_invalid_count_cannot_be_a_nonnegative_catalogue_total(monkeypatch, value):
    monkeypatch.setattr(actions, "_pg_query_rows", lambda *_a: ([[value]], None))
    count, error = actions._pg_query_scalar_int(object(), "SELECT COUNT(*) FROM qa")
    assert count is None and error


@pytest.mark.parametrize("rows", [[], [[]], [["t", "f"]], [["t"], ["f"]], [[True]], [[{}]]])
def test_boolean_scalar_requires_exactly_one_typed_value(monkeypatch, rows):
    monkeypatch.setattr(actions, "_pg_query_rows", lambda *_a: (rows, None))
    value, error = actions._pg_query_scalar_bool(object(), "SELECT rolsuper")
    assert value is None and error


@pytest.mark.parametrize("rows", [[["1", "2"]], [["1"], ["2"]]])
def test_integer_scalar_requires_exactly_one_value(monkeypatch, rows):
    monkeypatch.setattr(actions, "_pg_query_rows", lambda *_a: (rows, None))
    value, error = actions._pg_query_scalar_int(object(), "SELECT COUNT(*) FROM qa")
    assert value is None and error


@pytest.mark.parametrize("total", [8, 9, 15])
def test_denied_sample_does_not_deny_tables_outside_the_sample(monkeypatch, total):
    calls = []

    def query(_sock, sql):
        calls.append(sql)
        if sql.startswith("SELECT table_schema"):
            return [["public", f"table_{i}"] for i in range(min(total, 8))], None
        return [], "permission denied for selected sample table"

    monkeypatch.setattr(actions, "_pg_query_rows", query)
    allowed, count, reason = actions._pg_probe_readable_table_sample(object())
    assert allowed is None and count is None and reason
    assert len(calls) == 9


@pytest.mark.parametrize("rows", [[[]], [["public", ""]], [[None, "name"]], [["public", "name"], []]])
def test_malformed_sample_cannot_prove_an_empty_or_denied_catalogue(monkeypatch, rows):
    monkeypatch.setattr(
        actions,
        "_pg_query_rows",
        lambda *_a: (rows, None) if _a[1].startswith("SELECT table_schema") else ([], "permission denied"),
    )
    allowed, count, reason = actions._pg_probe_readable_table_sample(object())
    assert allowed is None and count is None and reason


def test_successful_sample_proves_read_but_not_a_full_readable_table_count(monkeypatch):
    monkeypatch.setattr(actions, "_pg_query_scalar_bool", lambda *_a: (False, None))
    monkeypatch.setattr(actions, "_pg_query_scalar_int", lambda *_a: (None, "controlled count unavailable"))
    monkeypatch.setattr(
        actions,
        "_pg_query_rows",
        lambda *_a: (
            ([["public", "first"], ["public", "second"]], None)
            if _a[1].startswith("SELECT table_schema")
            else ([], None)
        ),
    )
    superuser, execute, read, count, error = actions._collect_postgres_privileges(object())
    assert (superuser, execute, read, count) == (False, False, True, None)
    assert error == "controlled count unavailable"


@pytest.mark.parametrize("value", [-1, True, False, "3"])
def test_count_summary_does_not_render_invalid_values_as_known_totals(value):
    text = actions._caps_suffix({"database_count": value})
    assert "(DBs:unknown)" in text


@pytest.mark.parametrize("total", [0, 1, 2, 7])
def test_complete_denied_sample_can_prove_zero_readable_tables(monkeypatch, total):
    def query(_sock, sql):
        if sql.startswith("SELECT table_schema"):
            return [["public", f"table_{i}"] for i in range(total)], None
        return [], "permission denied"

    monkeypatch.setattr(actions, "_pg_query_rows", query)
    allowed, count, _reason = actions._pg_probe_readable_table_sample(object())
    assert allowed is False and count == 0


@pytest.mark.parametrize("raw,expected", [("0", 0), ("1", 1), ("42", 42), (" 2 ", 2), ("+3", 3)])
def test_completed_nonnegative_integer_is_preserved(monkeypatch, raw, expected):
    monkeypatch.setattr(actions, "_pg_query_rows", lambda *_a: ([[raw]], None))
    assert actions._pg_query_scalar_int(object(), "SELECT COUNT(*) FROM qa") == (expected, None)


def test_sample_keeps_exact_quoted_identifier_instead_of_trimming(monkeypatch):
    calls = []

    def query(_sock, sql):
        calls.append(sql)
        return ([[" spaced schema ", ' quoted"table ']], None) if len(calls) == 1 else ([], None)

    monkeypatch.setattr(actions, "_pg_query_rows", query)
    assert actions._pg_probe_readable_table_sample(object()) == (True, 1, None)
    assert calls[1] == 'SELECT 1 FROM " spaced schema "." quoted""table " LIMIT 1'


@pytest.mark.parametrize(
    "read,color,word", [(True, "true_red", "True"), (False, "bright_green", "False"), (None, "orange", "unknown")]
)
def test_read_evidence_palette_no_color_and_saved_formats(read, color, word, capsys, tmp_path):
    class Painter:
        def __init__(self):
            self.lines = []

        def _paint(self, text, color, _stream):
            return f"<{color}>{text}</{color}>"

        def plain(self, line):
            self.lines.append(line)

    record = {
        "host": "127.0.0.1",
        "port": 5432,
        "is_postgres": True,
        "status": "valid_credentials",
        "provided_credentials": True,
        "provided_username": "qa_reader",
        "provided_password": "qa-pass",
        "effective_username": "qa_reader",
        "credential_verified": True,
        "auth_required": True,
        "can_read_tables": read,
        "superuser": False,
        "can_execute_commands": False,
        "database_count": None,
    }
    text = actions._format_record(record, "txt")
    painter = Painter()
    assert actions._render_colored_postgres_line(painter, text)
    assert f"<{color}>read:{word}</{color}>" in painter.lines[0]
    assert "<orange>DBs:unknown</orange>" in painter.lines[0]
    assert "<true_red>qa_reader:qa-pass</true_red>" in painter.lines[0]
    assert actions._render_colored_postgres_line(Console(no_color=True), text)
    assert "\x1b" not in capsys.readouterr().out
    for kind in ["txt", "json"]:
        output = actions._format_record(record, kind)
        path = tmp_path / f"result.{kind}"
        path.write_text(output)
        assert "\x1b" not in path.read_text() and "object at" not in path.read_text()
        if kind == "json":
            assert json.loads(output)["can_read_tables"] is read
        else:
            assert f"(read:{word})" in output
