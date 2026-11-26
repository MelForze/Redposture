"""Only complete typed catalogues can produce exact counts and denials."""

from __future__ import annotations

import json
from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from redposture_core.modules.postgres import actions, stage


@pytest.mark.parametrize(
    "reader", ["_pg_query_databases", "_pg_query_accessible_databases", "_pg_query_readable_tables"]
)
@pytest.mark.parametrize("kind", ["empty", "malformed", "prefix_bad", "prefix_error", "duplicate", "whitespace"])
def test_catalogue_keeps_valid_names_and_never_turns_damage_into_empty(monkeypatch, reader, kind):
    is_table = reader == "_pg_query_readable_tables"
    row = ["public", "known"] if is_table else ["known"]
    space_row = [" spaced schema ", " spaced table "] if is_table else [" spaced database "]
    expected = "public.known" if is_table else "known"
    space_name = '" spaced schema "." spaced table "' if is_table else " spaced database "
    rows = {
        "empty": [],
        "malformed": [[None]],
        "prefix_bad": [row, [None]],
        "prefix_error": [row],
        "duplicate": [row, row],
        "whitespace": [space_row],
    }[kind]
    error = "controlled catalogue interrupted: " + "detail-" * 50 if kind == "prefix_error" else None
    monkeypatch.setattr(actions, "_pg_query_rows", lambda *_a: (rows, error))
    values, reason = getattr(actions, reader)(object())
    if kind == "empty":
        assert values == [] and reason is None
    elif kind == "malformed":
        assert values is None and reason
    elif kind == "whitespace":
        assert values == [space_name] and reason is None
    else:
        assert values == [expected] and reason
        if error:
            assert error in reason


@pytest.fixture
def audit_catalogues(monkeypatch):
    from redposture_core.modules.postgres import session

    seen = []

    def run(
        *,
        counts=(0, None),
        previous_read=False,
        names=None,
        db_error=None,
        accessible_error=None,
        valid_prefix=False,
        username="reader",
        on_session=None,
    ):
        session_state = actions._PgSession(True, "scram-sha-256", "16.4", credential_verified=True)

        def scope(*_a, **kwargs):
            if on_session is not None:
                on_session(kwargs)
            return nullcontext((object(), session_state))

        monkeypatch.setattr(session, "session_scope", scope)
        monkeypatch.setattr(stage, "session_scope", scope)
        monkeypatch.setattr(
            actions,
            "_collect_postgres_privileges",
            lambda *_a, **_k: (
                False,
                False,
                previous_read,
                0 if previous_read is False else 1 if previous_read is True else None,
                None,
            ),
        )
        monkeypatch.setattr(actions, "_pg_server_implementation", lambda *_a, **_k: {})
        selected = ["postgres", "other"] if names is None else names
        monkeypatch.setattr(actions, "_pg_query_databases", lambda *_a: (selected, db_error))
        monkeypatch.setattr(actions, "_pg_query_accessible_databases", lambda *_a: (selected, accessible_error))

        def artifacts(*_args, **kwargs):
            database = kwargs["database_name"] if "database_name" in kwargs else _args[6]
            seen.append(database)
            index = next(i for i, name in enumerate(selected) if name.strip() == database.strip())
            count = counts[index]
            error = None if count is not None else "controlled table catalogue interrupted"
            return ([database + ".public.known"] if valid_prefix and count is None else [], [], [], [], count, error)

        monkeypatch.setattr(actions, "_pg_collect_database_artifacts", artifacts)
        monkeypatch.setattr(actions, "_pg_collect_database_artifacts_remote", artifacts)
        record = actions._audit_postgres_host(
            "qa.invalid",
            5432,
            1,
            0,
            username,
            "correct",
            False,
            None,
            True,
            True,
            False,
            False,
            [],
            {},
            [],
            False,
            None,
            None,
            None,
        )
        assert record["credential_verified"] is True
        return record, seen

    return run


@pytest.mark.parametrize(
    "counts,previous,read,total",
    [
        ((0, None), False, None, None),
        ((0, None), True, None, None),
        ((1, None), False, True, None),
        ((0, 0), False, False, 0),
        ((1, 0), False, True, 1),
    ],
)
def test_unread_database_does_not_create_global_denial_or_exact_sum(audit_catalogues, counts, previous, read, total):
    record, _seen = audit_catalogues(counts=counts, previous_read=previous)
    assert record["can_read_tables"] is read and record["readable_tables"] == total


def test_valid_table_prefix_keeps_positive_read_without_an_exact_total(audit_catalogues):
    record, _seen = audit_catalogues(counts=(0, None), valid_prefix=True)
    assert record["can_read_tables"] is True and record["readable_tables"] is None


@pytest.mark.parametrize("error_kind", ["catalogue", "accessible"])
def test_partial_database_catalogue_is_not_an_exact_total(audit_catalogues, error_kind):
    error = "controlled database catalogue interrupted: " + "full-detail-" * 30
    kwargs = {"db_error" if error_kind == "catalogue" else "accessible_error": error}
    record, _seen = audit_catalogues(counts=(0,), names=["postgres"], **kwargs)
    assert error in record["error"]
    if error_kind == "catalogue":
        assert record["database_count"] is None and record["database_count_observed"] == 1
        assert record["database_count_partial"] is True
        assert "(DBs:1+)" in actions._caps_suffix(record)
    else:
        assert record["can_read_tables"] is None and record["readable_tables"] is None


def test_inspection_queue_preserves_exact_database_name(audit_catalogues):
    _record, seen = audit_catalogues(counts=(0, 0), names=["postgres", " spaced database "])
    assert seen == ["postgres", " spaced database "]


@pytest.mark.parametrize("username", ["reader", " reader ", " reader", "reader ", " "])
def test_username_is_not_replaced_by_a_trimmed_account(audit_catalogues, username):
    sessions = []
    record, _seen = audit_catalogues(counts=(0, 0), username=username, on_session=sessions.append)
    assert sessions[0]["username"] == username
    assert record["effective_username"] == username


@pytest.mark.parametrize("username,database", [(" reader ", " spaced database "), ("reader", " ")])
def test_auth_hook_uses_exact_identity_and_database(audit_catalogues, username, database):
    sessions = []
    audit_catalogues(counts=(0, 0), on_session=sessions.append)
    sessions.clear()
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=5432,
        args=SimpleNamespace(database=database, timeout=1, retries=0),
        credential=SimpleNamespace(username=username, password="correct", source="provided"),
        lifecycle_state=None,
    )
    record = stage._postgres_probe_credential(ctx)
    assert record.extra["credential_verified"] is True
    assert sessions[0]["username"] == username and sessions[0]["database"] == database


def test_partial_catalogue_output_preserves_lower_bound_and_full_reason(tmp_path, capsys):
    from redposture_core.console import Console

    class Painter:
        def __init__(self):
            self.lines = []

        def _paint(self, text, color, _stream):
            return f"<{color}>{text}</{color}>"

        def plain(self, line):
            self.lines.append(line)

    reason = "controlled catalogue interrupted: " + "complete-detail-" * 40
    record = {
        "host": "127.0.0.1",
        "port": 5432,
        "is_postgres": True,
        "status": "valid_credentials",
        "provided_credentials": True,
        "provided_username": "reader",
        "provided_password": "correct",
        "effective_username": "reader",
        "credential_verified": True,
        "auth_required": True,
        "show_databases": True,
        "database_names": ["known"],
        "database_count": None,
        "database_count_partial": True,
        "database_count_observed": 1,
        "database_catalog_error": reason,
    }
    assert "(DBs:1+)" in actions._caps_suffix(record)
    details = actions._format_databases_detail_records(record, "json")
    output = json.loads(details[0])
    assert output["database_count"] is None and output["database_count_partial"] is True
    assert output["database_count_observed"] == 1 and output["database_catalog_error"] == reason
    text = actions._format_databases_detail_records(record, "txt")
    assert "(partial:True)" in text[0]
    painter = Painter()
    assert actions._render_colored_postgres_line(painter, actions._format_record(record, "txt"))
    assert "<true_red>DBs:1+</true_red>" in painter.lines[0]
    assert actions._render_colored_postgres_line(painter, text[0])
    assert "<orange>partial:True</orange>" in painter.lines[1]
    for line in [actions._format_record(record, "txt"), *text]:
        assert actions._render_colored_postgres_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    for kind, value in [("txt", "\n".join(text)), ("json", details[0])]:
        path = tmp_path / ("result." + kind)
        path.write_text(value)
        assert "\x1b" not in path.read_text() and "object at" not in path.read_text()


def test_grouped_selector_keeps_quoted_database_name():
    name = " spaced database "
    normalized, grouped, error = actions._pg_group_table_targets(['" spaced database ".public.known'], name)
    assert error is None and grouped == {name: ["public.known"]}
    assert normalized == ['" spaced database ".public.known']
    assert actions._pg_display_table_name(name, "public.known") == '" spaced database ".public.known'


@pytest.mark.parametrize("username", [" spaced user ", "CRITICAL - role ", "unverified role "])
@pytest.mark.parametrize("accepted", [True, False])
def test_sql_role_with_spaces_keeps_the_credential_palette(username, accepted):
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
        "status": "valid_credentials" if accepted else "auth_required",
        "provided_credentials": True,
        "provided_username": username,
        "effective_username": username,
        "provided_password": "qa:pass (ordinary)",
        "credential_verified": accepted,
        "auth_required": True,
    }
    painter = Painter()
    assert actions._render_colored_postgres_line(painter, actions._format_record(record, "txt"))
    if accepted:
        assert f"<true_red>{username}:qa:pass (ordinary)</true_red>" in painter.lines[0]
        assert "<bright_green>[+]</bright_green>" in painter.lines[0]
        assert "<orange>rce:unknown</orange>" in painter.lines[0]
    else:
        assert f"<white>{username}:qa:pass (ordinary)</white>" in painter.lines[0]
        assert "<true_red>[-]</true_red>" in painter.lines[0]
