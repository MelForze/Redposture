"""SHOW GRANTS scope/columns/roles are different evidence, never substrings."""

import json
from types import SimpleNamespace

import pytest

from redposture_core.console import Console
from redposture_core.modules.clickhouse import actions


@pytest.mark.parametrize(
    "grant,expected",
    [
        ("GRANT SELECT(id) ON qa.events TO reader", (True, False)),
        ("GRANT SELECT(id, column1) ON qa.events TO reader", (True, False)),
        ("GRANT SELECT(`a ON b`, id) ON qa.events TO reader", (True, False)),
        ("GRANT SELECT(`a, SELECT(fake)`, id), INSERT ON qa.events TO reader", (True, False)),
        ("GRANT ALTER UPDATE(`a, SELECT(fake)`) ON qa.events TO reader", (False, False)),
        ("GRANT ALTER UPDATE(`a, ACCESS MANAGEMENT`) ON qa.events TO reader", (False, False)),
        ("GRANT ALTER UPDATE(`a , SYSTEM RELOAD CONFIG`) ON qa.events TO reader", (False, False)),
        ("GRANT SELECT(id) ON system.tables TO reader", (False, False)),
        ('GRANT SELECT(id) ON "system"."tables" TO reader', (False, False)),
        ('GRANT SELECT(id) ON "System"."tables" TO reader', (True, False)),
        ("GRANT SELECT ON `system.private`.events TO reader", (True, False)),
        ("GRANT ALL ON qa.* TO reader", (True, False)),
        ("GRANT ALL ON *.* TO reader", (True, True)),
        ("GRANT ROLE ADMIN ON *.* TO reader", (False, True)),
        ("GRANT SYSTEM ON *.* TO reader", (False, True)),
        ("GRANT USAGE ON *.* TO reader", (False, False)),
        ("GRANT SELECT(`unfinished) ON qa.events TO reader", (None, None)),
        ("GRANT assigned_role TO reader", (None, None)),
        ("REVOKE SELECT(secret) ON qa.events FROM reader", (None, None)),
        ("unrelated response", (None, None)),
    ],
)
def test_grant_scope_columns_and_unresolved_roles(grant, expected):
    assert actions._parse_clickhouse_grants([grant]) == expected


def test_unresolved_role_does_not_erase_direct_read_or_invent_admin():
    assert actions._parse_clickhouse_grants(
        ["GRANT SELECT(id) ON qa.events TO reader", "GRANT assigned_role TO reader"]
    ) == (True, None)
    assert actions._parse_clickhouse_grants(["GRANT assigned_role TO reader", "GRANT ALL ON *.* TO reader"]) == (
        True,
        True,
    )


def test_partial_revocation_prevents_inventing_effective_global_rights():
    assert actions._parse_clickhouse_grants(
        ["GRANT ALL ON *.* TO reader", "REVOKE SELECT ON qa.events FROM reader"]
    ) == (None, None)


def test_unresolved_effective_grants_have_a_reason_without_rejecting_identity(monkeypatch):
    monkeypatch.setattr(actions, "_query_database_names", lambda *_: (["qa"], None))
    monkeypatch.setattr(actions, "_query_show_grants", lambda *_: (["GRANT assigned_role TO reader"], None))
    monkeypatch.setattr(actions, "_query_rows", lambda *_: (None, "role listing unavailable"))
    read, execute, admin, count, names, reason = actions._collect_capabilities(SimpleNamespace(), probe_execute=False)
    assert read is None and admin is None and execute is None
    assert count == 1 and names == ["qa"] and reason


@pytest.mark.parametrize("read,admin", [(True, False), (False, False), (None, None)])
def test_grant_capabilities_keep_airflow_palette_and_clean_saved_output(monkeypatch, capsys, read, admin):
    record = {
        "host": "qa.invalid",
        "port": 9000,
        "status": "valid_credentials",
        "effective_username": "qa",
        "effective_password": "fixture",
        "read_capability": read,
        "admin_capability": admin,
        "execute_capability": None,
        "database_count": 1,
    }
    line = actions._format_record(record, "txt")
    painted = []
    console = Console(no_color=True)

    def paint(text, color, _stream):
        painted.append((text, color))
        return text

    monkeypatch.setattr(console, "_paint", paint)
    assert actions._render_colored_clickhouse_line(console, line)
    for key, value in (("read", read), ("admin", admin)):
        expected = "true_red" if value is True else "bright_green" if value is False else "orange"
        assert any(f"{key}:{actions._bool_text(value)}" in text and color == expected for text, color in painted)
    assert any("qa:fixture" in text and color == "true_red" for text, color in painted)
    assert any("[+]" in text and color == "bright_green" for text, color in painted)
    assert "\x1b" not in capsys.readouterr().out
    assert "\x1b" not in line
    saved = actions._format_record(record, "json")
    assert "\x1b" not in saved
    assert json.loads(saved)["read_capability"] is read
    assert json.loads(saved)["admin_capability"] is admin
    # Exercise the real no-color implementation as well as palette capture.
    monkeypatch.undo()
    monkeypatch.setenv("FORCE_COLOR", "1")
    assert actions._render_colored_clickhouse_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
