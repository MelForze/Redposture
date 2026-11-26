"""Only currently enabled roles contribute to this session's capabilities."""

from types import SimpleNamespace

import pytest

from redposture_core.modules.clickhouse import actions


def collect(monkeypatch, grants, replies):
    calls = []
    monkeypatch.setattr(actions, "_query_database_names", lambda *_: (["qa"], None))
    monkeypatch.setattr(actions, "_query_show_grants", lambda *_: (grants, None))

    def query(_session, sql):
        calls.append(sql)
        if sql == "SELECT name FROM system.tables LIMIT 1":
            return [["allowed"]], None
        assert sql in replies, sql
        return replies[sql]

    monkeypatch.setattr(actions, "_query_rows", query)
    result = actions._collect_capabilities(SimpleNamespace(), probe_execute=False)
    return result, calls


@pytest.mark.parametrize(
    "enabled,role_grants,expected",
    [
        ([["qa_role", 0, 1, 1]], [["GRANT SELECT(id) ON qa.allowed TO qa_role"]], (True, False)),
        ([["qa_role", 0, 1, 1]], [["GRANT SELECT ON system.tables TO qa_role"]], (False, False)),
        ([["qa_role", 0, 1, 1]], [["GRANT ALL ON *.* TO qa_role"]], (True, True)),
        ([["qa_role", 0, 1, 1]], [], (False, False)),
        ([], [["GRANT ALL ON *.* TO qa_role"]], (False, False)),
    ],
)
def test_active_role_rights_and_inactive_assignment(monkeypatch, enabled, role_grants, expected):
    result, calls = collect(
        monkeypatch,
        ["GRANT qa_role TO reader"],
        {"SHOW ENABLED ROLES": (enabled, None), "SHOW GRANTS FOR `qa_role`": (role_grants, None)},
    )
    assert (result[0], result[2]) == expected
    assert result[1] is None and result[3] == 1
    assert ("SHOW GRANTS FOR `qa_role`" in calls) is bool(enabled)
    assert result[5] is None


@pytest.mark.parametrize("bad_rows", [None, [[None, 0, 1, 1]], [["qa_role"]], [["qa_role", "false", 1, 1]]])
def test_bad_enabled_roles_never_prove_denial(monkeypatch, bad_rows):
    result, calls = collect(monkeypatch, ["GRANT qa_role TO reader"], {"SHOW ENABLED ROLES": (bad_rows, None)})
    assert result[0] is None and result[2] is None and result[5]
    assert not any(sql.startswith("SHOW GRANTS FOR") for sql in calls)


@pytest.mark.parametrize("stage", ["enabled", "grants"])
def test_role_verifier_error_keeps_direct_proof_and_full_reason(monkeypatch, stage):
    reason = "controlled unavailable " + "x" * 400 + "-tail"
    replies: dict[str, tuple[object, str | None]] = {
        "SHOW ENABLED ROLES": ([["qa_role", 0, 1, 1]], None),
        "SHOW GRANTS FOR `qa_role`": ([["GRANT ALL ON *.* TO qa_role"]], None),
    }
    replies["SHOW ENABLED ROLES" if stage == "enabled" else "SHOW GRANTS FOR `qa_role`"] = (None, reason)
    result, _calls = collect(monkeypatch, ["GRANT SELECT ON qa.direct TO reader", "GRANT qa_role TO reader"], replies)
    assert result[0] is True and result[2] is None
    assert reason in result[5]


def test_nested_enabled_roles_are_queried_once_without_recursive_reexecution(monkeypatch):
    result, calls = collect(
        monkeypatch,
        ["GRANT parent_role TO reader"],
        {
            "SHOW ENABLED ROLES": ([["parent_role", 0, 1, 1], ["child_role", 0, 0, 0], ["child_role", 0, 0, 0]], None),
            "SHOW GRANTS FOR `parent_role`": ([["GRANT child_role TO parent_role"]], None),
            "SHOW GRANTS FOR `child_role`": ([["GRANT SELECT(id) ON qa.allowed TO child_role"]], None),
        },
    )
    assert (result[0], result[2]) == (True, False)
    assert calls.count("SHOW GRANTS FOR `parent_role`") == calls.count("SHOW GRANTS FOR `child_role`") == 1


def test_direct_grants_do_not_trigger_extra_role_requests(monkeypatch):
    result, calls = collect(monkeypatch, ["GRANT ALL ON *.* TO reader"], {})
    assert (result[0], result[2]) == (True, True)
    assert calls == ["SELECT name FROM system.tables LIMIT 1"]


def test_completed_role_proof_survives_another_role_failure(monkeypatch):
    result, _ = collect(
        monkeypatch,
        ["GRANT good_role, unavailable_role TO reader"],
        {
            "SHOW ENABLED ROLES": ([["good_role", 0, 1, 1], ["unavailable_role", 0, 1, 1]], None),
            "SHOW GRANTS FOR `good_role`": ([["GRANT SELECT ON qa.allowed TO good_role"]], None),
            "SHOW GRANTS FOR `unavailable_role`": (None, "role lookup disconnected"),
        },
    )
    assert result[0] is True and result[2] is None and "disconnected" in result[5]


@pytest.mark.parametrize("bad_grants", [None, [[None]], [["GRANT SELECT ON qa.allowed TO r", "extra"]], [[""]]])
def test_malformed_role_grants_never_prove_absent_rights(monkeypatch, bad_grants):
    result, _ = collect(
        monkeypatch,
        ["GRANT qa_role TO reader"],
        {"SHOW ENABLED ROLES": ([["qa_role", 0, 1, 1]], None), "SHOW GRANTS FOR `qa_role`": (bad_grants, None)},
    )
    assert result[0] is None and result[2] is None and "malformed" in result[5]


def test_same_role_name_does_not_share_capabilities_between_sessions(monkeypatch):
    for grant, expected in (
        ("GRANT ALL ON *.* TO r", (True, True)),
        ("GRANT SELECT ON system.tables TO r", (False, False)),
        ("GRANT SELECT(id) ON qa.allowed TO r", (True, False)),
    ):
        result, calls = collect(
            monkeypatch,
            ["GRANT r TO reader"],
            {"SHOW ENABLED ROLES": ([["r", 0, 1, 1]], None), "SHOW GRANTS FOR `r`": ([[grant]], None)},
        )
        assert (result[0], result[2]) == expected
        assert calls.count("SHOW ENABLED ROLES") == calls.count("SHOW GRANTS FOR `r`") == 1


def test_server_role_name_is_quoted_as_one_identifier(monkeypatch):
    name = "odd\\`role"
    sql = "SHOW GRANTS FOR `odd\\\\``role`"
    result, calls = collect(
        monkeypatch,
        ["GRANT qa_role TO reader"],
        {"SHOW ENABLED ROLES": ([[name, 0, 1, 1]], None), sql: ([["GRANT SELECT ON qa.allowed TO qa_role"]], None)},
    )
    assert (result[0], result[2]) == (True, False) and calls.count(sql) == 1


@pytest.mark.parametrize(
    "line", ["GRANT role TO", "GRANT role TO user BROKEN", "GRANT ,role TO user", "GRANT role, TO user"]
)
def test_damaged_role_assignment_does_not_trigger_role_filtering(line):
    assert not actions._is_role_grant(line)
