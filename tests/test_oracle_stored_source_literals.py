"""Oracle literal semantics remain local to the returned stored-source reader."""

from __future__ import annotations

import pytest

from redposture_core.modules.oracle.source_literals import scan


@pytest.mark.parametrize(
    "sql,value",
    [
        ("begin configure(password => 'a''b\\c!42'); end;", "a'b\\c!42"),
        ("begin configure(password => 'ends\\'); end;", "ends\\"),
        ("begin configure(password => q'[a'b\\c!42]'); end;", "a'b\\c!42"),
        ("begin configure(password => q'!a'b\\c!42!'); end;", "a'b\\c!42"),
        ("begin configure(password => nq'{a'b\\c!42}'); end;", "a'b\\c!42"),
        ("begin configure(password => N'a''b\\c!42'); end;", "a'b\\c!42"),
        ("declare password varchar2(128) := 'a''b\\c!42'; begin null; end;", "a'b\\c!42"),
    ],
)
def test_standard_national_alternative_and_declared_literals_preserve_full_value(sql, value):
    rows, errors = [], []
    scan(sql, check=lambda: None, emit=lambda *row: rows.append(row), partial=errors.append)
    assert not errors and len(rows) == 1
    assert rows[0][0] == value and rows[0][1] == "password" and rows[0][-1] == "literal"
    assert 0 <= rows[0][2] < rows[0][3] <= len(sql)


@pytest.mark.parametrize("sql", ["password => 'not-closed", "password => q'[not-closed", '"not_closed_identifier'])
def test_open_sql_tokens_are_not_published_as_completed_literals(sql):
    rows, errors = [], []
    scan(sql, check=lambda: None, emit=lambda *row: rows.append(row), partial=errors.append)
    assert not rows and errors


def test_comments_and_quoted_identifiers_are_not_reinterpreted_as_sql_literals():
    rows, errors = [], []
    sql = '"identifier\'withquote"; -- password=owned-comment!42\n/* token=another-owned!42 */'
    scan(sql, check=lambda: None, emit=lambda *row: rows.append(row), partial=errors.append)
    assert not errors and [row[-1] for row in rows] == ["comment", "comment"]
    assert [row[0] for row in rows] == [" password=owned-comment!42", " token=another-owned!42 "]


def test_scheduler_interval_expression_keeps_oracle_literals_without_evaluation():
    from tests.test_oracle_discover import _collect
    from tests.test_oracle_stored_sources import OWNER, Client, context

    client = Client(
        {
            "SYS.ALL_SCHEDULER_JOBS": [
                {
                    "owner": OWNER,
                    "job_name": "OWNED_JOB",
                    "job_type": "PLSQL_BLOCK",
                    "job_action": None,
                    "program_owner": None,
                    "program_name": None,
                    "repeat_interval": "next_value(password => 'a''b\\c!42')",
                    "comments": None,
                }
            ]
        }
    )
    report = _collect(client, schema=OWNER, implicit=True, discover_ctx=context())["content_discovery"]
    assert {row["value"] for row in report["findings"]} == {"a'b\\c!42"}
    assert all(row["locations"][0]["column"] == "REPEAT_INTERVAL" for row in report["findings"])
