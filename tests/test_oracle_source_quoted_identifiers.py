"""Quoted identifiers are names, including when they bind a real data literal."""

import pytest

from redposture_core.modules.oracle.source_literals import scan
from tests.test_oracle_discover import _collect
from tests.test_oracle_source_literal_labels import PLACE, SECRET, source
from tests.test_oracle_stored_sources import OWNER, Client, context, source_rows


@pytest.mark.parametrize(
    "sql,label",
    [
        (source("\"PASSWORD\":=N'known!42';"), "PASSWORD"),
        (source("\"PASSWORD\" /* ordinary */ := 'known!42';"), "PASSWORD"),
        (source("configure(\"PASSWORD\"=>N'known!42');"), "PASSWORD"),
        ("PROCEDURE MAIN AS \"password\" VARCHAR2(128) := 'known!42'; BEGIN NULL; END;", "password"),
        ("PROCEDURE MAIN AS \"password\" CONSTANT VARCHAR2(128) := N'known!42'; BEGIN NULL; END;", "password"),
    ],
)
def test_sensitive_quoted_binding_preserves_the_data_literal(sql, label):
    literals, errors = [], []
    scan(sql, check=lambda: None, emit=lambda *row: literals.append(row), partial=errors.append)
    assert errors == []
    assert [(row[0], row[1]) for row in literals if row[-1] == "literal"] == [(SECRET, label)]
    report = _collect(
        Client({"SYS.ALL_SOURCE": source_rows(sql)}), schema=OWNER, implicit=True, discover_ctx=context()
    )["content_discovery"]
    findings = list(report["findings"])
    assert len(findings) == 1 and findings[0]["value"] == SECRET
    assert findings[0]["object_path"] == PLACE
    assert report["partial_reasons"] == []


@pytest.mark.parametrize(
    "sql,label",
    [
        (source("\"ORDINARY\":=N'known!42';"), "ORDINARY"),
        (
            'PROCEDURE MAIN AS SUBTYPE "PASSWORD_TYPE" IS VARCHAR2(128); '
            "ordinary \"PASSWORD_TYPE\" := 'known!42'; BEGIN NULL; END;",
            "ordinary",
        ),
        (source("ordinary := \"PASSWORD\" || 'known!42';"), None),
    ],
)
def test_neutral_or_expression_identifier_does_not_become_a_secret(sql, label):
    rows, errors = [], []
    scan(sql, check=lambda: None, emit=lambda *row: rows.append(row), partial=errors.append)
    assert errors == []
    assert [(row[0], row[1]) for row in rows if row[-1] == "literal"] == [(SECRET, label)]
    report = _collect(
        Client({"SYS.ALL_SOURCE": source_rows(sql)}), schema=OWNER, implicit=True, discover_ctx=context()
    )["content_discovery"]
    assert not report["findings"] and report["partial_reasons"] == []
