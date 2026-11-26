"""UNEXECUTED test-only draft: Oracle labels require a proven lexical binding.

Root owns execution and may run this artifact directly from the repository.
Only comments/whitespace between existing lexical units are treated as trivia;
an unrelated earlier identifier must never name a later literal.
"""

from __future__ import annotations

import pytest

from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.oracle.source_literals import scan
from tests.test_oracle_discover import _collect
from tests.test_oracle_stored_sources import DATABASE, OWNER, Client, context, source_rows

SECRET = "known!42"
PLACE = '$.catalog.FREEPDB1["SYS.ALL_SOURCE"].QA.MAIN.PROCEDURE.text'
PROLOGUE = (
    "PROCEDURE MAIN AS\n"
    "  password VARCHAR2(128);\n"
    "  ordinary VARCHAR2(128);\n"
    "  PROCEDURE configure(password IN VARCHAR2 DEFAULT NULL, ordinary IN VARCHAR2 DEFAULT NULL) "
    "IS BEGIN NULL; END;\n"
    "BEGIN\n"
)
EPILOGUE = "\nEND;\n"


def source(body: str) -> str:
    return PROLOGUE + body + EPILOGUE


def comment(length: int) -> str:
    """Exact length, no sensitive text, and dictionary-sized source lines."""
    assert length >= 5
    size = length - 5
    # No single physical line reaches ALL_SOURCE.TEXT's VARCHAR2(4000) bound.
    body = ("x" * 79 + "\n") * (size // 80) + "x" * (size % 80)
    return "/*" + body + "*/\n"


def aligned(body: str, marker: str, absolute: int) -> str:
    padding = absolute - len(PROLOGUE) - body.index(marker)
    result = PROLOGUE + comment(padding) + body + EPILOGUE
    assert result.index(marker, len(PROLOGUE) + padding) == absolute
    assert max(map(len, result.splitlines())) < 4000
    return result


def literal_rows(sql: str):
    rows, errors = [], []

    def emit(value, label, start, end, kind):
        rows.append({"value": value, "label": label, "start": start, "end": end, "kind": kind})

    scan(sql, check=lambda: None, emit=emit, partial=errors.append)
    try:
        assert errors == []
        # Positive/neutral cases each contain exactly one data literal. The
        # quoted identifiers and comment text are separate lexical categories.
        literals = [row for row in rows if row["kind"] == "literal"]
        assert len(literals) == 1
        row = literals[0]
        assert row["value"] == SECRET
        assert 0 <= row["start"] < row["end"] <= len(sql)
        assert sql[row["end"] - 1] == "'"
        assert sql[row["start"] : row["end"]] in {"'known!42'", "N'known!42'", "n'known!42'"}
        return {key: value for key, value in row.items() if key != "value"}
    finally:
        for row in rows:
            if isinstance(row["value"], DiskBackedText):
                row["value"].close()


def assert_binding(sql: str, label: str | None, *, secret: bool, scope: str = "both") -> None:
    lexical = literal_rows(sql)
    if scope in {"lexical", "both"}:
        assert lexical["label"] == label
    if scope == "lexical":
        return
    report = _collect(
        Client({"SYS.ALL_SOURCE": source_rows(sql)}), schema=OWNER, implicit=True, discover_ctx=context()
    )["content_discovery"]
    findings = list(report["findings"])
    if secret:
        assert len(findings) == 1
        finding = findings[0]
        assert finding["value"] == SECRET and finding["object_path"] == PLACE
        locations = list(finding["locations"])
        assert len(locations) == 1
        location = locations[0]
        assert location["database"] == DATABASE and location["owner"] == OWNER
        assert location["catalogue"] == "SYS.ALL_SOURCE" and location["column"] == "TEXT"
        assert location["object_name"] == "MAIN" and location["object_type"] == "PROCEDURE"
        assert location["literal_kind"] == "literal"
        assert location["literal_start_char"] == lexical["start"]
        assert location["literal_end_char"] == lexical["end"]
    else:
        assert findings == [], "a neutral or unrelated identifier must not grant sensitive context"
    family = next(row for row in report["sources"] if row["id"] == "oracle.stored_program_sources")
    assert family["read"] == 1 and family["complete"] is True
    assert not report["partial_reasons"]


POSITIVE_BODIES = [
    "configure(password => 'known!42');",
    "configure(password=>N'known!42');",
    "password:=N'known!42';",
    "password := n'known!42';",
    "configure(password/* ordinary note */=>N'known!42');",
    "configure(password=>/* ordinary note */N'known!42');",
    "password /* ordinary note */ := 'known!42';",
    "password := /* ordinary note */ 'known!42';",
    "password -- ordinary note\n := 'known!42';",
    "password := -- ordinary note\n N'known!42';",
    "password /*" + "ordinary\n" * 100 + "*/ := 'known!42';",
    "password := /*" + "ordinary\n" * 100 + "*/ N'known!42';",
    "password :=" + " " * 600 + "N'known!42';",
]


@pytest.mark.parametrize("body", POSITIVE_BODIES)
@pytest.mark.parametrize("scope", ["lexical", "discovery"])
def test_sensitive_label_survives_valid_national_and_trivia_forms(body, scope):
    assert_binding(source(body), "password", secret=True, scope=scope)


@pytest.mark.parametrize("relative", [-1, 0, 1])
@pytest.mark.parametrize("scope", ["lexical", "discovery"])
@pytest.mark.parametrize(
    "body,marker",
    [
        ("password:=N'known!42';", ":="),
        ("password:=N'known!42';", "N'"),
        ("password:=N'known!42';", "'known!42'"),
        ("password := /* ordinary */ N'known!42';", "*/"),
        ("password := -- ordinary\n N'known!42';", "--"),
    ],
)
def test_binding_and_exact_place_cross_reader_portion_boundary(body, marker, relative, scope):
    assert_binding(aligned(body, marker, 65_536 + relative), "password", secret=True, scope=scope)


@pytest.mark.parametrize(
    "body",
    [
        "ordinary := 'known!42';",
        "ordinary := N'known!42';",
        "configure(password => NULL, ordinary => 'known!42');",
        "configure(password => NULL, ordinary => /* ordinary note */ N'known!42');",
        "/* password discussion without a value */ ordinary := 'known!42';",
    ],
)
def test_unrelated_sensitive_name_does_not_bind_neutral_literal(body):
    assert_binding(source(body), "ordinary", secret=False)


@pytest.mark.parametrize(
    "identifier",
    ["password", "postgres://qa:quote-control!42@db.invalid/qa", "x" * 120 + "password"],
)
def test_quoted_identifier_is_not_published_or_carried_to_neutral_assignment(identifier):
    assert len(identifier.encode()) <= 128
    sql = source("ordinary := 'known!42';").replace(
        "PROCEDURE MAIN AS\n", 'PROCEDURE MAIN AS\n  "' + identifier + '" VARCHAR2(128);\n', 1
    )
    assert_binding(sql, "ordinary", secret=False)


@pytest.mark.parametrize(
    "declaration",
    [
        "password VARCHAR2(128) := N'known!42';",
        "password CONSTANT VARCHAR2(128) NOT NULL := N'known!42';",
        "password qa.password_type := 'known!42';",
        "password CONSTANT qa.password_type NOT /* ordinary */ NULL := 'known!42';",
        "password VARCHAR2(128 /* ordinary */ CHAR) := 'known!42';",
    ],
)
def test_declaration_shape_keeps_the_variable_instead_of_its_type(declaration):
    assert_binding("PROCEDURE MAIN AS\n" + declaration + "\nBEGIN NULL; END;\n", "password", secret=True)


def test_sensitive_type_name_does_not_replace_neutral_declared_variable():
    sql = (
        "PROCEDURE MAIN AS\n"
        "  SUBTYPE password IS VARCHAR2(128);\n"
        "  ordinary password := 'known!42';\n"
        "BEGIN NULL; END;\n"
    )
    assert_binding(sql, "ordinary", secret=False)


@pytest.mark.parametrize("body", ["password := ordinary || 'known!42';", "ordinary := \"PASSWORD\" || 'known!42';"])
def test_unrelated_token_or_quoted_operand_clears_previous_candidate(body):
    assert_binding(source(body), None, secret=False)


@pytest.mark.parametrize("identifier", ["x" * 120 + "password", "é" * 60 + "password"])
def test_identifier_candidate_preserves_exact_128_utf8_bytes(identifier):
    assert len(identifier.encode()) == 128
    lexical = literal_rows(source(identifier + ":=N'known!42';"))
    assert lexical["label"] == identifier


@pytest.mark.parametrize("identifier", ["x" * 120 + "password", "é" * 60 + "password"])
@pytest.mark.parametrize("relative", [-1, 0, 1])
def test_identifier_candidate_remains_bounded_and_exact_across_portion_edge(identifier, relative):
    body = identifier + ":=N'known!42';"
    sql = aligned(body, identifier[64:] + ":=", 65_536 + relative)
    lexical = literal_rows(sql)
    assert lexical["label"] == identifier


@pytest.mark.parametrize("identifier", ["x" * 129 + "password", "é" * 65 + "password"])
def test_oversized_identifier_is_not_truncated_to_a_sensitive_suffix(identifier):
    # These are deliberately invalid Oracle identifiers: a defensive lexical
    # control, not a claim that a native database accepts them.
    assert len(identifier.encode()) > 128
    lexical = literal_rows(source(identifier + ":=N'known!42';"))
    assert lexical["label"] is None


@pytest.mark.parametrize("head", ["q'", "nq'"])
@pytest.mark.parametrize("relative", [-1, 0, 1])
def test_alternative_opening_delimiter_is_not_reinterpreted_at_a_portion_edge(head, relative):
    body = "password := " + head + "[a'b\\c!42]';"
    sql = aligned(body, "[a'b", 65_536 + relative)
    rows, errors = [], []
    scan(sql, check=lambda: None, emit=lambda *row: rows.append(row), partial=errors.append)
    try:
        literals = [row for row in rows if row[-1] == "literal"]
        assert not errors and len(literals) == 1
        value, label, start, end, _kind = literals[0]
        assert value == "a'b\\c!42" and label == "password"
        assert sql[start:end] == head + "[a'b\\c!42]'"
    finally:
        for row in rows:
            if isinstance(row[0], DiskBackedText):
                row[0].close()
