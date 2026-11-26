"""UNEXECUTED Oracle adapter regression draft; root owns RED/runtime.

This uses the documented UTL_SMTP constant shape. It is not represented as an
exact native source excerpt until root supplies a separately hashed capture.
Scheme metadata must not grant a password binding, while its full data literal
must still reach content detectors. Never suppress a value/package/owner.
"""

from __future__ import annotations

import hashlib

import pytest

from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.oracle.source_literals import scan
from tests.test_oracle_discover import _collect
from tests.test_oracle_source_literal_labels import comment
from tests.test_oracle_stored_sources import Client, context, source_rows

SCHEME = "CRAM-MD5"
METADATA_NAME = "NON_CLEARTEXT_PASSWORD_SCHEMES"
URI = "postgres://qa:scheme-retained!42@db.invalid/qa"
VALUE = "scheme-neighbor!42"


def quoted(value: str, style: str) -> str:
    if style == "alternative":
        assert "]'" not in value
        return "q'[" + value + "]'"
    return ("N" if style == "national" else "") + "'" + value.replace("'", "''") + "'"


def declaration(name: str, value: str, style: str = "standard") -> str:
    return name + " CONSTANT VARCHAR2(256) := " + quoted(value, style) + ";\n"


def sql_for(body: str, name: str = "UTL_SMTP") -> str:
    return "PACKAGE " + name + " AS\n" + body + "END;\n"


def literals(sql: str) -> list[tuple[str, str | None, int, int]]:
    emitted, errors = [], []
    scan(sql, check=lambda: None, emit=lambda *row: emitted.append(row), partial=errors.append)
    try:
        assert errors == []
        values = []
        for value, label, start, end, kind in emitted:
            if kind == "literal":
                assert isinstance(value, str), "all QA literal values here are short and complete"
                assert 0 <= start < end <= len(sql)
                values.append((value, label, start, end))
        return values
    finally:
        for row in emitted:
            if isinstance(row[0], DiskBackedText):
                row[0].close()


def collect(sql: str, *, owner: str = "SYS", name: str = "UTL_SMTP"):
    class ReadableClient(Client):
        def iter_tables(self, _schema):
            return iter(({"owner": owner, "table_name": "QA_NEUTRAL"},))

        def iter_table_rows(self, *_args, **_kwargs):
            return iter(({"display_name": "ordinary text"},))

    rows = source_rows(sql, owner=owner, name=name)
    for row in rows:
        row["type"] = "PACKAGE"
    # Keep the existing table-source availability gate satisfied independently
    # of whether the metadata correctly contains zero secrets.
    client = ReadableClient({"SYS.ALL_SOURCE": rows})
    record = _collect(client, schema=owner, implicit=True, discover_ctx=context())
    report = record["content_discovery"]
    source = next(row for row in report["sources"] if row["id"] == "oracle.stored_program_sources")
    assert (source["requested"], source["read"], source["denied"], source["unsupported"], source["complete"]) == (
        1,
        1,
        0,
        False,
        True,
    )
    assert report["partial_reasons"] == []
    assert [call[0] for call in client.calls] == [
        "SYS.ALL_SOURCE",
        "SYS.ALL_SCHEDULER_JOBS",
        "SYS.ALL_SCHEDULER_JOB_ARGS",
        "SYS.USER_JOBS",
    ]
    assert all(call[1] == {"owner": owner} for call in client.calls)
    assert client.closed == [call[0] for call in client.calls]
    return report


def assert_finding(report, value: str, sql: str, *, owner: str = "SYS", name: str = "UTL_SMTP"):
    findings = list(report["findings"])
    assert len(findings) == 1
    finding = findings[0]
    place = '$.catalog.FREEPDB1["SYS.ALL_SOURCE"].' + owner + "." + name + ".PACKAGE.text"
    assert finding["value"] == value and finding["object_path"] == place
    assert finding["fingerprint"] == hashlib.sha256(value.encode()).hexdigest()
    location = list(finding["locations"])
    assert len(location) == 1
    location = location[0]
    assert location["owner"] == owner and location["object_name"] == name and location["object_type"] == "PACKAGE"
    assert location["catalogue"] == "SYS.ALL_SOURCE" and location["column"] == "TEXT"
    assert location["literal_kind"] == "literal"
    row = next(row for row in literals(sql) if row[0] == value)
    assert (location["literal_start_char"], location["literal_end_char"]) == row[2:]


@pytest.mark.parametrize("name", [METADATA_NAME, METADATA_NAME.lower(), '"' + METADATA_NAME + '"'])
@pytest.mark.parametrize("style", ["standard", "national", "alternative"])
def test_documented_scheme_metadata_never_grants_password_confidence(name, style):
    sql = sql_for(declaration(name, SCHEME, style))
    rows = literals(sql)
    assert len(rows) == 1 and rows[0][0] == SCHEME
    assert sql[rows[0][2] : rows[0][3]] == quoted(SCHEME, style)
    report = collect(sql)
    assert list(report["findings"]) == [], "scheme names are metadata, not credential material"


@pytest.mark.parametrize("marker", [METADATA_NAME, "N'CRAM-MD5'"])
@pytest.mark.parametrize("relative", [-1, 0, 1])
def test_metadata_binding_and_literal_survive_reader_portion_edges(marker, relative):
    body = declaration(METADATA_NAME, SCHEME, "national")
    prologue = "PACKAGE UTL_SMTP AS\n"
    padding = 65_536 + relative - len(prologue) - body.index(marker)
    sql = prologue + comment(padding) + body + "END;\n"
    assert sql.index(marker) == 65_536 + relative
    assert max(map(len, sql.splitlines())) < 4000
    assert [row[0] for row in literals(sql)] == [SCHEME]
    assert list(collect(sql)["findings"]) == []


@pytest.mark.parametrize("name", ["password", '"PASSWORD"', "SCHEMES_PASSWORD"])
@pytest.mark.parametrize("value", [SCHEME, VALUE])
def test_real_password_binding_keeps_same_scheme_spelling_and_other_credentials(name, value):
    sql = sql_for(declaration(name, value))
    assert_finding(collect(sql), value, sql)


@pytest.mark.parametrize("style", ["standard", "national", "alternative"])
def test_scheme_metadata_still_scans_embedded_credentialed_uri(style):
    sql = sql_for(declaration(METADATA_NAME, URI, style))
    report = collect(sql)
    assert_finding(report, URI, sql)
    assert list(report["findings"])[0]["type"] == "connection_string"


def test_metadata_does_not_hide_same_package_neighbor_password():
    sql = sql_for(declaration(METADATA_NAME, SCHEME) + declaration("password", VALUE))
    assert_finding(collect(sql), VALUE, sql)


def test_metadata_exclusion_is_not_a_sys_owner_or_utl_smtp_package_suppression():
    sql = sql_for(declaration(METADATA_NAME, SCHEME) + declaration("password", VALUE), name="OWNED_MAIN")
    assert_finding(collect(sql, owner="QA", name="OWNED_MAIN"), VALUE, sql, owner="QA", name="OWNED_MAIN")
