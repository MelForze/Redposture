"""UNEXECUTED root-RED draft: independent ALL_SOURCE origin identities.

Native26 captured duplicate owner/name/type/LINE1 at origins1/3. These toy
returned definitions use distinct known credentials so origin loss cannot hide
behind identical native wrapped text. No routine or source text is executed.
"""

from __future__ import annotations

import hashlib
import re

import pytest

from tests.test_oracle_discover import _collect
from tests.test_oracle_stored_sources import OWNER, Client, context, family, source_rows

SOURCE_ID = "oracle.stored_program_sources"
BASE = '$.catalog.FREEPDB1["SYS.ALL_SOURCE"].QA.MAIN.PROCEDURE'


def rows(value: str, origin=1, *, missing=False):
    result = source_rows("PROCEDURE MAIN AS\nBEGIN password := '" + value + "'; END;\n")
    for row in result:
        if not missing:
            row["origin_con_id"] = origin
    return result


def collect(client):
    return _collect(client, schema=OWNER, implicit=True, discover_ctx=context())["content_discovery"]


def place(origin):
    return BASE + (".origin_con_id=" + str(origin) if origin is not None else "") + ".text"


def assert_location(location, value, origin):
    assert location["owner"] == OWNER and location["object_name"] == "MAIN"
    assert location["object_type"] == "PROCEDURE"
    assert location["catalogue"] == "SYS.ALL_SOURCE" and location["column"] == "TEXT"
    assert location["object_path"] == place(origin)
    if origin is None:
        assert "origin_con_id" not in location
    else:
        assert type(location["origin_con_id"]) is int and location["origin_con_id"] == origin
    text = "".join(row["text"] for row in rows(value))
    start = text.index("'" + value + "'")
    assert (location["literal_start_char"], location["literal_end_char"]) == (start, start + len(value) + 2)
    assert location["first_line"] == 1 and location["last_line"] == 2


def assert_findings(report, expected):
    actual = list(report["findings"])
    assert sorted(row["value"] for row in actual) == sorted({value for value, _ in expected})
    for finding in actual:
        value = finding["value"]
        wanted = [origin for expected_value, origin in expected if expected_value == value]
        assert finding["fingerprint"] == hashlib.sha256(value.encode()).hexdigest()
        assert finding["object_path"] == place(wanted[0])
        locations = list(finding["locations"])
        assert len(locations) == len(wanted)
        assert finding["occurrence_count"] == len(wanted)
        for origin in wanted:
            matches = [location for location in locations if location.get("origin_con_id") == origin]
            assert len(matches) == 1
            assert_location(matches[0], value, origin)
    source = family(report, SOURCE_ID)
    assert source["requested"] == 1
    assert source["read"] == len(expected) and source["complete"] is True
    assert source["denied"] == 0 and source["unsupported"] is False
    assert report["partial_reasons"] == []


def assert_origin_query(sql):
    normalized = " ".join(sql.lower().split())
    assert "origin_con_id" in normalized.split(" from ", 1)[0]
    partitions = re.findall(r"partition by ([^)]+)", normalized)
    assert len(partitions) == 2
    assert all(
        {part.strip() for part in clause.split(",")} == {"owner", "name", "type", "origin_con_id"}
        for clause in partitions
    )
    assert normalized.rsplit(" order by ", 1)[1] == "owner, name, type, origin_con_id, line"


class NativeShapeClient(Client):
    """Model native analytic metadata before/after origin-aware SELECT."""

    def __init__(self, source):
        super().__init__()
        self.source = source
        self.source_sql = []

    def iter_query_rows(self, sql, params=None, **kwargs):
        if "sys.all_source" in sql.lower():
            self.source_sql.append(sql)
            selected = [dict(row) for row in self.source]
            if "origin_con_id" not in sql.lower():
                # Exact demonstrated defect: collapsing both origins makes
                # COUNT(rows)>MAX(LINE), even when each origin is contiguous.
                last = max(row["line"] for row in selected)
                for row in selected:
                    row.pop("origin_con_id", None)
                    row["source_last_line"], row["source_line_count"] = last, len(selected)
            self.replies["SYS.ALL_SOURCE"] = selected
        yield from super().iter_query_rows(sql, params, **kwargs)


@pytest.mark.parametrize("same_value", [False, True])
def test_two_origins_are_two_complete_definitions_not_interleaved(same_value):
    one = "origin-one!42"
    two = one if same_value else "origin-three!42"
    client = NativeShapeClient(rows(one, 1) + rows(two, 3))
    report = collect(client)
    assert_findings(report, [(one, 1), (two, 3)])
    assert_origin_query(client.source_sql[0])


@pytest.mark.parametrize("origin", [0, 1, 3, "0", "1", "3", "1234567890"])
def test_supported_native_integer_or_canonical_bounded_decimal_origin(origin):
    report = collect(Client({"SYS.ALL_SOURCE": rows("origin-canonical!42", origin)}))
    assert_findings(report, [("origin-canonical!42", int(origin))])


@pytest.mark.parametrize(
    "origin",
    [
        None,
        True,
        False,
        -1,
        "",
        "01",
        " 1",
        "1 ",
        "+1",
        "-1",
        "1.0",
        "1e0",
        "unknown",
        "١",
        "1;select",
        "12345678901",
        1.0,
    ],
)
def test_explicit_unknown_or_malformed_origin_does_not_grant_complete_definition(origin):
    report = collect(Client({"SYS.ALL_SOURCE": rows("origin-invalid!42", origin)}))
    assert list(report["findings"]) == []
    source = family(report, SOURCE_ID)
    assert source["read"] == 0 and source["complete"] is False
    assert source["denied"] == 0
    assert report["partial_reasons"]


def test_legacy_missing_origin_rows_keep_existing_place_and_location():
    report = collect(Client({"SYS.ALL_SOURCE": rows("legacy-origin!42", missing=True)}))
    assert_findings(report, [("legacy-origin!42", None)])


class FallbackClient(Client):
    def __init__(self, attempts):
        super().__init__()
        self.attempts = attempts
        self.source_sql = []
        self.events = []

    def iter_query_rows(self, sql, params=None, **kwargs):
        if "sys.all_source" not in sql.lower():
            yield from super().iter_query_rows(sql, params, **kwargs)
            return
        number = len(self.source_sql)
        self.source_sql.append(sql)
        self.calls.append(("SYS.ALL_SOURCE", dict(params or {}), kwargs))
        self.events.append(("open", number))
        try:
            assert number < len(self.attempts), "unexpected extra source SELECT"
            for value in self.attempts[number]:
                if isinstance(value, BaseException):
                    raise value
                yield value
        finally:
            self.closed.append("SYS.ALL_SOURCE")
            self.events.append(("close", number))


def test_pre_rows_exact_missing_origin_column_retries_legacy_once_after_cursor_close():
    client = FallbackClient(
        [[RuntimeError('ORA-00904: "ORIGIN_CON_ID": invalid identifier')], rows("legacy-fallback!42", missing=True)]
    )
    report = collect(client)
    assert_findings(report, [("legacy-fallback!42", None)])
    assert len(client.source_sql) == 2
    assert_origin_query(client.source_sql[0])
    assert "origin_con_id" not in client.source_sql[1].lower()
    assert client.events == [("open", 0), ("close", 0), ("open", 1), ("close", 1)]
    assert all(call[1] == {"owner": OWNER} for call in client.calls)


@pytest.mark.parametrize(
    "message",
    [
        'ORA-00904: "OTHER_COLUMN": invalid identifier',
        "ORA-00904: invalid identifier",
        "ORA-01031: insufficient privileges",
        "ORA-03113: end-of-file on communication channel",
    ],
)
def test_other_column_or_transport_failure_is_not_retried(message):
    client = FallbackClient([[RuntimeError(message)]])
    report = collect(client)
    assert len(client.source_sql) == 1 and client.events == [("open", 0), ("close", 0)]
    assert list(report["findings"]) == []
    assert family(report, SOURCE_ID)["complete"] is False


def test_missing_origin_error_after_rows_does_not_restart_or_lose_completed_definition():
    client = FallbackClient(
        [rows("before-late-error!42", 1) + [RuntimeError('ORA-00904: "ORIGIN_CON_ID": invalid identifier')]]
    )
    report = collect(client)
    assert len(client.source_sql) == 1
    findings = list(report["findings"])
    assert len(findings) == 1 and findings[0]["value"] == "before-late-error!42"
    assert_location(list(findings[0]["locations"])[0], "before-late-error!42", 1)
    assert family(report, SOURCE_ID)["read"] == 1 and family(report, SOURCE_ID)["complete"] is False


def test_failed_legacy_retry_stops_after_exactly_two_closed_cursors():
    error = RuntimeError('ORA-00904: "ORIGIN_CON_ID": invalid identifier')
    client = FallbackClient([[error], [error]])
    report = collect(client)
    assert len(client.source_sql) == 2
    assert client.events == [("open", 0), ("close", 0), ("open", 1), ("close", 1)]
    assert list(report["findings"]) == [] and family(report, SOURCE_ID)["complete"] is False
