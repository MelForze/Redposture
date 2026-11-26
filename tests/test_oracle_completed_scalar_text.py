"""UNEXECUTED RED draft: a completed SQL literal is a known text scalar.

This QA file is outside tests/ and does not define the future helper/API.
Root may execute it after review. Artificial large returned-source fixtures
qualify parser behavior only; they are not native Oracle compiler examples.
"""

from __future__ import annotations

import hashlib

import pytest

from redposture_core.discovery_engine import _scan_portioned_value
from redposture_core.discovery_values import DiskBackedText
from tests.test_oracle_discover import _collect
from tests.test_oracle_stored_sources import DATABASE, OWNER, Client, context, source_rows

PLACE = '$.catalog.FREEPDB1["SYS.ALL_SOURCE"].QA.MAIN.PROCEDURE.text'
FAMILY = "oracle.stored_program_sources"
INNER_SECRET = "owned-inner-json-secret!42"


def text(value):
    return "".join(value.iter_text_chunks()) if isinstance(value, DiskBackedText) else value


def sql_for(value, *, label="ordinary", close=True):
    # A quote in returned text is represented by the SQL doubled quote,
    # independently of JSON/XML interpretation of the decoded scalar.
    head = "PROCEDURE MAIN AS\nBEGIN\n  configure(" + label + " => '"
    return head + value.replace("'", "''") + ("');\nEND;\n" if close else "")


def collect(sql):
    client = Client({"SYS.ALL_SOURCE": source_rows(sql)})
    record = _collect(client, schema=OWNER, implicit=True, discover_ctx=context())
    assert all(call[1] == {"owner": OWNER} for call in client.calls)
    assert client.closed == [call[0] for call in client.calls]
    return record["content_discovery"]


def complete(report):
    row = next(item for item in report["sources"] if item["id"] == FAMILY)
    assert row["requested"] == 1 and row["read"] == 1
    assert row["complete"] is True and row["denied"] == 0
    assert row["unsupported"] is False
    assert report["partial_reasons"] == []
    assert report["status"] == "complete"


def exact_location(finding, sql, *, derived_json=False):
    if derived_json:
        assert str(finding["object_path"]).startswith(PLACE)
    else:
        assert finding["object_path"] == PLACE
    loc = finding["locations"][0]
    assert loc["database"] == DATABASE and loc["owner"] == OWNER
    assert loc["catalogue"] == "SYS.ALL_SOURCE" and loc["column"] == "TEXT"
    assert loc["object_name"] == "MAIN" and loc["object_type"] == "PROCEDURE"
    assert loc["literal_kind"] == "literal"
    assert sql[loc["literal_start_char"]] == "'"
    assert sql[loc["literal_end_char"] - 1] == "'"


@pytest.mark.parametrize(
    "value",
    ["{", "[a-z]+", '{"type":', "<password>", "<password>abc", '<resource name="'],
)
def test_closed_neutral_sql_scalar_does_not_claim_a_json_or_xml_source(value):
    report = collect(sql_for(value))
    complete(report)
    assert list(report["findings"]) == []


@pytest.mark.parametrize("value", ['{"example":', "<password>", '<resource name="'])
@pytest.mark.parametrize("style", ["line", "block"])
def test_closed_sql_comment_does_not_claim_an_incomplete_structured_source(value, style):
    body = "-- " + value + "\n" if style == "line" else "/*" + value + "*/\n"
    report = collect("PROCEDURE MAIN AS\nBEGIN\n" + body + "NULL; END;\n")
    source = next(row for row in report["sources"] if row["id"] == FAMILY)
    assert source["read"] == 1 and source["complete"] is True
    assert report["partial_reasons"] == []
    assert list(report["findings"]) == []


@pytest.mark.parametrize(
    "value",
    ['{"owned-opaque-pass!42', '["owned-opaque-pass!42', "<password>owned-full-pass!42"],
)
def test_sensitive_lexical_label_keeps_full_punctuation_rich_value(value):
    sql = sql_for(value, label="password")
    report = collect(sql)
    complete(report)
    found = [f for f in report["findings"] if text(f["value"]) == value]
    assert len(found) == 1
    assert found[0]["type"] == "password"
    assert "sensitive_field" in found[0]["detectors"]
    assert found[0]["fingerprint"] == hashlib.sha256(value.encode()).hexdigest()
    exact_location(found[0], sql)


@pytest.mark.parametrize("large", [False, True])
def test_real_embedded_json_still_preserves_nested_sensitive_field(large):
    padding = (',\n"notes": [' + ",\n".join('"ordinary text"' for _ in range(6000)) + "]") if large else ""
    value = '{"password":"' + INNER_SECRET + '"' + padding + "}"
    sql = sql_for(value)
    report = collect(sql)
    complete(report)
    found = [f for f in report["findings"] if text(f["value"]) == INNER_SECRET]
    assert len(found) == 1
    assert found[0]["type"] == "password"
    assert str(found[0]["object_path"]).endswith(".password")
    assert found[0]["fingerprint"] == hashlib.sha256(INNER_SECRET.encode()).hexdigest()
    exact_location(found[0], sql, derived_json=True)


@pytest.mark.parametrize("prefix", ['{"ordinary": ', "<resource "])
def test_large_neutral_completed_scalar_uses_same_text_policy(prefix):
    value = prefix + ("ordinary text\n" * 6000)
    assert len(value.encode()) > 65_536
    report = collect(sql_for(value))
    complete(report)
    assert list(report["findings"]) == []


def test_large_labelled_completed_scalar_retains_exact_disk_value_and_place():
    value = '{"HEAD-λ\n' + ("x" * 79 + "\n") * 900 + "TAIL-owned!42"
    assert len(value.encode()) > 65_536
    sql = sql_for(value, label="password")
    report = collect(sql)
    complete(report)
    found = [f for f in report["findings"] if f["fingerprint"] == hashlib.sha256(value.encode()).hexdigest()]
    assert len(found) == 1
    assert isinstance(found[0]["value"], DiskBackedText), (
        "the scalar must retain a disk lease, not a truncated/inline replacement"
    )
    assert text(found[0]["value"]) == value
    assert found[0]["value"].byte_length == len(value.encode())
    exact_location(found[0], sql)


def test_unclosed_sql_literal_stays_incomplete_without_a_fabricated_secret():
    report = collect(sql_for("{owned-unclosed-pass!42", label="password", close=False))
    row = next(item for item in report["sources"] if item["id"] == FAMILY)
    assert row["complete"] is False
    assert any("unclosed_sql_literal" in reason for reason in report["partial_reasons"])
    assert list(report["findings"]) == []


@pytest.mark.parametrize("value,reason", [("{", "invalid_json"), ("<password>abc", "unterminated_xml_secret")])
def test_generic_default_dispatch_keeps_declared_format_incomplete_contract(value, reason):
    matches, _size, covered = _scan_portioned_value(value, "$.ordinary", 65_536)
    try:
        assert covered is False
        assert getattr(matches, "incomplete_reason", None) == reason
    finally:
        close = getattr(matches, "close", None)
        if callable(close):
            close()
