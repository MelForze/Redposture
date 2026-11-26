"""UNEXECUTED extra contracts for root's completed-text opt-in.

No production/test edits or runtime by preparer. Root owns execution. The
large scalar/path inputs are controlled reader models, not native SQL claims.
"""

from __future__ import annotations

import hashlib
import time

import pytest

from redposture_core import discovery_engine as engine
from redposture_core.discovery_values import DiskBackedText
from tests.test_oracle_completed_scalar_text import collect, complete, exact_location, sql_for


def text(value):
    return "".join(value.iter_text_chunks()) if isinstance(value, DiskBackedText) else value


def disk(value):
    result = DiskBackedText()
    result.append_text(value)
    result.finish()
    return result


def release(matches, *borrowed):
    skip = {id(value) for value in borrowed}
    seen = set()
    for match in matches:
        for value in (match.value, match.object_path):
            if isinstance(value, DiskBackedText) and id(value) not in seen | skip:
                seen.add(id(value))
                value.close()


def test_borrowed_disk_sensitive_scalar_cannot_finish_after_expired_deadline():
    value = "{HEAD-" + "a" * 70_000 + "-TAIL!42"
    with disk(value) as source:
        matches, _size, covered = engine._scan_portioned_value(
            source,
            "$.catalog.value",
            65_536,
            _completed_text=True,
            _field_name="password",
            _deadline=time.monotonic() - 1,
        )
        try:
            assert covered is False
            assert getattr(matches, "incomplete_reason", None) == "discover_time"
            assert list(matches) == []
            assert text(source) == value, "the caller still owns the borrowed completed scalar"
        finally:
            release(matches, source)


def test_disk_backed_place_survives_syntax_rejection_and_text_fallback():
    expected_place = "$.catalog." + "p" * 70_000
    secret = "owned-fallback-full-place!42"
    value = '{"ordinary":0}\npassword="' + secret + '"\n'
    with disk(expected_place) as path:
        matches, _size, covered = engine._scan_portioned_value(
            value,
            path,
            65_536,
            _completed_text=True,
        )
        try:
            assert covered is True
            found = [match for match in matches if text(match.value) == secret]
            assert found
            assert all(text(match.object_path) == expected_place for match in found)
            assert all("object at 0x" not in text(match.object_path) for match in found)
            assert text(path) == expected_place
        finally:
            release(matches, path)


@pytest.mark.parametrize("length", [5_000, 70_000])
def test_closed_long_xml_value_is_retained_before_an_unrelated_incomplete_tag(length):
    secret = "OwnXml!42-" + "a" * length
    value = "<password>" + secret + "</password><unfinished "
    sql = sql_for(value)
    report = collect(sql)
    complete(report)
    found = [finding for finding in report["findings"] if text(finding["value"]) == secret]
    assert len(found) == 1, "falling back to the bounded scalar regex must not erase a completed long XML value"
    assert found[0]["fingerprint"] == hashlib.sha256(secret.encode()).hexdigest()
    assert found[0]["occurrence_count"] == 1
    assert str(found[0]["object_path"]).endswith(".text.password")
    exact_location(found[0], sql, derived_json=True)


@pytest.mark.parametrize(
    "value",
    ['{"password":"inner-owned!42"}', "<password>inner-owned!42</password>"],
)
def test_sensitive_outer_sql_label_does_not_select_only_an_inner_candidate(value):
    sql = sql_for(value, label="password")
    report = collect(sql)
    complete(report)
    found = [finding for finding in report["findings"] if text(finding["value"]) == value]
    assert len(found) == 1, "confirmation must retain the known whole scalar instead of the first embedded candidate"
    assert found[0]["fingerprint"] == hashlib.sha256(value.encode()).hexdigest()
    assert found[0]["type"] == "password"
    exact_location(found[0], sql)


@pytest.mark.parametrize("failure,reason", [(OSError, "storage_failure"), (TimeoutError, "discover_time")])
def test_fallback_fault_keeps_first_pass_completed_value_and_exact_failure_reason(monkeypatch, failure, reason):
    secret = "owned-completed-before-fallback!42"
    value = "<password>" + secret + "</password><unfinished "
    original = engine._scan_text_chunks

    def fault_only_during_fallback(*args, **kwargs):
        if kwargs.get("_xml") is False:
            raise failure("owned injected fallback fault after completed first-pass evidence")
        return original(*args, **kwargs)

    monkeypatch.setattr(engine, "_scan_text_chunks", fault_only_during_fallback)
    matches, _size, covered = engine._scan_portioned_value(
        value,
        "$.catalog.value",
        65_536,
        _completed_text=True,
    )
    try:
        assert covered is False
        assert getattr(matches, "incomplete_reason", None) == reason
        found = [match for match in matches if text(match.value) == secret]
        assert found, "a failure in the fallback cannot revoke already completed first-pass findings"
        assert all(text(match.object_path) == "$.catalog.value.password" for match in found)
    finally:
        release(matches)
