"""Finite existing-SQL/catalogue coverage leaves; no malformed COUNT model."""

from __future__ import annotations

import pytest

from redposture_core.clients.oracle import OracleClientError
from redposture_core.scheduler import NestedSchedulerCancelled
from tests.test_oracle_capability_evidence import FIELDS, client, collect


@pytest.mark.parametrize(
    "flag,field",
    [
        ("show_users", "can_list_users"),
        ("show_tables", "can_list_tables"),
        ("hashes", "can_read_hashes"),
        ("dblink_check", "can_list_dblinks"),
    ],
)
@pytest.mark.parametrize("case", ["complete_empty", "denied", "unavailable"])
def test_catalogue_complete_leaf_is_local_coverage_not_access_boolean(monkeypatch, flag, field, case):
    reason = "ORA-01031: insufficient privileges" if case == "denied" else "connection reset - full-tail"

    def query(_sql):
        if case != "complete_empty":
            raise OracleClientError(reason)
        return []

    peer, _calls = client(monkeypatch, query)
    result = collect(peer, **{flag: True})
    evidence = result["capability_evidence"][field]
    assert evidence["complete"] is (case == "complete_empty")
    assert result["capabilities"][field] is (True if case == "complete_empty" else False if case == "denied" else None)
    assert result["capability_evidence"]["can_query"]["complete"] is True
    if case != "complete_empty":
        assert reason in evidence["error"]
    if field == "can_list_tables":
        if case == "complete_empty":
            assert evidence["observed_count"] == 0
        else:
            assert "observed_count" not in evidence


def test_optional_not_requested_complete_false_does_not_deny_the_operation(monkeypatch):
    peer, calls = client(monkeypatch)
    result = collect(peer)
    assert all(
        result["capability_evidence"][field]["state"] == "not_requested"
        and result["capability_evidence"][field]["complete"] is False
        and result["capabilities"][field] is None
        for field in FIELDS
    )
    assert result["capability_evidence"]["can_query"]["complete"] is True
    assert result["privesc_findings"] == [] and not calls


def test_failed_context_query_complete_is_false_not_completed_zero(monkeypatch):
    reason = "connection timeout - preserved-context-tail"
    peer, _calls = client(monkeypatch, context_error=reason)
    result = collect(peer)
    assert result["capability_evidence"]["can_query"]["complete"] is False
    assert result["capabilities"]["can_query"] is None
    assert reason in result["capability_evidence"]["can_query"]["error"]


@pytest.mark.parametrize("value", [0, 2])
def test_configured_readonly_privilege_sql_keeps_its_actual_count_and_completed_suite(monkeypatch, value):
    peer, calls = client(monkeypatch, lambda _sql: [{"result": value}])
    result = collect(peer, privesc_check=True)
    assert len(result["privesc_findings"]) == len(calls) > 0
    assert all(
        row["count"] == value and row["result"] is (value > 0) and row["error"] is None
        for row in result["privesc_findings"]
    )
    assert result["capability_evidence"]["can_privesc_check"]["complete"] is True
    assert result["capabilities"]["can_privesc_check"] is True


@pytest.mark.parametrize(
    "reason,expected", [("ORA-01031: insufficient privileges", False), ("connection reset - preserved-tail", None)]
)
def test_unavailable_privilege_count_is_null_with_incomplete_suite(monkeypatch, reason, expected):
    def fail(_sql):
        raise OracleClientError(reason)

    peer, _calls = client(monkeypatch, fail)
    result = collect(peer, privesc_check=True)
    assert result["capabilities"]["can_privesc_check"] is expected
    assert result["capability_evidence"]["can_privesc_check"]["complete"] is False
    assert all(
        row["count"] is None and row["result"] is None and reason in row["error"] for row in result["privesc_findings"]
    )


def test_privilege_cancelled_suite_retains_completed_counts_without_claiming_complete(monkeypatch):
    values = iter([0, 2])

    def respond(_sql):
        try:
            return [{"result": next(values)}]
        except StopIteration:
            raise NestedSchedulerCancelled("privilege suite cancelled - full-tail") from None

    peer, calls = client(monkeypatch, respond)
    partial = {}
    with pytest.raises(NestedSchedulerCancelled):
        collect(peer, privesc_check=True, partial_state=partial)
    result = partial["interrupted"]("privilege suite cancelled - full-tail")
    assert len(calls) == 3
    assert [row["count"] for row in result["privesc_findings"]] == [0, 2]
    assert [row["result"] for row in result["privesc_findings"]] == [False, True]
    assert result["capability_evidence"]["can_privesc_check"]["complete"] is False
    assert result["capabilities"]["can_privesc_check"] is None


@pytest.mark.parametrize(
    "prefix,error",
    [(False, None), (True, None), (True, "connection reset - stream-tail"), (False, "connection reset - stream-tail")],
)
def test_streamed_observed_count_is_exact_local_prefix_not_catalogue_total(monkeypatch, prefix, error):
    peer, _calls = client(monkeypatch)

    def tables(*_a, **_k):
        if prefix:
            yield {"owner": "QA", "table_name": "FIRST"}
            yield {"owner": "QA", "table_name": "SECOND"}
        if error:
            raise OracleClientError(error)

    monkeypatch.setattr(peer, "iter_tables", tables)
    result = collect(peer, discover=True, show_tables=True)
    try:
        evidence = result["capability_evidence"]["can_list_tables"]
        assert evidence["observed_count"] == len(result["tables"]) == (2 if prefix else 0)
        assert evidence["complete"] is (error is None)
        assert result["capabilities"]["can_list_tables"] is (True if prefix or error is None else None)
        if error:
            assert error in evidence["error"]
    finally:
        result["tables"].finish()
        result["rows"].finish()
