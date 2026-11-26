"""Exact Jenkins latest/optional-partial aliases, not Nomad evidence."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core.modules.jenkins import actions
from tests.test_jenkins_native_state_evidence import SOURCES, collect, reply


@pytest.mark.parametrize(
    "case,expected",
    [
        ("empty", "allowed"),
        ("denied", "denied"),
        ("rate", "unknown"),
        ("transport", "unknown"),
        ("truncated_denial", "unknown"),
    ],
)
def test_latest_jobs_access_is_current_own_response_not_retained_catalogue(monkeypatch, case, expected):
    response = {
        "empty": reply({"jobs": []}),
        "denied": reply({}, 403),
        "rate": reply({}, 429),
        "transport": reply({}, 0, error="connection reset - complete-tail"),
        "truncated_denial": reply({}, 403, truncated=True),
    }[case]
    record = collect(monkeypatch, SOURCES[0], response, prior={"jobs_latest_access": "allowed", "jobs_count": 99})
    assert record["jobs_latest_access"] == expected
    assert record["jobs_access"] == expected
    assert record.get("jobs_count") == (0 if case == "empty" else None)
    if case != "empty":
        assert record["jobs_error_detail"]
    assert "job_discovery_partial" not in record  # Ordinary --show-jobs is not discover.


@pytest.mark.parametrize("requested", [False, True])
def test_optional_discovery_partial_absence_is_not_false_or_denied(monkeypatch, requested):
    calls = []
    monkeypatch.setattr(actions, "_client", lambda _ctx: object())
    monkeypatch.setattr(actions, "_get", lambda *_args, **_kwargs: calls.append(_args[2]) or reply({"jobs": []}))
    ctx = SimpleNamespace(args=SimpleNamespace(show_jobs=requested, discover=requested))
    result = actions.data_record(ctx, {"api_endpoint": "http://qa.invalid"})
    try:
        assert "job_discovery_partial" not in result
        if requested:
            assert result["jobs_latest_access"] == "allowed" and result["jobs_count"] == 0
            assert result["content_discovery"]["status"] == "complete"
            assert len(calls) == 1
        else:
            assert "jobs_latest_access" not in result and not calls
    finally:
        for value in result.values():
            close = getattr(value, "close", None)
            if callable(close):
                close()
