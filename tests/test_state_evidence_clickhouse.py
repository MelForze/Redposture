"""ClickHouse executable capability needs correlated, complete command proof."""

from types import SimpleNamespace

import pytest

from redposture_core.modules.clickhouse import actions
from redposture_core.shell_capture import CommandResult

MARKER = "redposture_exec_probe_" + "a" * 24
CASES = [
    (CommandResult(stdout=MARKER.encode(), exit_code=0), True),
    (CommandResult(stdout=b"ok", exit_code=0), None),
    (CommandResult(stdout=b"", exit_code=0), None),
    (CommandResult(stdout=("echo " + MARKER).encode(), exit_code=0), None),
    (CommandResult(stdout=b"redposture_exec_probe_other", exit_code=0), None),
    (CommandResult(stdout=MARKER.encode(), exit_code=1), None),
    (CommandResult(stdout=MARKER.encode(), exit_code=None), None),
    (CommandResult(stdout=MARKER.encode(), exit_code=False), None),
    (CommandResult(stdout=MARKER.encode(), exit_code=0, outcome_unknown=True), None),
    (CommandResult(stdout=MARKER.encode(), exit_code=0, capture_truncated=True), None),
    (CommandResult(error="Code: 497. Not enough privileges"), False),
    (CommandResult(error="HTTP 503: not enough privileges", outcome_unknown=True), None),
    (CommandResult(error="connection timed out", outcome_unknown=True), None),
]


@pytest.mark.parametrize("command_result,expected", CASES)
def test_execute_capability_does_not_accept_successful_empty_or_foreign_rows(monkeypatch, command_result, expected):
    monkeypatch.setattr(actions.secrets, "token_hex", lambda size: "a" * (size * 2))
    monkeypatch.setattr(actions, "_query_database_names", lambda *_a, **_k: (["default"], None))
    monkeypatch.setattr(actions, "_query_show_grants", lambda *_a, **_k: (["GRANT USAGE ON *.*"], None))
    monkeypatch.setattr(actions, "_query_rows", lambda *_a, **_k: ([], None))
    calls = []

    def run(_session, command, **kwargs):
        calls.append((command, kwargs))
        return command_result

    monkeypatch.setattr(actions, "_run_execute_command_bytes", run)
    _read, execute, _admin, _count, _names, reason = actions._collect_capabilities(SimpleNamespace())
    assert execute is expected
    assert len(calls) == 1
    assert MARKER in calls[0][0]
    assert calls[0][1]["max_bytes"] == 4096
    if expected is None:
        assert reason


def test_not_requested_execute_probe_is_neither_false_nor_an_active_request(monkeypatch):
    monkeypatch.setattr(actions, "_query_database_names", lambda *_a, **_k: (["default"], None))
    monkeypatch.setattr(actions, "_query_show_grants", lambda *_a, **_k: (["GRANT USAGE ON *.*"], None))
    monkeypatch.setattr(actions, "_query_rows", lambda *_a, **_k: ([], None))
    monkeypatch.setattr(actions, "_run_execute_command_bytes", lambda *_a, **_k: pytest.fail("unrequested command"))
    assert actions._collect_capabilities(SimpleNamespace(), probe_execute=False)[1] is None
