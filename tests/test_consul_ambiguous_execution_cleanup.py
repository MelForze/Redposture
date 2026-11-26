"""A lost register response cannot make the temporary check disappear."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from redposture_core.modules.consul import execution


def _context():
    ctx = SimpleNamespace(args=SimpleNamespace(execute="printf complete", execute_timeout=1.0, execute_max_bytes=4096))
    state = SimpleNamespace(
        host="consul.test", port=8500, scheme="http", insecure=False, auth_headers=None, execution=None
    )
    record = {"is_consul": True, "status": "open_no_auth", "rce": True}
    return ctx, state, record


@pytest.mark.parametrize("lost", ["response", "exception", "server_error"])
def test_lost_register_response_cleans_only_own_check_without_replay(monkeypatch, lost):
    registrations = []

    def register(*args, **_kwargs):
        registrations.append(args[4])
        # Model an applied write whose acknowledgement was lost.
        if lost == "exception":
            raise ConnectionResetError("register acknowledgement lost")
        return (None if lost == "response" else 503), None, "register acknowledgement lost"

    monkeypatch.setattr(execution.actions, "_consul_put_json", register)
    cleanup = Mock(return_value=(204, None))
    monkeypatch.setattr(execution.actions, "_consul_put_no_body", cleanup)
    poll = Mock(side_effect=AssertionError("ambiguous registration must not run another command or poll"))
    monkeypatch.setattr(execution.actions, "_consul_get_checks", poll)
    ctx, state, record = _context()
    first = execution.collect(ctx, record, state)
    second = execution.collect(ctx, record, state)
    output = first["execution"]
    assert output is second["execution"]
    assert len(registrations) == 1 and first["execute_verified"] is False
    assert output["executed"] is False and output["exit_code"] is None
    assert output["error"] == "register acknowledgement lost"
    assert output["cleanup"] == "complete"
    cleanup.assert_called_once()
    assert cleanup.call_args.args[2] == "/v1/agent/check/deregister/" + registrations[0]["ID"]
    assert registrations[0]["ID"].startswith("redposture-exec-")
    poll.assert_not_called()


@pytest.mark.parametrize("status", [400, 401, 403, 404, 405, 429])
def test_definitively_rejected_registration_has_no_resource_to_delete(monkeypatch, status):
    register = Mock(return_value=(status, None, None))
    cleanup = Mock(side_effect=AssertionError("rejected registration must not delete a check"))
    monkeypatch.setattr(execution.actions, "_consul_put_json", register)
    monkeypatch.setattr(execution.actions, "_consul_put_no_body", cleanup)
    ctx, state, record = _context()
    output = execution.collect(ctx, record, state)["execution"]
    assert output["executed"] is False and output["cleanup"] == "not_needed"
    register.assert_called_once()
    cleanup.assert_not_called()


def test_ambiguous_registration_cleanup_failure_keeps_original_error(monkeypatch):
    monkeypatch.setattr(
        execution.actions, "_consul_put_json", Mock(return_value=(None, None, "register response lost"))
    )
    cleanup = Mock(return_value=(403, "cleanup permission denied"))
    monkeypatch.setattr(execution.actions, "_consul_put_no_body", cleanup)
    ctx, state, record = _context()
    output = execution.collect(ctx, record, state)["execution"]
    assert output["executed"] is False and output["cleanup"] == "failed"
    assert output["error"] == "register response lost"
    assert output["cleanup_error"] == "cleanup permission denied"
    cleanup.assert_called_once()
