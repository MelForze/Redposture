"""Reuse of existing bounded Nomad inventory contexts."""

from __future__ import annotations

import pytest

from redposture_core.modules.nomad import actions
from tests.test_expansion_http_token_inventory import context, reply


@pytest.mark.parametrize("case", ["empty", "cap", "unavailable", "not_requested"])
def test_own_nodes_partial_is_operation_coverage_not_a_grant(monkeypatch, case):
    rows = [{"ID": str(n)} for n in range(5001)] if case == "cap" else []
    calls = []

    def get(*args, **_kwargs):
        calls.append(args[2])
        return reply({}, 503) if case == "unavailable" else reply(rows)

    monkeypatch.setattr(actions, "_get", get)
    result = actions.data_record(
        context(show_nodes=case != "not_requested"), {"api_endpoint": "http://qa.invalid", "token_valid": True}
    )
    if case == "not_requested":
        assert "nodes_partial" not in result and not calls
        return
    assert calls == ["/v1/nodes"]
    assert result["nodes_partial"] is (case != "empty")
    if case == "empty":
        assert result["nodes"] == [] and result["nodes_access"] == "allowed"
        assert result["inventory_status"] == "complete"
    elif case == "cap":
        assert result["nodes"] == rows[:5000] and result["nodes_error"] == "item limit"
        assert result["nodes_access"] == "allowed" and result["inventory_status"] == "partial"
    else:
        assert result["nodes_access"] == "unknown" and result["nodes_error"]
        assert "nodes" not in result and result["inventory_status"] == "unavailable"
