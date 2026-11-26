"""Known RM product identity survives incomplete resource/probe responses."""

from __future__ import annotations

import json

import pytest

from redposture_core.clients.http_api import HttpResponse
from tests.test_yarn_module import actions, context


@pytest.mark.parametrize("status", [200, 401, 403])
@pytest.mark.parametrize("fault", ["error", "truncated"])
def test_incomplete_apps_response_never_proves_auth_configuration(status, fault):
    response = HttpResponse(
        status,
        b'{"apps":null}',
        {},
        error="apps read failed" if fault == "error" else None,
        truncated=fault == "truncated",
    )
    ctx = context({"/ws/v1/cluster/apps?limit=1": response})
    result = actions().detect_record(ctx)
    assert result["is_yarn"] is True and result["cluster_state"] == "STARTED"
    assert result["apps_access"] == "unknown" and result["auth_required"] is None
    assert ctx.lifecycle_state.http.calls == [("GET", "/ws/v1/cluster/info"), ("GET", "/ws/v1/cluster/apps?limit=1")]


@pytest.mark.parametrize("status", [200, 401, 403])
@pytest.mark.parametrize("fault", ["error", "truncated"])
def test_incomplete_allocation_probe_preserves_independent_completed_apps_read(status, fault):
    data = {"application-id": "application_1234_0001", "maximum-resource-capability": {"memory": 1024, "vCores": 1}}
    response = HttpResponse(
        status,
        json.dumps(data).encode(),
        {},
        error="allocation read failed" if fault == "error" else None,
        truncated=fault == "truncated",
    )
    ctx = context({"/ws/v1/cluster/apps/new-application": response}, probe_submit=True)
    prior = actions().detect_record(ctx)
    result = actions().data_record(ctx, prior)
    assert result["is_yarn"] is True
    assert result["apps_access"] == "allowed" and result["auth_required"] is False
    assert result["allocation_access"] == "unverified"
    assert result["submit_probe"]["submitted"] is result["submit_probe"]["executed"] is False
    assert "application_id" not in result["submit_probe"]
    assert [call for call in ctx.lifecycle_state.http.calls if call[0] == "POST"] == [
        ("POST", "/ws/v1/cluster/apps/new-application")
    ]
