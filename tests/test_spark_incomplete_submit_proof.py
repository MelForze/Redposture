"""No task is launched: the existing probe contains the action field only."""

from __future__ import annotations

import json

import pytest

from redposture_core.clients.http_api import HttpResponse
from tests.test_spark import STATUS, actions, context


@pytest.mark.parametrize("status", [400, 401, 403])
@pytest.mark.parametrize("fault", ["error", "truncated"])
def test_incomplete_submit_probe_cannot_prove_parser_or_denial(status, fault):
    body = {
        "action": "ErrorResponse",
        "serverSparkVersion": "3.5.1",
        "message": "Malformed request: Validation of message CreateSubmissionRequest failed!",
    }
    response = HttpResponse(
        status,
        json.dumps(body).encode(),
        {},
        error="probe read failed full tail" if fault == "error" else None,
        truncated=fault == "truncated",
    )
    ctx = context(
        {"/v1/submissions/status/redposture-probe": (200, STATUS), "POST /v1/submissions/create": response},
        probe_submit=True,
    )
    prior = actions().detect_record(ctx)
    result = actions().data_record(ctx, prior)
    assert result["is_spark"] is True and result["surface"] == "submission_rest"
    assert result["submit_access"] == "unverified"
    assert result["submit_parser_reachable"] is None
    assert result["submit_probe"]["execution"] is False
    posts = [call for call in ctx.lifecycle_state.http.calls if call[0] == "POST"]
    assert len(posts) == 1 and json.loads(posts[0][2]["body"]) == {"action": "CreateSubmissionRequest"}
    assert posts[0][2]["retries"] == 0 and posts[0][2]["replay_safe"] is False
