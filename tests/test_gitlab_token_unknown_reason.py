"""Unknown token verdict must retain HTTP/schema evidence and full diagnostics."""

from types import SimpleNamespace

import pytest

from redposture_core.modules.gitlab import actions


@pytest.mark.parametrize("status", [200, 403, 429, 502, 503])
def test_unknown_token_keeps_status_and_complete_api_message(monkeypatch, status):
    message = "controlled identity response " + "x" * 400 + "-full-tail"
    events = []
    monkeypatch.setattr(actions, "_api_get_json", lambda *_args, **_kwargs: (status, {"message": message}, {}, None))
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=443,
        args=SimpleNamespace(timeout=1),
        credential=SimpleNamespace(token="synthetic-token"),
        lifecycle_state=actions.GitLabLifecycleState(),
        debug_emit=events.append,
    )
    result = actions.authenticate_gitlab(
        ctx, {"host": ctx.host, "port": ctx.port, "https": True}, {"project_filters": []}
    )
    assert result["token_valid"] is None and result["status"] == "detected"
    reason = result["token_projects_error"]
    assert str(status) in reason and "/api/v4/user" in reason and message in reason
    assert events == ["gitlab token verification unavailable reason=" + reason]


def test_unknown_token_keeps_full_transport_error(monkeypatch):
    error = "wire read failed " + "x" * 400 + "-full-tail"
    events = []
    monkeypatch.setattr(actions, "_api_get_json", lambda *_args, **_kwargs: (0, None, {}, error))
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=443,
        args=SimpleNamespace(timeout=1),
        credential=SimpleNamespace(token="synthetic-token"),
        lifecycle_state=actions.GitLabLifecycleState(),
        debug_emit=events.append,
    )
    result = actions.authenticate_gitlab(
        ctx, {"host": ctx.host, "port": ctx.port, "https": True}, {"project_filters": []}
    )
    assert result["token_valid"] is None and result["token_projects_error"] == error
    assert events == ["gitlab token verification unavailable reason=" + error]
