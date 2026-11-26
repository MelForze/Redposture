"""Local artifact removal does not prove cleanup of an unknown remote driver."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import unquote, urlparse

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.spark import execution


@pytest.mark.parametrize("reply", ["lost", "exception", "server_error", "missing_id"])
def test_ambiguous_submission_keeps_cleanup_unresolved_and_never_replays(monkeypatch, reply):
    calls = []
    artifacts = []

    def api(_ctx, _record, _module, method, path, body=None, **_kwargs):
        calls.append((method, path))
        artifacts.append(Path(unquote(urlparse(body["appResource"]).path)))
        assert path == "/v1/submissions/create" and method == "POST"
        if reply == "exception":
            raise ConnectionResetError("submission acknowledgement lost")
        if reply == "lost":
            return HttpResponse(None, b"", {}, error="submission acknowledgement lost")
        if reply == "server_error":
            return HttpResponse(503, b"{}", {})
        return HttpResponse(200, b'{"success":true}', {})

    monkeypatch.setattr(execution, "api", api)
    ctx = SimpleNamespace(args=SimpleNamespace(execute="printf value", execute_timeout=1.0, execute_max_bytes=4096))
    state = SimpleNamespace(execution=None)
    record = {"is_spark": True, "status": "open_no_auth", "surface": "submission_rest"}
    first = execution.collect(ctx, record, state)
    second = execution.collect(ctx, record, state)
    assert first["execution"] is second["execution"]
    output = first["execution"]
    assert first["execute_verified"] is False and output["executed"] is False
    assert output["exit_code"] is None and output["cleanup"] == "failed"
    assert "submission ID unknown" in output["cleanup_error"]
    assert calls == [("POST", "/v1/submissions/create")]
    assert artifacts and all(not p.exists() for p in artifacts)


@pytest.mark.parametrize("status", [400, 401, 403, 404, 405, 429])
def test_definitively_rejected_submission_needs_only_local_artifact_cleanup(monkeypatch, status):
    calls = []
    artifacts = []

    def api(_ctx, _record, _module, method, path, body=None, **_kwargs):
        calls.append((method, path))
        artifacts.append(Path(unquote(urlparse(body["appResource"]).path)))
        return HttpResponse(status, json.dumps({"success": False}).encode(), {})

    monkeypatch.setattr(execution, "api", api)
    ctx = SimpleNamespace(args=SimpleNamespace(execute="printf value", execute_timeout=1.0, execute_max_bytes=4096))
    state = SimpleNamespace(execution=None)
    record = {"is_spark": True, "status": "open_no_auth", "surface": "submission_rest"}
    output = execution.collect(ctx, record, state)["execution"]
    assert output["executed"] is False and output["cleanup"] == "complete"
    assert not output.get("cleanup_error")
    assert calls == [("POST", "/v1/submissions/create")]
    assert artifacts and all(not p.exists() for p in artifacts)
