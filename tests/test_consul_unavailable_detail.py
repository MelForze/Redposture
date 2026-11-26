"""Unavailable API replies keep their full cause without becoming denials."""

from __future__ import annotations

import json
from typing import Any

import pytest

from redposture_core.modules.consul import actions


@pytest.mark.parametrize("endpoint", ["identity", "agent"])
@pytest.mark.parametrize("model", ["text", "json"])
def test_unavailable_verifier_and_agent_config_keep_complete_reply_cause(monkeypatch, endpoint, model):
    tail = "upstream unavailable details " * 25 + "EXACT-CAUSE-END"
    body: Any = tail if model == "text" else {"error": {"cause": tail, "retryable": True}}
    calls = []

    def get(_host, _port, path, _timeout, **kwargs):
        calls.append((path, kwargs.get("headers")))
        return 503, body, None, False, False

    monkeypatch.setattr(actions, "_consul_get_json_any", get)
    monkeypatch.setattr(actions._THREAD_LOCAL_LIFECYCLE, "state", None, raising=False)
    headers = {"X-Consul-Token": "candidate"}
    probe = actions._acl_token_self_probe if endpoint == "identity" else actions._agent_self_probe
    result = probe("qa.invalid", 8500, 1, scheme="http", insecure=False, headers=headers)
    assert result["status"] == 503 and result["ok"] is None
    assert tail in result["error"] and "503" in result["error"]
    assert calls == [("/v1/acl/token/self" if endpoint == "identity" else "/v1/agent/self", headers)]
    assert "\x1b" not in json.dumps(result)
    if endpoint == "identity":
        assert result["accessor_id"] is None
    else:
        assert result["local_script_checks"] is None and result["remote_script_checks"] is None
