"""Effective script-check flags are direct typed config properties."""

import json
from pathlib import Path

import pytest

from redposture_core.modules.consul import actions


@pytest.mark.parametrize("configured", [False, True, None, "false", 0])
def test_actual_agent_config_ignores_nested_node_metadata(monkeypatch, configured):
    payload = json.loads(Path("tests/consul-native-agent-self.fixture.json").read_text())
    own = payload["DebugConfig"]
    own["EnableLocalScriptChecks"] = configured
    own["EnableRemoteScriptChecks"] = configured
    metadata = {"EnableLocalScriptChecks": "true", "EnableRemoteScriptChecks": "true"}
    payload["DebugConfig"] = {"NodeMeta": metadata, **{k: v for k, v in own.items() if k != "NodeMeta"}}
    monkeypatch.setattr(actions._THREAD_LOCAL_LIFECYCLE, "state", None, raising=False)
    monkeypatch.setattr(actions, "_consul_get_json_any", lambda *_a, **_k: (200, payload, None, False, False))
    result = actions._agent_self_probe("qa.invalid", 8500, 1, scheme="http", insecure=False)
    expected = configured if type(configured) is bool else None
    assert result["local_script_checks"] is expected
    assert result["remote_script_checks"] is expected
    assert result["payload"]["DebugConfig"]["NodeMeta"] == metadata
