"""Unrun raw agent-self caller draft using the pinned1.17.3 response schema.

Config is the documented subset (Version here); DebugConfig is actual runtime
configuration; Meta is a separate string metadata map. Reordering JSON keys is
a controlled representation change, not claimed natural native response order.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from redposture_core.modules.consul import actions


def native_payload():
    """Local QA draft asset; preserve this sibling fixture when scheduling it."""
    return json.loads(Path(__file__).with_name("consul-native-agent-self.fixture.json").read_text())


@pytest.mark.parametrize("configured", [False, True])
@pytest.mark.parametrize("metadata_first", [False, True])
def test_script_config_comes_from_runtime_config_not_same_named_node_metadata(monkeypatch, configured, metadata_first):
    payload = native_payload()
    meta = {
        **payload["Meta"],
        "EnableLocalScriptChecks": str(not configured).lower(),
        "EnableRemoteScriptChecks": str(not configured).lower(),
    }
    payload["DebugConfig"].update(EnableLocalScriptChecks=configured, EnableRemoteScriptChecks=configured)
    payload["Meta"] = meta
    if metadata_first:
        payload = {"Meta": meta, **{key: value for key, value in payload.items() if key != "Meta"}}
    calls = []

    def get(*args, **kwargs):
        calls.append((args[2], kwargs))
        return 200, payload, None, False, False

    monkeypatch.setattr(actions._THREAD_LOCAL_LIFECYCLE, "state", None, raising=False)
    monkeypatch.setattr(actions, "_consul_get_json_any", get)
    actual = actions._agent_self_probe("qa.invalid", 8500, 1, scheme="http", insecure=False)
    assert actual["ok"] is True and actual["version"] == "1.17.3"
    assert actual["local_script_checks"] is configured
    assert actual["remote_script_checks"] is configured
    assert len(calls) == 1 and calls[0][0] == "/v1/agent/self"
    assert actual["payload"] == payload


@pytest.mark.parametrize("configured", [False, True])
def test_runtime_config_alone_preserves_both_boolean_values(monkeypatch, configured):
    payload = native_payload()
    payload["DebugConfig"].update(EnableLocalScriptChecks=configured, EnableRemoteScriptChecks=configured)
    payload["Meta"] = {}
    monkeypatch.setattr(actions._THREAD_LOCAL_LIFECYCLE, "state", None, raising=False)
    monkeypatch.setattr(actions, "_consul_get_json_any", lambda *_a, **_k: (200, payload, None, False, False))
    actual = actions._agent_self_probe("qa.invalid", 8500, 1, scheme="http", insecure=False)
    assert actual["local_script_checks"] is configured
    assert actual["remote_script_checks"] is configured
