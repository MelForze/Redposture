"""Actual helper/matrix models, not new native/provider evidence."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from redposture_core.modules.consul import actions

MODELS = json.loads((Path(__file__).parent / "fixtures" / "consul-saved-resource-models.json").read_text())
PATHS = {"kv": "/v1/kv/?keys&recurse", "services": "/v1/catalog/services", "agents": "/v1/agent/members"}


@pytest.mark.parametrize("actor", ["anonymous", "management", "invalid", "unavailable"])
@pytest.mark.parametrize("with_token", [False, True], ids=["anonymous-request", "token-request"])
def test_actual_resource_matrix_keeps_each_endpoint_status_count_and_request_actor(monkeypatch, actor, with_token):
    calls = []
    headers = {"X-Consul-Token": "candidate"} if with_token else None

    def read(_host, _port, path, _timeout, **kwargs):
        calls.append((path, kwargs.get("headers")))
        assert kwargs.get("headers") == headers
        if actor == "unavailable":
            return 503, "full-unknown-scope-tail", None, False, False
        row = MODELS[actor][path]
        return row["status"], row["body"], None, False, False

    monkeypatch.setattr(actions, "_consul_get_json_any", read)
    monkeypatch.setattr(actions._THREAD_LOCAL_LIFECYCLE, "state", None, raising=False)
    result = actions._consul_access_matrix("qa.invalid", 8500, 1, scheme="http", insecure=False, headers=headers)
    assert [path for path, _headers in calls] == list(PATHS.values())
    for name, path in PATHS.items():
        scope = result[name]
        status = 503 if actor == "unavailable" else MODELS[actor][path]["status"]
        assert scope["status"] == status
        assert scope["ok"] is (None if actor == "unavailable" else actor != "invalid")
        expected_count = None if actor in {"invalid", "unavailable"} else len(MODELS[actor][path]["body"])
        assert scope["count"] == expected_count
        assert scope["tls_auto_insecure"] is False and scope["insecure_effective"] is False
        if actor == "unavailable":
            assert "full-unknown-scope-tail" in scope["error"]


@pytest.mark.parametrize(
    "status,payload,error,expected",
    [
        (200, {"AccessorID": "native-accessor", "SecretID": "candidate", "Local": False}, None, True),
        (403, "token does not exist: ACL not found", None, False),
        (200, {"AccessorID": "public-identity", "Local": False}, None, None),
        (200, {"AccessorID": "native-accessor", "SecretID": "other"}, None, None),
        (503, "unavailable", None, None),
    ],
)
def test_actual_identity_probe_keeps_typed_native_identity_and_raw_status(
    monkeypatch, status, payload, error, expected
):
    calls = []

    def read(_host, _port, path, _timeout, **kwargs):
        calls.append((path, kwargs.get("headers")))
        return status, payload, error, False, False

    monkeypatch.setattr(actions, "_consul_get_json_any", read)
    monkeypatch.setattr(actions._THREAD_LOCAL_LIFECYCLE, "state", None, raising=False)
    result = actions._acl_token_self_probe(
        "qa.invalid", 8500, 1, scheme="http", insecure=False, headers={"X-Consul-Token": "candidate"}
    )
    assert result["ok"] is expected and result["status"] == status
    assert result["accessor_id"] == ("native-accessor" if expected is True else None)
    assert calls == [("/v1/acl/token/self", {"X-Consul-Token": "candidate"})]
