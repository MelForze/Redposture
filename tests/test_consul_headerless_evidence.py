"""Header stripping is not evidence that a real Consul agent is absent."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from redposture_core.modules.consul import actions


def agent_self() -> dict[str, Any]:
    return {
        "Config": {"Version": "1.17.3", "Datacenter": "dc1", "NodeName": "qa-agent"},
        "Member": {
            "Name": "qa-agent",
            "Addr": "127.0.0.1",
            "Port": 8301,
            "Status": 1,
            "Tags": {"role": "consul", "dc": "dc1", "build": "1.17.3:009041f8"},
        },
    }


@pytest.mark.parametrize("members_status", [403, 404, 503])
def test_agent_self_confirms_headerless_consul_when_members_unavailable(monkeypatch, members_status):
    requested = []

    def request(_host, _port, method, path, _timeout, **_kwargs):
        requested.append((method, path))
        status, body = {
            "/v1/status/leader": (200, "127.0.0.1:8300"),
            "/v1/status/peers": (200, ["127.0.0.1:8300"]),
            "/v1/agent/members": (members_status, {}),
            "/v1/agent/self": (200, agent_self()),
        }[path]
        return status, json.dumps(body).encode(), {}, None, False, False

    monkeypatch.setattr(actions, "_request_with_tls_fallback", request)
    result = actions._probe_consul_scheme("localhost", 8500, 1, preferred_scheme="http", allow_scheme_fallback=False)
    assert result[:5] == (True, "http", False, False, "127.0.0.1:8300")
    assert requested == [
        ("GET", path) for path in ("/v1/status/leader", "/v1/status/peers", "/v1/agent/members", "/v1/agent/self")
    ]


@pytest.mark.parametrize(
    "path,bad",
    [
        (("Config", "Version"), {"Version": "1.17.3"}),
        (("Config", "Version"), ""),
        (("Config", "NodeName"), "other-node"),
        (("Config", "Datacenter"), "other-dc"),
        (("Member", "Tags", "role"), "nomad"),
        (("Member", "Tags", "build"), None),
        (("Member", "Port"), True),
        (("Member", "Status"), False),
        (("Member", "Name"), ""),
        (("Member", "Addr"), ""),
    ],
)
def test_self_fingerprint_rejects_confusable_or_inconsistent_fields(path, bad):
    payload = copy.deepcopy(agent_self())
    target = payload
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = bad
    assert not actions._looks_like_consul_self_payload(200, json.dumps(payload).encode())


@pytest.mark.parametrize(
    "status,payload",
    [
        (403, agent_self()),
        (503, agent_self()),
        (200, {}),
        (200, {"config": {"Version": {"Version": "1.17.3"}}, "member": {"Tags": {"role": "nomad"}}}),
        (200, {"Config": agent_self()["Config"]}),
        (200, [agent_self()]),
    ],
)
def test_self_fingerprint_requires_success_and_specific_schema(status, payload):
    assert not actions._looks_like_consul_self_payload(status, json.dumps(payload).encode())
