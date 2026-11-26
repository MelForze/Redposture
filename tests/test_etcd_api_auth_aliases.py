"""exact per-API aliases using existing stage_etcd reply models."""

from __future__ import annotations

import pytest

from redposture_core.modules.etcd import actions


@pytest.mark.parametrize(
    "case,version,v2,auth,range_reply,expected,root_gate",
    [
        ("v3-enabled", "3.5.14", (404, ""), (200, '{"enabled":true}'), None, {"v2": None, "v3": True}, True),
        (
            "v3-range-open",
            "3.5.14",
            (404, ""),
            (500, "auth status disabled by gateway"),
            (200, '{"count":"8"}'),
            {"v2": None, "v3": False},
            False,
        ),
        ("v3-unavailable", "3.5.14", (404, ""), (500, "oops"), (500, "oops"), {"v2": None, "v3": None}, None),
        (
            "mixed-open-wins",
            "3.5.14",
            (200, '{"node":{"dir":true,"nodes":[]}}'),
            (200, '{"enabled":true}'),
            None,
            {"v2": False, "v3": True},
            False,
        ),
        (
            "v2-open",
            "2.3.8",
            (200, '{"node":{"dir":true,"nodes":[{"key":"/a","value":"1"}]}}'),
            None,
            None,
            {"v2": False, "v3": None},
            False,
        ),
        ("v2-gated", "2.3.8", (401, "authentication required"), None, None, {"v2": True, "v3": None}, True),
        (
            "v3-disabled-count-unknown",
            "3.5.14",
            (404, ""),
            (200, '{"enabled":false}'),
            (200, '{"count":[]}'),
            {"v2": None, "v3": False},
            False,
        ),
    ],
    ids=lambda value: value if isinstance(value, str) and not value.startswith("{") else None,
)
def test_per_api_auth_aliases_keep_supported_gate_and_root_aggregate(
    monkeypatch, case, version, v2, auth, range_reply, expected, root_gate
):
    calls = []

    def request(_host, _port, method, path, _timeout, *, payload=None):
        calls.append((method, path, payload))
        if path == "/version":
            return 200, '{"etcdserver":"' + version + '"}'
        if path == "/v2/keys?recursive=true":
            return v2
        if path == "/v3/auth/status":
            assert auth is not None
            return auth
        if path == "/v3/kv/range":
            assert range_reply is not None
            assert payload == {"key": "AA==", "range_end": "AA==", "count_only": True}
            return range_reply
        raise AssertionError((case, method, path))

    monkeypatch.setattr(actions, "_http_json_request", request)
    record = actions._audit_etcd_host(
        host="qa.invalid",
        port=2379,
        timeout=1,
        retries=0,
        show_keys=False,
        dump_keys=False,
        query_key=None,
    )
    assert record["is_etcd"] is True
    assert record["api_auth_required"] == expected
    assert record["auth_required"] is root_gate
    assert not record.get("credential_attempts")
    assert not any(path == "/v3/auth/authenticate" for _method, path, _payload in calls)
    assert len(calls) == 2 + (auth is not None) + (range_reply is not None)
    if case == "v3-disabled-count-unknown":
        assert record["key_count"] is None
