from __future__ import annotations

import json
from types import SimpleNamespace

from redposture_core.inventory_adapters import zabbix


class Pool:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.calls = []

    def request_once(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        status, payload = next(self.replies)
        if isinstance(payload, dict) and payload.get("id") == 1:
            payload = {**payload, "id": json.loads(kwargs["body"])["id"]}
        body = json.dumps(payload).encode() if not isinstance(payload, bytes) else payload
        return SimpleNamespace(
            status=status, body=body, error=None, truncated=False, json=lambda: json.loads(body), headers={}
        )


def rpc(result=None, *, error=None, request_id=1):
    doc = {"jsonrpc": "2.0", "id": request_id}
    if error is not None:
        doc["error"] = error
    else:
        doc["result"] = result
    return doc


def denied():
    return rpc(error={"code": -32602, "message": "Not authorized"})


def test_host_gate_accepts_token_before_reusing_it_for_count_only_sources():
    pool = Pool(
        [
            (200, rpc("7.4.2")),
            (200, denied()),
            (200, rpc("3")),
            (200, rpc("0")),
            (200, rpc("2")),
        ]
    )
    found = zabbix.inspect("https://host/zabbix/", pool, token="secret-token")
    assert found == {
        "product": "zabbix",
        "status": "identified",
        "product_version": "7.4.2",
        "auth": {"status": "accepted"},
        "auth_required": True,
        "auth_required_evidence": {"source": "POST host.get", "reason": "anonymous_access_denied"},
        "inventory": {"hosts": 3, "templates": 0, "hostgroups": 2},
        "sources": {
            "zabbix_api": "allowed",
            "zabbix_host_inventory": "allowed",
            "zabbix_template_inventory": "allowed",
            "zabbix_hostgroup_inventory": "allowed",
        },
    }
    assert pool.calls[0][2]["headers"] == {"Content-Type": "application/json-rpc"}
    assert pool.calls[1][2]["headers"] == {"Content-Type": "application/json-rpc"}
    assert pool.calls[2][2]["headers"]["Authorization"] == "Bearer secret-token"
    assert pool.calls[3][2]["headers"]["Authorization"] == "Bearer secret-token"
    assert pool.calls[4][2]["headers"]["Authorization"] == "Bearer secret-token"
    requests = [json.loads(call[2]["body"]) for call in pool.calls]
    assert [(r["method"], r["params"]) for r in requests[1:]] == [
        ("host.get", {"countOutput": True}),
        ("host.get", {"countOutput": True}),
        ("template.get", {"countOutput": True}),
        ("hostgroup.get", {"countOutput": True}),
    ]
    assert "secret-token" not in repr(found)


def test_username_password_login_waits_for_vendor_auth_denial_and_logs_out() -> None:
    session = "fixture-zabbix-session-never-output"
    pool = Pool(
        [
            (200, rpc("7.0.32")),
            (200, denied()),
            (200, rpc(session, request_id=3)),
            (200, rpc("1")),
            (200, rpc("0")),
            (200, rpc("2")),
            (200, rpc(True, request_id=99)),
        ]
    )

    found = zabbix.inspect("https://host", pool, token=None, username="fixture-reader", password="input-only-password")

    assert found["status"] == "identified" and found["product_version"] == "7.0.32"
    assert found["auth"] == {"status": "accepted"}
    assert found["inventory"] == {"hosts": 1, "templates": 0, "hostgroups": 2}
    assert found["sources"]["session_cleanup"] == "allowed"
    requests = [json.loads(call[2]["body"]) for call in pool.calls]
    assert [request["method"] for request in requests] == [
        "apiinfo.version",
        "host.get",
        "user.login",
        "host.get",
        "template.get",
        "hostgroup.get",
        "user.logout",
    ]
    assert requests[2]["params"] == {"username": "fixture-reader", "password": "input-only-password"}
    assert "Authorization" not in pool.calls[2][2]["headers"]
    assert all(pool.calls[index][2]["headers"].get("Authorization") == f"Bearer {session}" for index in (3, 4, 5, 6))
    assert "input-only-password" not in repr(found) and session not in repr(found)


def test_username_password_is_not_used_for_public_host_metadata() -> None:
    pool = Pool([(200, rpc("7.0.32")), (200, rpc("0")), (200, rpc("1")), (200, rpc("0"))])

    found = zabbix.inspect("https://host", pool, token=None, username="reader", password="secret")

    assert found["auth"] == {"status": "unknown"}
    assert found["inventory"] == {"hosts": 0, "templates": 1, "hostgroups": 0}
    assert [json.loads(call[2]["body"])["method"] for call in pool.calls] == [
        "apiinfo.version",
        "host.get",
        "template.get",
        "hostgroup.get",
    ]
    assert all("Authorization" not in call[2]["headers"] for call in pool.calls)


def test_failed_zabbix_password_login_is_rejected_without_using_a_session() -> None:
    invalid = rpc(
        error={"code": -32602, "message": "Login name or password is incorrect."},
        request_id=3,
    )
    pool = Pool([(200, rpc("7.0.32")), (200, denied()), (200, invalid), (200, rpc(0)), (200, rpc(0))])

    found = zabbix.inspect("https://host", pool, token=None, username="reader", password="wrong-secret")

    assert found["auth"] == {"status": "rejected"}
    assert found["sources"]["zabbix_host_inventory"] == "denied"
    assert found["inventory"] == {"templates": 0, "hostgroups": 0}
    assert len(pool.calls) == 5
    assert all("Authorization" not in call[2]["headers"] for call in pool.calls)
    assert "wrong-secret" not in repr(found)


def test_zabbix_login_proof_is_kept_when_role_denies_host_inventory() -> None:
    session = "fixture-limited-zabbix-session"
    no_host_permission = rpc(
        error={
            "code": -32500,
            "message": "Application error.",
            "data": 'No permissions to call "host.get".',
        }
    )
    pool = Pool(
        [
            (200, rpc("7.0.32")),
            (200, denied()),
            (200, rpc(session, request_id=3)),
            (200, no_host_permission),
            (200, rpc("0")),
            (200, rpc("1")),
            (200, rpc(True, request_id=99)),
        ]
    )

    found = zabbix.inspect("https://host", pool, token=None, username="limited", password="fixture-pass")

    assert found["auth"] == {"status": "accepted"}
    assert found["sources"]["zabbix_host_inventory"] == "denied"
    assert found["sources"]["session_cleanup"] == "allowed"
    assert found["inventory"] == {"templates": 0, "hostgroups": 1}
    assert pool.calls[3][2]["headers"]["Authorization"] == f"Bearer {session}"
    assert all("Authorization" not in pool.calls[index][2]["headers"] for index in (4, 5))
    assert pool.calls[6][2]["headers"]["Authorization"] == f"Bearer {session}"
    assert session not in repr(found) and "fixture-pass" not in repr(found)


def test_anonymous_zero_counts_are_present():
    pool = Pool([(200, rpc("7.0.0")), (200, rpc("0")), (200, rpc(2)), (200, rpc(0))])
    found = zabbix.inspect("https://host", pool, token=None)
    assert found["auth"] == {"status": "anonymous"}
    assert found["inventory"] == {"hosts": 0, "templates": 2, "hostgroups": 0}
    assert found["sources"]["zabbix_host_inventory"] == "allowed"
    assert found["sources"]["zabbix_template_inventory"] == "allowed"
    assert found["sources"]["zabbix_hostgroup_inventory"] == "allowed"
    assert len(pool.calls) == 4
    assert all("Authorization" not in call[2]["headers"] for call in pool.calls)


def test_public_counts_do_not_validate_a_supplied_token():
    pool = Pool([(200, rpc("7.0.0")), (200, rpc("0")), (200, rpc(2)), (200, rpc(0))])
    found = zabbix.inspect("https://host", pool, token="not-used-token")
    assert found["auth"] == {"status": "unknown"}
    assert found["inventory"] == {"hosts": 0, "templates": 2, "hostgroups": 0}
    assert len(pool.calls) == 4
    assert all("Authorization" not in call[2]["headers"] for call in pool.calls)


def test_unverified_host_token_does_not_get_retried_on_other_methods():
    pool = Pool([(200, rpc("7.0.0")), (200, denied()), (200, denied()), (200, rpc("4")), (200, rpc("1"))])
    found = zabbix.inspect("https://host", pool, token="single-token")
    assert found["product"] == "zabbix" and found["status"] == "identified"
    assert found["auth"]["status"] == "unknown"
    assert found["sources"]["zabbix_host_inventory"] == "denied"
    assert found["sources"]["zabbix_template_inventory"] == "allowed"
    assert found["sources"]["zabbix_hostgroup_inventory"] == "allowed"
    assert found["inventory"] == {"templates": 4, "hostgroups": 1}
    assert pool.calls[2][2]["headers"]["Authorization"] == "Bearer single-token"
    assert all("Authorization" not in call[2]["headers"] for call in pool.calls[3:])


def test_public_host_does_not_validate_token_and_other_methods_stay_anonymous():
    pool = Pool([(200, rpc("7.0.0")), (200, rpc("1")), (200, rpc("2")), (200, rpc("3"))])
    found = zabbix.inspect("https://host", pool, token="unused-token")
    assert found["auth"]["status"] == "unknown"
    assert found["inventory"] == {"hosts": 1, "templates": 2, "hostgroups": 3}
    assert all("Authorization" not in call[2]["headers"] for call in pool.calls)


def test_unclassified_template_method_error_stays_unknown():
    invalid_params = rpc(error={"code": -32602, "message": "Invalid params."})
    pool = Pool([(200, rpc("7.0.0")), (200, rpc("1")), (200, invalid_params), (200, rpc("2"))])
    found = zabbix.inspect("https://host", pool, token=None)
    assert found["product"] == "zabbix"
    assert found["inventory"] == {"hosts": 1, "hostgroups": 2}
    assert found["sources"]["zabbix_template_inventory"] == "unknown"
    assert found["sources"]["zabbix_hostgroup_inventory"] == "allowed"


def test_vendor_application_error_requires_an_exact_method_denial():
    for detail, state in (
        ('No permissions to call "template.get".', "denied"),
        ('No permissions to call "hostgroup.get".', "unknown"),
        ("System error occurred.", "unknown"),
    ):
        failure = rpc(error={"code": -32500, "message": "Application error.", "data": detail})
        pool = Pool([(200, rpc("7.0.32")), (200, denied()), (200, rpc("1")), (200, failure), (200, rpc("1"))])
        found = zabbix.inspect("https://host", pool, token="one-token")
        assert found["auth"] == {"status": "accepted"}
        assert found["sources"]["zabbix_template_inventory"] == state
        assert found["inventory"] == {"hosts": 1, "hostgroups": 1}


def test_generic_or_malformed_version_does_not_identify_or_call_inventory_methods():
    for payload in (
        {"jsonrpc": "2.0", "result": "7.4.2", "id": 9},
        {"result": "7.4.2"},
        {"jsonrpc": "2.0", "result": "nginx", "id": 1},
    ):
        pool = Pool([(200, payload)])
        found = zabbix.inspect("https://host", pool, token=None)
        assert found["status"] == "unverified" and found["product"] is None
        assert len(pool.calls) == 1


def test_version_only_host_failure_keeps_api_source_unverified():
    pool = Pool([(200, rpc("7.0.0")), (200, rpc("1.0"))])
    found = zabbix.inspect("https://host", pool, token=None)
    assert found["status"] == "unverified" and found["inventory"] == {}
    assert found["sources"] == {
        "zabbix_api": "unknown",
        "zabbix_host_inventory": "unknown",
        "zabbix_template_inventory": "unknown",
        "zabbix_hostgroup_inventory": "unknown",
    }
    assert len(pool.calls) == 2


def test_http_denial_does_not_become_identity_without_vendor_json_rpc_evidence():
    pool = Pool([(200, rpc("7.0.0")), (403, {})])
    found = zabbix.inspect("https://host", pool, token="one-token")
    assert found["status"] == "unverified" and found["product"] is None
    assert found["sources"]["zabbix_api"] == "unknown"
    assert found["sources"]["zabbix_host_inventory"] == "denied"
    assert len(pool.calls) == 2
