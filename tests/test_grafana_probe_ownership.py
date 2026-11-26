"""Temporary-probe cleanup must never operate on an unowned returned datasource.

Only local HTTP fixtures run. The POST's generated name is the ownership
correlation; a foreign name or bool masquerading as numeric ID is not proof.
"""

from __future__ import annotations

import json

import pytest

from redposture_core.modules.grafana import actions


@pytest.mark.parametrize(
    "case",
    ["foreign_name_and_uid", "boolean_id", "missing_name", "conflicting_name", "conflicting_id", "unlinked_uid"],
)
def test_unowned_or_invalid_create_result_never_probes_or_deletes_returned_resource(monkeypatch, case):
    calls = []
    created_name = []

    def request(_host, _port, path, _timeout, *, method="GET", headers=None, data=None):
        calls.append((method, path))
        if method == "POST":
            assert path == "/api/datasources"
            submitted = json.loads(data)
            created_name.append(submitted["name"])
            assert submitted["name"].startswith("redposture-egress-")
            if case == "foreign_name_and_uid":
                returned = {"id": 712, "uid": "foreign-owned-by-someone-else", "name": "unrelated-datasource"}
                assert returned["name"] != submitted["name"]
            elif case == "boolean_id":
                returned = {"id": True, "name": submitted["name"]}
            elif case == "missing_name":
                returned = {"id": 712, "uid": "uncorrelated"}
            elif case == "conflicting_name":
                return 200, json.dumps({"name": submitted["name"], "datasource": {"id": 712, "name": "foreign"}}), {}
            elif case == "conflicting_id":
                return 200, json.dumps({"id": 713, "datasource": {"id": 712, "name": submitted["name"]}}), {}
            else:
                return 200, json.dumps({"uid": "unlinked", "datasource": {"id": 712, "name": submitted["name"]}}), {}
            return 200, json.dumps({"datasource": returned}), {}
        # Record possible unsafe follow-ups without issuing any real request.
        return 200, "qa_metric 1\n" if method == "GET" else "", {}

    monkeypatch.setattr(actions, "_http_request", request)
    result = actions._run_temp_prometheus_check("qa.invalid", 3000, 1, None, "http://owned.qa.invalid:9090/metrics")
    assert len(created_name) == 1
    assert calls == [("POST", "/api/datasources")], "uncorrelated datasource response cannot authorize proxy or DELETE"
    assert result["create_ok"] is False
    assert result["probe_ok"] is result["cleanup_ok"] is None
    assert result["create_error"]


def test_matching_owned_create_result_preserves_probe_and_cleanup(monkeypatch):
    calls = []
    submitted_name = []

    def request(_host, _port, path, _timeout, *, method="GET", headers=None, data=None):
        calls.append((method, path))
        if method == "POST":
            payload = json.loads(data)
            submitted_name.append(payload["name"])
            return 200, json.dumps({"datasource": {"id": 17, "uid": "owned-qa-id", "name": payload["name"]}}), {}
        if method == "GET":
            assert path == "/api/datasources/proxy/uid/owned-qa-id/metrics"
            return 200, "qa_metric 1\n", {}
        assert method == "DELETE" and path == "/api/datasources/uid/owned-qa-id"
        return 200, "", {}

    monkeypatch.setattr(actions, "_http_request", request)
    result = actions._run_temp_prometheus_check("qa.invalid", 3000, 1, None, "http://owned.qa.invalid:9090/metrics")
    assert len(submitted_name) == 1 and submitted_name[0].startswith("redposture-egress-")
    assert result["create_ok"] is result["probe_ok"] is result["cleanup_ok"] is True
    assert result["datasource_id"] == 17 and result["datasource_uid"] == "owned-qa-id"
    assert [method for method, _ in calls] == ["POST", "GET", "DELETE"]


@pytest.mark.parametrize(
    "payload,expected",
    [
        ({"name": "owned-name", "id": 17}, (17, None)),
        ({"name": "owned-name", "uid": "owned-uid"}, (None, "owned-uid")),
        ({"datasource": {"name": "owned-name", "id": 17, "uid": "owned-uid"}}, (17, "owned-uid")),
        (
            {"name": "owned-name", "id": 17, "datasource": {"name": "owned-name", "id": 17, "uid": "owned-uid"}},
            (17, "owned-uid"),
        ),
    ],
)
def test_correlated_legacy_id_and_modern_uid_create_shapes(payload, expected):
    assert actions._extract_create_payload(json.dumps(payload), expected_name="owned-name") == expected
