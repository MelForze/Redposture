"""Anonymous access metadata keeps protected gates and excludes redirected proof."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from redposture_core import wazuh_live
from redposture_core.clients.http_api import HttpResponse
from redposture_core.wazuh_dashboard import read_dashboard


def response(value, status=200, *, redirected=False):
    return HttpResponse(
        status=status,
        headers={},
        body=json.dumps(value).encode(),
        redirect_history=("https://login.invalid/",) if redirected else (),
    )


class Pool:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.calls = []

    def request_once(self, method, url, **options):
        self.calls.append((method, url, options))
        return next(self.replies)


def manager_info(status=200, *, redirected=False):
    value = {"data": {"affected_items": [{"version": "4.14.11"}]}} if status == 200 else {}
    return response(value, status, redirected=redirected)


def manager_agents(status=200, *, redirected=False):
    value = {"data": {"total_affected_items": 0}} if status == 200 else {}
    return response(value, status, redirected=redirected)


@pytest.mark.parametrize(
    "info_status,agents_status,required", [(401, 200, True), (200, 401, True), (200, 200, False), (401, 403, True)]
)
def test_manager_any_protected_gate_takes_precedence(info_status, agents_status, required):
    pool = Pool(
        [
            response({"title": "Wazuh API", "api_version": "4.14.11"}),
            manager_info(info_status),
            manager_agents(agents_status),
        ]
    )
    row = wazuh_live._manager("https://manager.invalid", pool, None, None)
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "anonymous"
    assert row["auth_required"] is required
    source = (
        "GET /manager/info" if info_status in (200, 401) and agents_status != 401 else "GET /agents?limit=1&select=id"
    )
    assert row["auth_required_evidence"]["source"] == source
    assert [call[1].removeprefix("https://manager.invalid") for call in pool.calls] == [
        "/",
        "/manager/info",
        "/agents?limit=1&select=id",
    ]


@pytest.mark.parametrize("source,status", [("info", 200), ("agents", 200), ("info", 401), ("agents", 401)])
def test_manager_redirected_response_does_not_establish_auth_requirement(source, status):
    info = manager_info(status, redirected=True) if source == "info" else response({})
    agents = manager_agents(status, redirected=True) if source == "agents" else response({})
    pool = Pool([response({"title": "Wazuh API", "api_version": "4.14.11"}), info, agents])
    row = wazuh_live._manager("https://manager.invalid", pool, None, None)
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "anonymous"
    assert row["auth_required"] is None
    assert "auth_required_evidence" not in row
    assert len(pool.calls) == 3


@pytest.mark.parametrize("status", [200, 401])
def test_indexer_redirected_health_is_not_auth_requirement_proof(status):
    pool = Pool(
        [
            response({"version": {"number": "2.19.0", "distribution": "opensearch"}}),
            response({"status": "green", "number_of_nodes": 1}, status, redirected=True),
        ]
    )
    row = wazuh_live._indexer("https://indexer.invalid", pool, None, None)
    assert row["auth"]["status"] == "anonymous"
    assert row["auth_required"] is None
    assert "auth_required_evidence" not in row
    assert len(pool.calls) == 2


def test_indexer_redirected_anonymous_identity_denial_does_not_establish_requirement():
    pool = Pool(
        [
            response({"version": {"number": "2.19.0", "distribution": "opensearch"}}),
            response({"user_name": "reader"}),
            response({}, 401, redirected=True),
            response({"status": "green", "number_of_nodes": 1}),
        ]
    )
    row = wazuh_live._indexer("https://indexer.invalid", pool, "reader", "pass")
    assert row["auth"]["status"] == "unknown"
    assert row["auth_required"] is None
    assert "auth_required_evidence" not in row
    assert len(pool.calls) == 3


@pytest.mark.parametrize(
    "status_denied,redirected_status,anonymous_status,redirected_anonymous,required",
    [
        (True, False, 200, False, True),
        (False, False, 200, True, None),
        (False, False, 401, True, None),
        (True, True, 200, True, None),
    ],
)
def test_dashboard_requirement_preserves_clean_gate_and_ignores_redirected_proof(
    status_denied, redirected_status, anonymous_status, redirected_anonymous, required
):
    status = {"statuses": [{"id": "plugin:wazuh@4.14.11"}]}
    login = HttpResponse(
        status=200,
        headers={"Set-Cookie": "owned=session; Path=/"},
        body=json.dumps({"user_name": "reader"}).encode(),
    )
    pool = Pool(
        [
            response({} if status_denied else status, 401 if status_denied else 200, redirected=redirected_status),
            login,
            response({"user_name": "reader"}),
            response(status),
            response(
                {"user_name": "guest"} if anonymous_status == 200 else {},
                anonymous_status,
                redirected=redirected_anonymous,
            ),
            response({}),
        ]
    )
    row = read_dashboard("https://dashboard.invalid", pool, "reader", "pass")
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "accepted"
    assert row["auth_required"] is required
    if required:
        assert row["auth_required_evidence"]["source"] == "GET /api/status"
    else:
        assert "auth_required_evidence" not in row
    assert len(pool.calls) == 6


def test_unidentified_dashboard_denial_does_not_invent_requirement():
    pool = Pool([response({}, 401)])
    row = read_dashboard("https://foreign.invalid", pool, None, None)
    assert row["status"] == "unverified"
    assert row["auth_required"] is None
    assert len(pool.calls) == 1


@pytest.mark.parametrize("authenticated_requirement", [None, False])
def test_auto_authenticated_manager_retains_anonymous_requirement_provenance(monkeypatch, authenticated_requirement):
    evidence = {"source": "GET /manager/info", "reason": "anonymous_access_denied"}

    def manager(base, pool, username, password):
        result = {
            "surface": "manager",
            "status": "identified",
            "auth": {"status": "accepted" if username else "anonymous"},
            "auth_required": authenticated_requirement if username else True,
        }
        if username is None:
            result["auth_required_evidence"] = evidence
        return result

    monkeypatch.setitem(wazuh_live._READERS, "manager", manager)
    monkeypatch.setattr(wazuh_live, "HttpSessionPool", lambda **options: SimpleNamespace(close=lambda: None))
    args = SimpleNamespace(
        surface="auto", username="reader", password="pass", timeout=1, insecure=False, tls_ca=None, enum_cve=False
    )
    row = wazuh_live._audit("https://manager.invalid", args, None)
    assert row["auth"]["status"] == "accepted"
    assert row["auth_required"] is True
    assert row["auth_required_evidence"] == evidence
