"""Wazuh default-pair isolation and service configuration discovery."""

from __future__ import annotations

import io
import json
from types import SimpleNamespace
from typing import Any

from redposture_core import wazuh_live
from redposture_core.cli_args import parse_args
from redposture_core.clients.http_session import HttpResponse
from redposture_core.inventory_credentials import _DEFAULT_PAIRS
from redposture_core.inventory_output import write_json


def response(value, status=200):
    return HttpResponse(status=status, headers={}, body=json.dumps(value).encode())


def test_wazuh_default_pairs_keep_all_individual_results(monkeypatch, capsys):
    calls = []

    def manager(base, pool, user, password, **kwargs):
        calls.append((user, password))
        return {
            "surface": "manager",
            "status": "identified",
            "product": "wazuh.manager",
            "product_version": "4.14.11",
            "auth": {"status": "accepted" if len(calls) % 2 else "rejected"},
            "inventory": {"visible_agent_count": len(calls)},
        }

    monkeypatch.setitem(wazuh_live._READERS, "manager", manager)
    monkeypatch.setattr(wazuh_live, "HttpSessionPool", lambda **_: SimpleNamespace(close=lambda: None))
    value = parse_args(["wazuh", "-t", "https://wazuh.invalid", "--surface", "manager", "--defcreds", "-f", "json"])
    assert wazuh_live.run_wazuh(value, None) == 0
    rows = json.loads(capsys.readouterr().out)["targets"]
    assert calls == list(_DEFAULT_PAIRS["wazuh"])
    assert len(rows) == len(calls)
    assert [row["inventory"]["visible_agent_count"] for row in rows] == list(range(1, len(calls) + 1))
    assert [
        (row["credential_attempts"][0]["username"], row["credential_attempts"][0]["password"]) for row in rows
    ] == calls


def test_auto_can_identify_authenticated_manager_when_public_root_denies(monkeypatch, capsys):
    calls = []

    def manager(base, pool, user, password):
        calls.append((user, password))
        if user is None:
            return {"surface": "manager", "status": "unverified", "auth": {"status": "unknown"}}
        return {
            "surface": "manager",
            "status": "identified",
            "product": "wazuh.manager",
            "product_version": "4.14.11",
            "auth": {"status": "accepted"},
        }

    monkeypatch.setitem(wazuh_live._READERS, "manager", manager)
    monkeypatch.setitem(
        wazuh_live._READERS,
        "dashboard",
        lambda *_: (_ for _ in ()).throw(AssertionError("confirmed manager tried dashboard login")),
    )
    monkeypatch.setattr(wazuh_live, "HttpSessionPool", lambda **_: SimpleNamespace(close=lambda: None))
    value = parse_args(["wazuh", "-t", "https://wazuh.invalid", "-u", "analyst", "-p", "pass", "-f", "json"])
    assert wazuh_live.run_wazuh(value, None) == 0
    row = json.loads(capsys.readouterr().out)["targets"][0]
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "accepted"
    assert calls == [(None, None), ("analyst", "pass")]


def test_manager_discover_uses_verified_session_and_ignores_masked_values():
    calls = []

    class Pool:
        timeout = 1

        def request_once(self, method, url, **kwargs):
            calls.append((method, url, kwargs.get("headers")))
            if "/security/user/authenticate?" in url:
                return response({"data": {"token": "owned-session"}})
            if url.endswith("/security/users/me"):
                return response({"data": {"affected_items": [{"username": "analyst"}]}})
            if url.endswith("/manager/info"):
                return response({"data": {"affected_items": [{"version": "4.14.11"}]}})
            if "/agents?" in url:
                return response({"data": {"total_affected_items": 0}})
            return response({"title": "Wazuh API", "api_version": "4.14.11"})

        def request_stream(self, method, url, **kwargs):
            calls.append((method, url, kwargs.get("headers")))
            assert url.endswith("/manager/configuration")
            assert kwargs["headers"]["Authorization"] == "Bearer owned-session"
            assert kwargs["follow_redirects_enabled"] is False
            kwargs["on_response"](200, {"content-type": "application/json"})
            raw = json.dumps(
                {"error": 0, "data": {"password": "wazuh-config-secret-1234", "api_key": "********"}}
            ).encode()
            for i in range(0, len(raw), 13):
                kwargs["on_chunk"](raw[i : i + 13])
            return SimpleNamespace(status=200, error=None, truncated=False)

    row = wazuh_live._manager("https://wazuh.invalid", Pool(), "analyst", "pass", discover=True)
    data = row["content_discovery"]
    assert data["status"] == "complete"
    assert any(item["value"] == "wazuh-config-secret-1234" for item in data["findings"])
    assert not any(item["value"] == "********" for item in data["findings"])
    stream = io.StringIO()
    write_json(stream, {"module": "wazuh", "targets": [row]})
    assert "owned-session" not in stream.getvalue()
    assert calls


def test_wazuh_agent_pages_keep_visible_objects_and_detect_repeated_page():
    from redposture_core.inventory_discovery import new_collector
    from redposture_core.wazuh_inventory import agents

    class Pool:
        timeout = 1

        def __init__(self, *, repeat=False):
            self.urls = []
            self.repeat = repeat

        def request_stream(self, method, url, **kwargs):
            self.urls.append(url)
            number = 0 if self.repeat else (len(self.urls) - 1) * 2
            value = {
                "error": 0,
                "data": {
                    "total_affected_items": 4,
                    "affected_items": [
                        {"id": str(i), "name": f"agent-{i}", "password": "never-enumerate-config"}
                        for i in range(number, number + 2)
                    ],
                },
            }
            kwargs["on_response"](200, {"content-type": "application/json"})
            kwargs["on_chunk"](json.dumps(value).encode())
            return SimpleNamespace(status=200, error=None, truncated=False)

    for repeat, expected in ((False, "complete"), (True, "partial")):
        pool = Pool(repeat=repeat)
        collector = new_collector("wazuh", "https://wazuh.invalid", {"auth": {"status": "accepted"}}, 900)
        records = agents(collector, pool, "https://wazuh.invalid", {})
        assert len(pool.urls) == 2
        assert "offset=0" in pool.urls[0] and "offset=2" in pool.urls[1]
        assert len(records) == (2 if repeat else 4)
        assert all("password" not in item for item in records)
        assert collector.result()["status"] == expected


def test_agent_deadline_after_first_page_preserves_rows_and_marks_source_incomplete(monkeypatch):
    import time

    from redposture_core import wazuh_inventory
    from redposture_core.inventory_discovery import new_collector

    collector = new_collector("wazuh", "https://wazuh.invalid", {"auth": {"status": "accepted"}}, 900)

    class Pool:
        timeout = 1

        def request_stream(self, method, url, **kwargs):
            kwargs["on_response"](200, {"content-type": "application/json"})
            kwargs["on_chunk"](
                json.dumps(
                    {"error": 0, "data": {"total_affected_items": 2, "affected_items": [{"id": "001"}]}}
                ).encode()
            )
            return SimpleNamespace(status=200, error=None, truncated=False)

    original = wazuh_inventory.read_source

    def expire_after_page(*args, **kwargs):
        value = original(*args, **kwargs)
        collector.deadline = time.monotonic() - 1
        return value

    monkeypatch.setattr(wazuh_inventory, "read_source", expire_after_page)
    records = wazuh_inventory.agents(collector, Pool(), "https://wazuh.invalid", {})
    assert [item["id"] for item in records] == ["001"]
    result = collector.result()
    assert result["status"] == "partial"
    source = next(item for item in result["sources"] if item["id"] == "wazuh.agent_inventory")
    assert source["read"] == 1 and source["complete"] is False


def test_index_metadata_deadline_does_not_extend_completed_http_read(monkeypatch):
    import time

    from redposture_core import wazuh_inventory
    from redposture_core.inventory_discovery import new_collector

    collector = new_collector("wazuh", "https://wazuh.invalid", {"auth": {"status": "accepted"}}, 900)

    class Pool:
        timeout = 1

        def request_stream(self, method, url, **kwargs):
            kwargs["on_response"](200, {"content-type": "application/json"})
            kwargs["on_chunk"](b'[{"index":"qa","docs.count":"1","status":"open"}]')
            return SimpleNamespace(status=200, error=None, truncated=False)

    original = wazuh_inventory.read_source

    def expire_after_page(*args, **kwargs):
        value = original(*args, **kwargs)
        collector.deadline = time.monotonic() - 1
        return value

    monkeypatch.setattr(wazuh_inventory, "read_source", expire_after_page)
    records = wazuh_inventory.indices(collector, Pool(), "https://wazuh.invalid", {})
    assert len(records) == 0
    result = collector.result()
    assert result["status"] == "partial"
    source = next(item for item in result["sources"] if item["id"] == "wazuh.index_inventory")
    assert source["read"] == 1 and source["complete"] is False


def test_dashboard_public_matching_principal_does_not_confirm_password():
    from redposture_core.wazuh_dashboard import read_dashboard

    class Pool:
        timeout = 1

        def request_once(self, method, url, **kwargs):
            if url.endswith("/api/status"):
                return response({"statuses": [{"id": "plugin:wazuh@4.14.11"}]})
            result = response({"user_name": "operator", "roles": ["reader"]})
            if kwargs.get("headers", {}).get("Authorization"):
                result.headers["Set-Cookie"] = "security_authentication=owned-session; Path=/; HttpOnly"
            return result

    row = read_dashboard("https://dashboard.invalid", Pool(), "operator", "wrong-password")
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "unknown"
    assert row["auth"]["reason"] == "anonymous_principal_not_distinguished"


def test_dashboard_discover_stays_in_owned_cookie_context_until_logout():
    from redposture_core.wazuh_dashboard import read_dashboard

    calls = []

    class Pool:
        timeout = 1

        def request_once(self, method, url, **kwargs):
            calls.append((method, url))
            if url.endswith("/api/status"):
                return response({"statuses": [{"id": "plugin:wazuh@4.14.11", "package_version": "4.14.11"}]})
            if method == "POST":
                return response({"ok": True})
            headers = kwargs.get("headers", {})
            if not headers:
                return response({}, 401)
            result = response({"user_name": "operator", "roles": ["reader"]})
            if headers.get("Authorization"):
                result.headers["Set-Cookie"] = "security_authentication=owned-session; Path=/; HttpOnly"
            return result

        def request_stream(self, method, url, **kwargs):
            calls.append((method, url))
            assert kwargs["headers"] == {"Cookie": "security_authentication=owned-session"}
            assert kwargs["follow_redirects_enabled"] is False
            value: Any
            if url.endswith("/api/setup"):
                value = {
                    "statusCode": 200,
                    "data": {
                        "app-version": "4.14.11",
                        "revision": "1",
                        "configuration_file": {"password": "dashboard-config-password-123"},
                    },
                }
            else:
                assert url.endswith("/hosts/apis")
                value = [{"id": "default", "url": "https://operator:pass@manager.invalid", "port": 55000}]
            kwargs["on_response"](200, {"content-type": "application/json"})
            raw = json.dumps(value).encode()
            for i in range(0, len(raw), 17):
                kwargs["on_chunk"](raw[i : i + 17])
            return SimpleNamespace(status=200, error=None, truncated=False)

    row = read_dashboard("https://dashboard.invalid", Pool(), "operator", "pass", discover=True, show_inventory=True)
    assert row["auth"]["status"] == "accepted"
    assert row["content_discovery"]["status"] == "partial"
    assert any(item["value"] == "dashboard-config-password-123" for item in row["content_discovery"]["findings"])
    assert list(row["objects"]["api_hosts"]) == [{"id": "default", "name": "manager.invalid", "type": "wazuh_api"}]
    assert calls[-1] == ("POST", "https://dashboard.invalid/auth/logout")
    assert all(url.startswith("https://dashboard.invalid/") for _, url in calls)
