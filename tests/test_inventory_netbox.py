from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.discovery_sources import SourceManifest
from redposture_core.discovery_spool import SpoolingRecords
from redposture_core.inventory_adapters import netbox


class Pool:
    def __init__(self, replies: list[tuple[int, Any, dict[str, str]]]) -> None:
        self.replies = iter(replies)
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        assert method == "GET"
        self.calls.append((url, kwargs))
        status, payload, headers = next(self.replies)
        return HttpResponse(status=status, body=json.dumps(payload).encode(), headers=headers)


ROOT = {"dcim": "https://host/api/dcim/", "ipam": "https://host/api/ipam/", "status": "https://elsewhere.invalid/"}


@pytest.mark.parametrize("discover", [False, True])
def test_secret_discovery_uses_full_objects_but_inventory_stays_projected(monkeypatch: Any, discover: bool) -> None:
    paths: list[str] = []

    def collection(*args: Any, **kwargs: Any) -> None:
        paths.append(args[3])

    monkeypatch.setattr(netbox, "_discover_collection", collection)
    pool = Pool(
        [
            (200, ROOT, {"API-Version": "4.5"}),
            (200, {"netbox-version": "4.5.3"}, {}),
            (200, {"count": 0, "results": []}, {}),
            (200, {"count": 0, "results": []}, {}),
            (200, {"count": 0, "results": []}, {}),
        ]
    )
    netbox.inspect("https://host", pool, token=None, discover=discover, show_inventory=True)
    assert len(paths) == 3
    assert all(("fields=" not in path) if discover else ("fields=" in path) for path in paths)


def test_full_device_fields_reach_the_secret_engine_without_leaking_into_short_inventory() -> None:
    class FullPool(Pool):
        timeout = 5.0

        def request_stream(self, method: str, url: str, **kwargs: Any) -> Any:
            assert method == "GET" and "fields=" not in url
            kwargs["on_response"](200, {"content-type": "application/json"})
            rows = (
                [
                    {
                        "id": 7,
                        "name": "router",
                        "custom_fields": {"password": "netbox-custom-password-12345"},
                        "config_context": {"password": "netbox-context-password-12345"},
                        "comments": "password=netbox-comment-password-12345",
                    }
                ]
                if "/dcim/devices/" in url
                else []
            )
            raw = json.dumps({"count": len(rows), "next": None, "previous": None, "results": rows}).encode()
            for offset in range(0, len(raw), 17):
                kwargs["on_chunk"](raw[offset : offset + 17])
            return SimpleNamespace(status=200, error=None, truncated=False)

    pool = FullPool(
        [
            (200, ROOT, {"API-Version": "4.5"}),
            (200, {"netbox-version": "4.5.3"}, {}),
            (200, {"count": 1, "results": [{"id": 7}]}, {}),
            (200, {"count": 0, "results": []}, {}),
            (200, {"count": 0, "results": []}, {}),
        ]
    )
    row = netbox.inspect("https://host", pool, token=None, discover=True, show_inventory=True)
    summary = row["content_discovery"]
    assert summary["status"] == "complete"
    findings = {finding["value"]: finding["object_path"] for finding in summary["findings"]}
    assert set(findings) == {
        "netbox-custom-password-12345",
        "netbox-context-password-12345",
        "netbox-comment-password-12345",
    }
    assert "custom_fields" in findings["netbox-custom-password-12345"]
    assert "config_context" in findings["netbox-context-password-12345"]
    assert "comments" in findings["netbox-comment-password-12345"]
    assert list(row["objects"]["netbox_devices"]) == [{"id": 7, "type": "device", "name": "router"}]


@pytest.mark.parametrize(("token", "scheme"), [("fixture", "Token"), ("nbt_fixture.synthetic", "Bearer")])
def test_exact_version_and_scoped_count(token: str, scheme: str) -> None:
    pool = Pool(
        [
            (200, ROOT, {"API-Version": "4.5"}),
            (200, {"netbox-version": "4.5.3", "hostname": "not-for-report"}, {}),
            (403, {}, {}),
            (200, {"count": 12, "results": [{"id": 5}]}, {}),
            (200, {"count": 0, "results": [], "next": "https://other.invalid/"}, {}),
            (200, {"count": 3, "results": [{"id": 9}]}, {}),
        ]
    )
    found = netbox.inspect("https://host/", pool, token=token)
    assert found["product"] == "netbox" and found["product_version"] == "4.5.3"
    assert found["inventory"] == {
        "api_version": "4.5",
        "visible_device_count": 12,
        "visible_prefix_count": 0,
        "visible_virtual_machine_count": 3,
    }
    assert found["auth"]["status"] == "accepted"
    assert found["sources"] == {
        "netbox_api": "allowed",
        "netbox_status": "allowed",
        "netbox_devices": "allowed",
        "netbox_prefixes": "allowed",
        "netbox_virtual_machines": "allowed",
    }
    assert pool.calls[0][1]["headers"] == {"Accept": "application/json"}
    assert pool.calls[-1][1]["headers"]["Authorization"] == f"{scheme} {token}"
    assert all(url.startswith("https://host/api/") for url, _ in pool.calls)
    assert [url for url, _ in pool.calls[-2:]] == [
        "https://host/api/ipam/prefixes/?limit=1&fields=id",
        "https://host/api/virtualization/virtual-machines/?limit=1&fields=id",
    ]
    assert all(kwargs["headers"].get("Authorization") == f"{scheme} {token}" for _, kwargs in pool.calls[-2:])
    assert token not in repr(found) and "not-for-report" not in repr(found)


def test_partial_version_is_not_a_release_and_limited_access_keeps_identity() -> None:
    pool = Pool(
        [
            (200, ROOT, {"API-Version": "4.5"}),
            (200, {"netbox-version": "4.6.0"}, {}),
            (403, {}, {}),
            (403, {"count": 5, "results": []}, {}),
            (403, {"count": 9, "results": []}, {}),
            (200, {"count": 0, "results": []}, {}),
        ]
    )
    found = netbox.inspect("https://host", pool, token="fixture")
    assert found["status"] == "identified" and found["product_version"] is None
    assert found["auth"]["status"] == "unknown"
    assert found["sources"]["netbox_devices"] == "denied"
    assert found["sources"]["netbox_prefixes"] == "denied"
    assert found["sources"]["netbox_virtual_machines"] == "allowed"
    # No further token reuse occurs when the device endpoint did not verify it.
    assert all("Authorization" not in kwargs["headers"] for _, kwargs in pool.calls[-2:])
    assert found["inventory"] == {"api_version": "4.5", "visible_virtual_machine_count": 0}


@pytest.mark.parametrize(
    "payload",
    [
        {"count": True, "results": []},
        {"count": -1, "results": []},
        {"count": 0, "results": [{"id": 1}]},
        {"count": 2, "results": [{"id": 1}, {"id": 2}]},
        {"count": 1, "results": []},
        {"count": 1, "results": [{"id": True}]},
        {"count": 1, "results": [{"id": 0}]},
        {"count": 1, "results": [{"id": -1}]},
        {"count": 1, "results": [{"id": "1"}]},
        {"count": 1, "results": [None]},
    ],
)
def test_extra_inventory_counts_reject_malformed_or_unbounded_pages(payload: dict[str, Any]) -> None:
    pool = Pool(
        [
            (200, ROOT, {"API-Version": "4.5"}),
            (200, {"netbox-version": "4.5.3"}, {}),
            (200, {"count": 0, "results": []}, {}),
            (200, {"count": 0, "results": []}, {}),
            (200, payload, {}),
        ]
    )
    found = netbox.inspect("https://host", pool, token=None)
    assert found["sources"]["netbox_virtual_machines"] == "unknown"
    assert "visible_virtual_machine_count" not in found["inventory"]
    assert found["inventory"]["visible_device_count"] == 0
    assert found["inventory"]["visible_prefix_count"] == 0


def test_generic_root_is_unverified() -> None:
    pool = Pool([(200, {"users": "https://host/users"}, {"API-Version": "1.2"})])
    found = netbox.inspect("https://host", pool, token=None)
    assert found["status"] == "unverified" and found["product"] is None


class SessionPool:
    def __init__(self, replies: list[tuple[int, bytes, dict[str, str]]]) -> None:
        self.replies = iter(replies)
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def request_once(self, method: str, url: str, **kwargs: Any) -> Any:
        self.calls.append((method, url, kwargs))
        status, body, headers = next(self.replies)
        return SimpleNamespace(
            status=status, body=body, headers=headers, error=None, truncated=False, text=body.decode()
        )


def test_netbox_username_password_uses_verified_session_and_requests_logout() -> None:
    pool = SessionPool(
        [
            (200, json.dumps(ROOT).encode(), {"API-Version": "4.5"}),
            (
                200,
                b'<input type="hidden" name="csrfmiddlewaretoken" value="csrf-value">',
                {"Set-Cookie": "csrftoken=csrf-cookie; Path=/"},
            ),
            (302, b"", {"Set-Cookie": "sessionid=session-cookie; Path=/; HttpOnly", "Location": "/api/"}),
            (200, b'{"id":7,"username":"auditor"}', {"Content-Type": "application/json"}),
            (200, json.dumps(ROOT).encode(), {"API-Version": "4.5"}),
            (200, b'{"netbox-version":"4.5.3"}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (302, b"", {"Location": "/login/"}),
        ]
    )
    found = netbox.inspect(
        "https://host",
        pool,
        token=None,
        username="auditor",
        password="temporary-password",
    )
    assert found["auth"] == {"status": "accepted", "session_cleanup": "requested"}
    assert found["product"] == "netbox" and found["product_version"] == "4.5.3"
    assert found["inventory"] == {
        "api_version": "4.5",
        "visible_device_count": 0,
        "visible_prefix_count": 0,
        "visible_virtual_machine_count": 0,
    }
    assert [call[0] for call in pool.calls] == ["GET", "GET", "POST", "GET", "GET", "GET", "GET", "GET", "GET", "GET"]
    assert pool.calls[2][2]["body"] == (
        b"username=auditor&password=temporary-password&csrfmiddlewaretoken=csrf-value&next=https%3A%2F%2Fhost%2Fapi%2F"
    )
    assert pool.calls[3][2]["headers"]["Cookie"] == "sessionid=session-cookie"
    assert pool.calls[9][1] == "https://host/logout/"
    assert pool.calls[9][2]["headers"]["Cookie"] == "sessionid=session-cookie"
    assert "temporary-password" not in repr(found)
    assert "session-cookie" not in repr(found)


def test_netbox_protected_api_root_allows_pair_login_then_requires_typed_authenticated_root() -> None:
    pool = SessionPool(
        [
            (403, b"{}", {}),
            (
                200,
                b'<input type="hidden" name="csrfmiddlewaretoken" value="csrf-value">',
                {"Set-Cookie": "csrftoken=csrf-cookie; Path=/"},
            ),
            (302, b"", {"Set-Cookie": "sessionid=session-cookie; Path=/; HttpOnly"}),
            (200, b'{"id":7,"username":"auditor"}', {}),
            (200, json.dumps(ROOT).encode(), {"API-Version": "4.5"}),
            (200, b'{"netbox-version":"4.5.3"}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (302, b"", {}),
        ]
    )
    found = netbox.inspect("https://host", pool, token=None, username="auditor", password="secret")
    assert found["status"] == "identified" and found["product"] == "netbox"
    assert found["auth"] == {"status": "accepted", "session_cleanup": "requested"}
    assert found["product_version"] == "4.5.3"
    assert pool.calls[4][1] == "https://host/api/"
    assert pool.calls[4][2]["headers"]["Cookie"] == "sessionid=session-cookie"
    assert "secret" not in repr(found) and "session-cookie" not in repr(found)


def test_netbox_protected_root_bad_pair_stays_unverified() -> None:
    pool = SessionPool(
        [
            (403, b"{}", {}),
            (
                200,
                b'<input type="hidden" name="csrfmiddlewaretoken" value="csrf-value">',
                {"Set-Cookie": "csrftoken=csrf-cookie; Path=/"},
            ),
            (401, b"{}", {}),
        ]
    )
    found = netbox.inspect("https://host", pool, token=None, username="auditor", password="wrong")
    assert found["status"] == "unverified" and found["product"] is None
    assert found["auth"]["status"] == "rejected"
    assert found["sources"]["netbox_api"] == "denied"


def test_netbox_does_not_send_password_to_unidentified_api_root() -> None:
    pool = SessionPool([(200, b'{"login":"https://proxy.invalid/login/"}', {})])
    found = netbox.inspect(
        "https://proxy.invalid",
        pool,
        token=None,
        username="auditor",
        password="temporary-password",
    )
    assert found["status"] == "unverified"
    assert len(pool.calls) == 1
    assert all("temporary-password" not in repr(call) for call in pool.calls)


def test_netbox_explicit_empty_password_uses_verified_session() -> None:
    pool = SessionPool(
        [
            (200, json.dumps(ROOT).encode(), {"API-Version": "4.5"}),
            (
                200,
                b'<input type="hidden" name="csrfmiddlewaretoken" value="csrf-value">',
                {"Set-Cookie": "csrftoken=csrf-cookie; Path=/"},
            ),
            (302, b"", {"Set-Cookie": "sessionid=session-cookie; Path=/; HttpOnly"}),
            (200, b'{"id":7,"username":"auditor"}', {}),
            (200, json.dumps(ROOT).encode(), {"API-Version": "4.5"}),
            (200, b'{"netbox-version":"4.5.3"}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (302, b"", {}),
        ]
    )
    found = netbox.inspect("https://host", pool, token=None, username="auditor", password="")
    assert found["auth"]["status"] == "accepted"
    assert b"password=" in pool.calls[2][2]["body"]
    assert b"password=&" in pool.calls[2][2]["body"]


@pytest.mark.parametrize(
    "cookie",
    [
        "csrftoken=csrf-cookie; Domain=elsewhere.invalid; Path=/",
        "csrftoken=csrf-cookie; Secure; Path=/",
    ],
)
def test_netbox_rejects_csrf_cookie_not_valid_for_login_origin(cookie: str) -> None:
    pool = SessionPool(
        [
            (200, json.dumps(ROOT).encode(), {"API-Version": "4.5"}),
            (
                200,
                b'<input type="hidden" name="csrfmiddlewaretoken" value="csrf-value">',
                {"Set-Cookie": cookie},
            ),
            (200, b'{"netbox-version":"4.5.3"}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (200, b'{"count":0,"results":[]}', {}),
        ]
    )
    found = netbox.inspect("http://host", pool, token=None, username="auditor", password="secret")
    assert found["auth"]["status"] == "unknown"
    assert all(call[0] != "POST" for call in pool.calls)
    assert all("csrf-cookie" not in repr(call) for call in pool.calls)


def test_netbox_does_not_reuse_login_only_session_cookie_for_api_or_logout() -> None:
    pool = SessionPool(
        [
            (200, json.dumps(ROOT).encode(), {"API-Version": "4.5"}),
            (
                200,
                b'<input type="hidden" name="csrfmiddlewaretoken" value="csrf-value">',
                {"Set-Cookie": "csrftoken=csrf-cookie; Path=/"},
            ),
            (302, b"", {"Set-Cookie": "sessionid=session-cookie; Path=/login/; HttpOnly"}),
            (200, b'{"netbox-version":"4.5.3"}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (200, b'{"count":0,"results":[]}', {}),
        ]
    )
    found = netbox.inspect("https://host", pool, token=None, username="auditor", password="secret")
    assert found["auth"]["status"] == "unknown"
    assert not any("authentication-check" in call[1] or call[1].endswith("/logout/") for call in pool.calls)
    assert all("session-cookie" not in repr(call) for call in pool.calls)


def test_netbox_logs_out_owned_session_after_identity_mismatch() -> None:
    pool = SessionPool(
        [
            (200, json.dumps(ROOT).encode(), {"API-Version": "4.5"}),
            (
                200,
                b'<input type="hidden" name="csrfmiddlewaretoken" value="csrf-value">',
                {"Set-Cookie": "csrftoken=csrf-cookie; Path=/"},
            ),
            (302, b"", {"Set-Cookie": "sessionid=session-cookie; Path=/; HttpOnly"}),
            (200, b'{"id":8,"username":"another-user"}', {}),
            (200, b'{"netbox-version":"4.5.3"}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (200, b'{"count":0,"results":[]}', {}),
            (302, b"", {}),
        ]
    )
    found = netbox.inspect("https://host", pool, token=None, username="auditor", password="secret")
    assert found["auth"] == {"status": "unknown", "session_cleanup": "requested"}
    assert pool.calls[-1][1] == "https://host/logout/"
    assert pool.calls[-1][2]["headers"]["Cookie"] == "sessionid=session-cookie"


def test_netbox_discovery_uses_computed_offsets_and_checks_projected_ids(monkeypatch: Any) -> None:
    paths: list[str] = []

    def fake_read_source(_collector: Any, _pool: Any, _base: str, path: str, **_kwargs: Any) -> Any:
        paths.append(path)
        return {
            "count": 1,
            "next": None,
            "previous": None,
            "results": [{"id": 5, "prefix": "192.0.2.0/24", "credential": "PRIVATE"}],
        }

    class Collector:
        def __init__(self) -> None:
            self.items: list[Any] = []
            self.partials: list[Any] = []
            self.module = "netbox"
            self.source_manifest = SourceManifest()
            self.ctx = SimpleNamespace(args=SimpleNamespace(discover_time=900.0))

        def declare_sources(self, *classes: str) -> None:
            for source_class in classes:
                self.source_manifest.declare(self.module + "." + source_class)

        def allowed(self) -> bool:
            return True

        def add(self, source: str, rows: Any, *, charge: bool) -> None:
            self.items.append((source, rows, charge))

        def partial(self, source: str, reason: str) -> None:
            self.partials.append((source, reason))

        def mark_accessible_source(self) -> None:
            raise AssertionError("nonempty result must be added")

    monkeypatch.setattr(netbox, "read_source", fake_read_source)
    collector = Collector()
    objects = SpoolingRecords()
    netbox._discover_collection(
        collector,
        SessionPool([]),
        "https://host",
        "/api/ipam/prefixes/?fields=id,prefix",
        "netbox_prefixes",
        {},
        1,
        objects=objects,
        object_kind="prefix",
        scan=False,
    )
    assert paths == ["/api/ipam/prefixes/?fields=id,prefix&limit=100&offset=0"]
    assert collector.items == []
    assert list(objects) == [{"id": 5, "type": "prefix", "prefix": "192.0.2.0/24"}]
    assert collector.partials == []

    monkeypatch.setattr(
        netbox,
        "read_source",
        lambda *_args, **_kwargs: {
            "count": 1,
            "next": None,
            "previous": None,
            "results": [{"id": True}],
        },
    )
    malformed = Collector()
    netbox._discover_collection(
        malformed,
        SessionPool([]),
        "https://host",
        "/api/dcim/devices/?fields=id",
        "netbox_devices",
        {},
        1,
        objects=None,
        object_kind="device",
        scan=False,
    )
    assert malformed.partials == [("netbox_devices", "invalid_pagination_schema")]
    assert malformed.items == []


def test_netbox_discovery_accepts_server_page_cap_and_marks_repeat_incomplete(monkeypatch: Any) -> None:
    class Collector:
        def __init__(self) -> None:
            self.items: list[Any] = []
            self.partials: list[Any] = []
            self.module = "netbox"
            self.source_manifest = SourceManifest()
            self.ctx = SimpleNamespace(args=SimpleNamespace(discover_time=900.0))

        def declare_sources(self, *classes: str) -> None:
            for source_class in classes:
                self.source_manifest.declare(self.module + "." + source_class)

        def allowed(self) -> bool:
            return True

        def add(self, source: str, rows: Any, *, charge: bool) -> None:
            self.items.append((source, rows, charge))

        def partial(self, source: str, reason: str) -> None:
            self.partials.append((source, reason))

        def mark_accessible_source(self) -> None:
            self.items.append(("empty", [], False))

    pages = {
        0: {"count": 5, "next": "/api/dcim/devices/?offset=2", "previous": None, "results": [{"id": 1}, {"id": 2}]},
        2: {
            "count": 5,
            "next": "/api/dcim/devices/?offset=4",
            "previous": "/api/dcim/devices/?offset=0",
            "results": [{"id": 3}, {"id": 4}],
        },
        4: {"count": 5, "next": None, "previous": "/api/dcim/devices/?offset=2", "results": [{"id": 5}]},
    }
    requested: list[str] = []

    def page_source(
        collector: Collector, _pool: Any, _base: str, path: str, *, source_class: str, **_kwargs: Any
    ) -> Any:
        offset = int(path.rsplit("=", 1)[1])
        requested.append(path)
        manifest_source = collector.module + "." + source_class
        collector.source_manifest.request(manifest_source)
        collector.source_manifest.finish(manifest_source, complete=True)
        return pages[offset]

    monkeypatch.setattr(netbox, "read_source", page_source)
    objects = SpoolingRecords()
    collector = Collector()
    netbox._discover_collection(
        collector,
        SessionPool([]),
        "https://host",
        "/api/dcim/devices/?fields=id,name",
        "netbox_devices",
        {},
        5,
        objects=objects,
        object_kind="device",
        scan=False,
    )
    assert requested == [
        "/api/dcim/devices/?fields=id,name&limit=100&offset=0",
        "/api/dcim/devices/?fields=id,name&limit=100&offset=2",
        "/api/dcim/devices/?fields=id,name&limit=100&offset=4",
    ]
    assert [item["id"] for item in objects] == [1, 2, 3, 4, 5]
    assert collector.source_manifest.result()[0]["complete"] is True

    repeated_pages = {
        0: pages[0],
        2: {
            "count": 5,
            "next": "/api/dcim/devices/?offset=4",
            "previous": "/api/dcim/devices/?offset=0",
            "results": [{"id": 1}, {"id": 2}],
        },
    }

    def repeated_source(
        collector: Collector, _pool: Any, _base: str, path: str, *, source_class: str, **_kwargs: Any
    ) -> Any:
        offset = int(path.rsplit("=", 1)[1])
        manifest_source = collector.module + "." + source_class
        collector.source_manifest.request(manifest_source)
        collector.source_manifest.finish(manifest_source, complete=True)
        return repeated_pages[offset]

    monkeypatch.setattr(netbox, "read_source", repeated_source)
    repeated_collector = Collector()
    prior_objects = SpoolingRecords()
    netbox._discover_collection(
        repeated_collector,
        SessionPool([]),
        "https://host",
        "/api/dcim/devices/?fields=id,name",
        "netbox_devices",
        {},
        5,
        objects=prior_objects,
        object_kind="device",
        scan=False,
    )
    assert [item["id"] for item in prior_objects] == [1, 2]
    assert repeated_collector.partials == [("netbox_devices", "repeated_page_objects")]
    assert repeated_collector.source_manifest.result()[0]["complete"] is False


def test_netbox_show_inventory_exposes_partial_source_manifest_without_secret_discovery(monkeypatch: Any) -> None:
    class Collector:
        module = "netbox"

        def __init__(self) -> None:
            self.source_manifest = SourceManifest()
            self.partial_reasons: list[str] = []

        def partial(self, source: str, reason: str) -> None:
            self.partial_reasons.append(f"{source}: {reason}")

        def result(self) -> dict[str, Any]:
            return {
                "status": "partial",
                "sources": self.source_manifest.result(),
                "partial_reasons": self.partial_reasons,
            }

    collector = Collector()
    monkeypatch.setattr(netbox, "new_collector", lambda *_args, **_kwargs: collector)

    def partial_page(
        source_collector: Collector, _pool: Any, _base: str, _path: str, source: str, *_args: Any, **_kwargs: Any
    ) -> None:
        key = "netbox.netbox_devices"
        source_collector.source_manifest.request(key)
        source_collector.source_manifest.finish(key, complete=False)
        source_collector.partial(source, "page_unavailable")

    monkeypatch.setattr(netbox, "_discover_collection", partial_page)
    pool = Pool(
        [
            (200, ROOT, {"API-Version": "4.5"}),
            (200, {"netbox-version": "4.5.3"}, {}),
            (200, {"count": 0, "results": []}, {}),
            (403, {}, {}),
            (403, {}, {}),
        ]
    )
    result = netbox.inspect("https://host", pool, token=None, show_inventory=True)
    assert result["object_inventory"]["status"] == "partial"
    assert result["object_inventory"]["sources"][0]["id"] == "netbox.netbox_devices"
    assert result["object_inventory"]["sources"][0]["complete"] is False
    assert result["object_inventory"]["partial_reasons"] == [
        "netbox_devices: page_unavailable",
        "netbox_netbox_prefixes: access_denied",
        "netbox_netbox_virtual_machines: access_denied",
    ]
    denied = result["object_inventory"]["sources"][1:]
    assert len(denied) == 2 and all(item["denied"] == 1 and not item["complete"] for item in denied)
    assert "content_discovery" not in result
