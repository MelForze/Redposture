from __future__ import annotations

import json
from hashlib import sha256
from types import SimpleNamespace

from redposture_core.discovery_sources import SourceManifest
from redposture_core.discovery_spool import SpoolingRecords
from redposture_core.inventory_adapters import fleetdm


def _response(status: int, body: object, *, error: str | None = None):
    return SimpleNamespace(status=status, body=json.dumps(body).encode(), error=error, truncated=False)


def _version():
    return {"version": "4.70.0", "branch": "version", "revision": "0123456789abcdef", "go_version": "go1.23.0"}


def _me():
    return {
        "user": {"id": 1, "name": "SECRET user", "email": "secret@example.invalid"},
        "available_teams": [{"id": 1, "name": "SECRET team", "description": "private"}],
    }


class _Pool:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = []

    def request_once(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        response = next(self.responses)
        if isinstance(response, Exception):
            raise response
        return response


_PRIVATE_KEY_FIXTURE = "-----BEGIN PRIVATE KEY-----\nQWJjMTIz\n-----END PRIVATE KEY-----\n"


def _config_doc(*, valid: bool = True):
    return (
        {
            "org_info": {"org_name": "fixture fleet"},
            "server_settings": {
                "server_url": "https://fleet.test",
                "enable_analytics": False,
                "live_query_disabled": True,
            },
            "features": {"enable_host_users": True},
            "integrations": {
                "google_calendar": [
                    {
                        "domain": "fixture.invalid",
                        "api_key_json": {"private_key": _PRIVATE_KEY_FIXTURE},
                    }
                ]
            },
            "smtp_settings": {"password": "********"},
        }
        if valid
        else {
            "org_info": {"org_name": "fixture fleet"},
            "server_settings": {"server_url": "https://fleet.test", "enable_analytics": False},
            "features": {},
            "integrations": [],
        }
    )


class _ConfigPool(_Pool):
    """Stream only the fixed Fleet read routes used by explicit discovery."""

    def __init__(self, *, config_status: int = 200, config_doc=None, host_rows=None):
        super().__init__(
            [
                _response(401, {}),
                _response(200, _version()),
                _response(401, {}),
                _response(200, {"count": len(host_rows or [])}),
                _response(401, {}),
                _response(200, {"count": 0}),
                _response(200, _me()),
            ]
        )
        self.config_status = config_status
        self.config_doc = _config_doc() if config_doc is None else config_doc
        self.host_rows = host_rows or []

    def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
        self.calls.append((method, url, kwargs))
        if url.endswith("/api/v1/fleet/hosts?page=0&per_page=100"):
            status, body = 200, {"hosts": self.host_rows}
        elif url.endswith("/api/v1/fleet/global/policies?page=0&per_page=100"):
            status, body = (
                200,
                {
                    "policies": [],
                    "count": 0,
                    "meta": {"has_next_results": False, "has_previous_results": False},
                },
            )
        elif url.endswith("/api/v1/fleet/me"):
            status, body = 200, {"user": {"id": 8}, "available_teams": []}
        elif url.endswith("/api/v1/fleet/config"):
            status, body = self.config_status, self.config_doc
        else:
            raise AssertionError(f"unexpected streamed path: {url}")
        on_response(status, {"content-type": "application/json"})
        if status == 200:
            on_chunk(json.dumps(body).encode())
        return SimpleNamespace(status=status, error=None, truncated=False)


def test_fleet_protected_counts_and_visible_teams_do_not_disclose_objects():
    pool = _Pool(
        [
            _response(200, _version()),
            _response(401, {}),
            _response(200, {"count": 23}),
            _response(401, {}),
            _response(200, {"count": 9}),
            _response(200, _me()),
        ]
    )
    result = fleetdm.inspect("https://fleet.test", pool, token="api-token")
    assert result == {
        "product": "fleetdm",
        "status": "identified",
        "product_version": "4.70.0",
        "auth": {"status": "accepted"},
        "auth_required": True,
        "auth_required_evidence": {"source": "GET /api/v1/fleet/hosts/count", "reason": "anonymous_access_denied"},
        "sources": {
            "version_access": "allowed",
            "host_catalog_access": "allowed",
            "team_catalog_access": "allowed",
            "policy_catalog_access": "allowed",
            "configuration_access": "unknown",
        },
        "inventory": {"host_count": 23, "policy_count": 9, "visible_team_count": 1},
    }
    assert all(call[0] == "GET" for call in pool.calls)
    assert pool.calls[2][2]["headers"] == {"Authorization": "Bearer api-token"}
    assert pool.calls[4][2]["headers"] == {"Authorization": "Bearer api-token"}
    assert pool.calls[5][2]["headers"] == {"Authorization": "Bearer api-token"}
    assert all(call[1].startswith("https://fleet.test/") for call in pool.calls)
    assert all(not call[1].endswith("/api/v1/fleet/config") for call in pool.calls)
    assert "SECRET" not in repr(result)
    assert "go1.23.0" not in repr(result)


def test_fleet_service_identity_survives_unavailable_inventory_and_403_is_ambiguous():
    result = fleetdm.inspect(
        "https://fleet.test",
        _Pool([_response(200, _version()), _response(403, {}), _response(403, {})]),
        token=None,
    )
    assert result == {
        "product": "fleetdm",
        "status": "identified",
        "product_version": "4.70.0",
        "auth": {"status": "anonymous"},
        "auth_required": True,
        "auth_required_evidence": {"source": "GET /api/v1/fleet/hosts/count", "reason": "anonymous_access_denied"},
        "sources": {
            "version_access": "allowed",
            "host_catalog_access": "denied",
            "team_catalog_access": "unknown",
            "policy_catalog_access": "denied",
            "configuration_access": "unknown",
        },
        "inventory": {},
    }
    denied = fleetdm.inspect(
        "https://fleet.test",
        _Pool(
            [
                _response(200, _version()),
                _response(401, {}),
                _response(403, {}),
                _response(403, {}),
            ]
        ),
        token="bad-or-insufficient",
    )
    assert denied["status"] == "identified"
    assert denied["auth"]["status"] == "unknown"
    assert denied["sources"]["host_catalog_access"] == "denied"
    assert denied["sources"]["policy_catalog_access"] == "denied"


def test_fleet_anonymous_equivalence_does_not_accept_token_or_retain_bad_count():
    pool = _Pool([_response(200, _version()), _response(200, {"count": 2}), _response(200, {"count": 3})])
    result = fleetdm.inspect("https://fleet.test", pool, token="token")
    assert result["status"] == "identified"
    assert result["auth"]["status"] == "unknown"
    assert result["sources"] == {
        "version_access": "allowed",
        "host_catalog_access": "allowed",
        "team_catalog_access": "unknown",
        "policy_catalog_access": "allowed",
        "configuration_access": "unknown",
    }
    assert result["inventory"] == {"host_count": 2, "policy_count": 3}
    assert len(pool.calls) == 3
    assert all("Authorization" not in call[2]["headers"] for call in pool.calls)
    denied_with_count = fleetdm.inspect(
        "https://fleet.test",
        _Pool(
            [
                _response(200, _version()),
                _response(403, {"count": 99}),
                _response(403, {}),
            ]
        ),
        token=None,
    )
    assert denied_with_count["sources"]["host_catalog_access"] == "denied"
    assert denied_with_count["sources"]["policy_catalog_access"] == "denied"
    assert denied_with_count["inventory"] == {}


def test_fleet_retries_protected_version_with_token_and_keeps_identity_on_host_denial():
    pool = _Pool(
        [
            _response(401, {}),
            _response(200, _version()),
            _response(401, {}),
            _response(403, {}),
            _response(401, {}),
            _response(200, {"count": 0}),
            _response(200, _me()),
        ]
    )
    result = fleetdm.inspect("https://fleet.test/proxy", pool, token="api-token")
    assert result["status"] == "identified"
    assert result["auth"] == {"status": "accepted"}
    assert result["sources"]["version_access"] == "allowed"
    assert result["sources"]["host_catalog_access"] == "denied"
    assert result["inventory"] == {"policy_count": 0, "visible_team_count": 1}
    assert [(call[1], call[2]["headers"]) for call in pool.calls[:2]] == [
        ("https://fleet.test/proxy/api/v1/fleet/version", {}),
        ("https://fleet.test/proxy/api/v1/fleet/version", {"Authorization": "Bearer api-token"}),
    ]


def test_fleet_me_reports_only_context_visible_team_count():
    def inspect_visible_context(teams):
        return fleetdm.inspect(
            "https://fleet.test",
            _Pool(
                [
                    _response(401, {}),
                    _response(200, _version()),
                    _response(401, {}),
                    _response(200, {"count": 0}),
                    _response(401, {}),
                    _response(200, {"count": 0}),
                    _response(
                        200,
                        {
                            "user": {"id": 1, "name": "SECRET user"},
                            "available_teams": teams,
                        },
                    ),
                ]
            ),
            token="api-token",
        )

    # These are separate mocked authorization contexts. They verify that the
    # adapter counts only the teams returned for that context, not a global
    # catalog or details from the team records.
    limited = inspect_visible_context(
        [
            {"id": 10, "name": "SECRET limited team", "description": "private"},
            {"id": 11, "name": "SECRET second team", "description": "private"},
        ]
    )
    empty = inspect_visible_context([])

    assert limited["auth"] == {"status": "accepted"}
    assert limited["sources"]["team_catalog_access"] == "allowed"
    assert limited["inventory"] == {"host_count": 0, "policy_count": 0, "visible_team_count": 2}
    assert empty["sources"]["team_catalog_access"] == "allowed"
    assert empty["inventory"] == {"host_count": 0, "policy_count": 0, "visible_team_count": 0}
    assert "SECRET" not in repr(limited) and "SECRET" not in repr(empty)


def test_fleet_denied_me_does_not_become_a_zero_visible_teams_count():
    pool = _Pool(
        [
            _response(401, {}),
            _response(200, _version()),
            _response(401, {}),
            _response(200, {"count": 0}),
            _response(401, {}),
            _response(200, {"count": 0}),
            _response(403, {"available_teams": []}),
        ]
    )
    result = fleetdm.inspect("https://fleet.test", pool, token="api-token")

    assert result["auth"] == {"status": "accepted"}
    assert result["sources"]["team_catalog_access"] == "denied"
    assert result["inventory"] == {"host_count": 0, "policy_count": 0}
    assert "visible_team_count" not in result["inventory"]


def test_fleet_leaves_protected_version_unverified_without_token():
    pool = _Pool([_response(401, {})])
    result = fleetdm.inspect("https://fleet.test", pool, token=None)
    assert result["status"] == "unverified"
    assert result["product_version"] is None
    assert result["sources"]["version_access"] == "denied"
    assert len(pool.calls) == 1


def test_fleet_generic_malformed_and_transport_failures_stay_unverified():
    proxy = fleetdm.inspect("https://proxy.test", _Pool([_response(200, {"message": "hello"})]), token=None)
    assert proxy["status"] == "unverified" and "product" not in proxy
    malformed = fleetdm.inspect(
        "https://fleet.test",
        _Pool([_response(200, {"version": "latest", "branch": "version", "revision": "not-a-hash"})]),
        token=None,
    )
    assert malformed["status"] == "unverified" and "product" not in malformed
    failed = fleetdm.inspect("https://proxy.test", _Pool([RuntimeError("proxy secret detail")]), token="secret")
    assert failed["status"] == "unverified"
    assert "proxy secret detail" not in repr(failed) and "secret" not in repr(failed)


def test_fleet_username_password_requires_verified_login_identity_and_logs_out_session():
    pool = _Pool(
        [
            _response(200, _version()),
            _response(
                200,
                {
                    "user": {"id": 8, "email": "observer@example.invalid", "name": "private"},
                    "token": "temporary-api-token",
                },
            ),
            _response(
                200,
                {
                    "user": {"id": 8, "email": "observer@example.invalid", "name": "private"},
                    "available_teams": [],
                },
            ),
            _response(200, {"count": 0}),
            _response(403, {}),
            _response(200, {"count": 0}),
            _response(
                200,
                {
                    "user": {"id": 8, "email": "observer@example.invalid"},
                    "available_teams": [],
                },
            ),
            _response(200, {}),
        ]
    )
    result = fleetdm.inspect(
        "https://fleet.test",
        pool,
        token=None,
        username="observer@example.invalid",
        password="temporary-password",
    )

    assert result["product"] == "fleetdm" and result["auth"] == {
        "status": "accepted",
        "session_cleanup": "requested",
    }
    assert result["inventory"] == {"host_count": 0, "policy_count": 0, "visible_team_count": 0}
    login_call = pool.calls[1]
    assert login_call[0] == "POST"
    assert json.loads(login_call[2]["body"]) == {
        "email": "observer@example.invalid",
        "password": "temporary-password",
    }
    assert "Authorization" not in pool.calls[0][2]["headers"]
    assert "Authorization" not in pool.calls[3][2]["headers"]
    assert pool.calls[6][2]["headers"] == {"Authorization": "Bearer temporary-api-token"}
    assert pool.calls[7][0] == "POST" and pool.calls[7][1].endswith("/api/v1/fleet/logout")
    assert pool.calls[7][2]["headers"] == {"Authorization": "Bearer temporary-api-token"}
    assert "temporary-password" not in repr(result)
    assert "temporary-api-token" not in repr(result)


def test_fleet_password_login_401_is_rejected_without_using_a_token():
    pool = _Pool([_response(200, _version()), _response(401, {}), _response(200, {"count": 0}), _response(403, {})])
    result = fleetdm.inspect(
        "https://fleet.test", pool, token=None, username="observer@example.invalid", password="wrong"
    )
    assert result["auth"]["status"] == "rejected"
    assert "session_cleanup" not in result["auth"]


def test_fleet_explicit_empty_password_is_sent_and_identity_verified():
    pool = _Pool(
        [
            _response(200, _version()),
            _response(
                200,
                {
                    "user": {"id": 8, "email": "observer@example.invalid"},
                    "token": "temporary-api-token",
                },
            ),
            _response(
                200,
                {
                    "user": {"id": 8, "email": "observer@example.invalid"},
                    "available_teams": [],
                },
            ),
            _response(401, {}),
            _response(200, {"count": 0}),
            _response(401, {}),
            _response(200, {"count": 0}),
            _response(
                200,
                {
                    "user": {"id": 8, "email": "observer@example.invalid"},
                    "available_teams": [],
                },
            ),
            _response(200, {}),
        ]
    )
    result = fleetdm.inspect(
        "https://fleet.test",
        pool,
        token=None,
        username="observer@example.invalid",
        password="",
    )
    assert result["auth"]["status"] == "accepted"
    assert json.loads(pool.calls[1][2]["body"]) == {
        "email": "observer@example.invalid",
        "password": "",
    }
    assert result["auth"]["session_cleanup"] == "requested"
    assert pool.calls[4][2]["headers"] == {"Authorization": "Bearer temporary-api-token"}
    assert pool.calls[-1][1].endswith("/api/v1/fleet/logout")


def test_fleet_pair_can_authenticate_when_typed_version_route_requires_auth():
    pool = _Pool(
        [
            _response(401, {}),
            _response(
                200,
                {
                    "user": {"id": 8, "email": "observer@example.invalid"},
                    "token": "temporary-api-token",
                },
            ),
            _response(
                200,
                {
                    "user": {"id": 8, "email": "observer@example.invalid"},
                    "available_teams": [],
                },
            ),
            _response(200, _version()),
            _response(401, {}),
            _response(200, {"count": 3}),
            _response(401, {}),
            _response(200, {"count": 0}),
            _response(
                200,
                {
                    "user": {"id": 8, "email": "observer@example.invalid"},
                    "available_teams": [],
                },
            ),
            _response(200, {}),
        ]
    )
    result = fleetdm.inspect(
        "https://fleet.test",
        pool,
        token=None,
        username="observer@example.invalid",
        password="temporary-password",
    )
    assert result["product"] == "fleetdm" and result["status"] == "identified"
    assert result["product_version"] == "4.70.0"
    assert result["auth"] == {"status": "accepted", "session_cleanup": "requested"}
    assert result["inventory"] == {"host_count": 3, "policy_count": 0, "visible_team_count": 0}
    assert pool.calls[0][1].endswith("/api/v1/fleet/version")
    assert "Authorization" not in pool.calls[0][2]["headers"]
    assert pool.calls[3][1].endswith("/api/v1/fleet/version")
    assert pool.calls[3][2]["headers"] == {"Authorization": "Bearer temporary-api-token"}
    assert "temporary-password" not in repr(result) and "temporary-api-token" not in repr(result)


def test_fleet_bad_pair_on_protected_version_stays_unverified():
    pool = _Pool([_response(401, {}), _response(401, {})])
    result = fleetdm.inspect(
        "https://fleet.test",
        pool,
        token=None,
        username="observer@example.invalid",
        password="wrong",
    )
    assert result["status"] == "unverified" and "product" not in result
    assert result["auth"]["status"] == "rejected"
    assert result["sources"]["version_access"] == "denied"
    assert len(pool.calls) == 2


def test_fleet_login_principal_mismatch_stays_unknown_and_temporary_token_is_revoked():
    pool = _Pool(
        [
            _response(200, _version()),
            _response(
                200,
                {"user": {"id": 8, "email": "other@example.invalid"}, "token": "temporary-token"},
            ),
            _response(
                200,
                {"user": {"id": 8, "email": "other@example.invalid"}, "available_teams": []},
            ),
            _response(200, {"count": 0}),
            _response(403, {}),
            _response(200, {}),
        ]
    )
    result = fleetdm.inspect(
        "https://fleet.test",
        pool,
        token=None,
        username="observer@example.invalid",
        password="temporary-password",
    )
    assert result["auth"]["status"] == "unknown"
    assert result["auth"]["session_cleanup"] == "requested"
    assert result["sources"]["team_catalog_access"] == "unknown"
    assert "visible_team_count" not in result["inventory"]
    assert pool.calls[-1][1].endswith("/api/v1/fleet/logout")
    assert pool.calls[-1][2]["headers"] == {"Authorization": "Bearer temporary-token"}
    assert "temporary-token" not in repr(result)


def test_fleet_discovery_pages_are_computed_and_validate_count_completion(monkeypatch):
    seen_paths = []

    def fake_read_source(_collector, _pool, _base, path, **_kwargs):
        seen_paths.append(path)
        return {
            "hosts": [{"id": 1, "hostname": "private-host", "hardware_serial": "PRIVATE"}],
            "count": 1,
            "meta": {"has_next_results": False, "has_previous_results": False},
        }

    class Collector:
        def __init__(self):
            self.items = []
            self.partials = []
            self.marked = 0
            self.module = "fleetdm"
            self.source_manifest = SourceManifest()
            self.ctx = SimpleNamespace(args=SimpleNamespace(discover_time=900.0))

        def declare_sources(self, *classes):
            for source_class in classes:
                self.source_manifest.declare(self.module + "." + source_class)

        def allowed(self):
            return True

        def add(self, source, rows, *, charge):
            self.items.append((source, rows, charge))

        def partial(self, source, reason):
            self.partials.append((source, reason))

        def mark_accessible_source(self):
            self.marked += 1

    monkeypatch.setattr(fleetdm, "read_source", fake_read_source)
    collector = Collector()
    objects = SpoolingRecords()
    fleetdm._discover_collection(
        collector,
        _Pool([]),
        "https://fleet.test",
        "/api/v1/fleet/hosts",
        "fleet_hosts",
        "hosts",
        {},
        1,
        includes_pagination_meta=False,
        objects=objects,
        object_kind="host",
        scan=False,
    )
    assert seen_paths == ["/api/v1/fleet/hosts?page=0&per_page=100"]
    assert collector.items == []
    assert list(objects) == [{"id": 1, "type": "host", "hostname": "private-host"}]
    assert collector.partials == []


def test_fleet_discovery_accepts_server_page_cap_and_marks_repeat_incomplete(monkeypatch):
    class Collector:
        def __init__(self):
            self.items = []
            self.partials = []
            self.module = "fleetdm"
            self.source_manifest = SourceManifest()
            self.ctx = SimpleNamespace(args=SimpleNamespace(discover_time=900.0))

        def declare_sources(self, *classes):
            for source_class in classes:
                self.source_manifest.declare(self.module + "." + source_class)

        def allowed(self):
            return True

        def add(self, source, rows, *, charge):
            self.items.append((source, rows, charge))

        def partial(self, source, reason):
            self.partials.append((source, reason))

        def mark_accessible_source(self):
            self.items.append(("empty", [], False))

    host_pages = {
        0: {"hosts": [{"id": 1}, {"id": 2}]},
        1: {"hosts": [{"id": 3}, {"id": 4}]},
        2: {"hosts": [{"id": 5}]},
    }
    host_paths = []

    def host_source(collector, _pool, _base, path, *, source_class, **_kwargs):
        page = int(path.split("page=", 1)[1].split("&", 1)[0])
        host_paths.append(path)
        key = collector.module + "." + source_class
        collector.source_manifest.request(key)
        collector.source_manifest.finish(key, complete=True)
        return host_pages[page]

    monkeypatch.setattr(fleetdm, "read_source", host_source)
    host_collector = Collector()
    host_objects = SpoolingRecords()
    fleetdm._discover_collection(
        host_collector,
        _Pool([]),
        "https://fleet.test",
        "/api/v1/fleet/hosts",
        "fleet_hosts",
        "hosts",
        {},
        5,
        includes_pagination_meta=False,
        objects=host_objects,
        object_kind="host",
        scan=False,
    )
    assert host_paths == [
        "/api/v1/fleet/hosts?page=0&per_page=100",
        "/api/v1/fleet/hosts?page=1&per_page=100",
        "/api/v1/fleet/hosts?page=2&per_page=100",
    ]
    assert [row["id"] for row in host_objects] == [1, 2, 3, 4, 5]
    assert host_collector.source_manifest.result()[0]["complete"] is True

    policy_pages = {
        0: {
            "count": 5,
            "policies": [{"id": 1}, {"id": 2}],
            "meta": {"has_next_results": True, "has_previous_results": False},
        },
        1: {
            "count": 5,
            "policies": [{"id": 3}, {"id": 4}],
            "meta": {"has_next_results": True, "has_previous_results": True},
        },
        2: {
            "count": 5,
            "policies": [{"id": 5}],
            "meta": {"has_next_results": False, "has_previous_results": True},
        },
    }
    policy_paths = []

    def policy_source(collector, _pool, _base, path, *, source_class, **_kwargs):
        page = int(path.split("page=", 1)[1].split("&", 1)[0])
        policy_paths.append(path)
        key = collector.module + "." + source_class
        collector.source_manifest.request(key)
        collector.source_manifest.finish(key, complete=True)
        return policy_pages[page]

    monkeypatch.setattr(fleetdm, "read_source", policy_source)
    policy_collector = Collector()
    policy_objects = SpoolingRecords()
    fleetdm._discover_collection(
        policy_collector,
        _Pool([]),
        "https://fleet.test",
        "/api/v1/fleet/global/policies",
        "fleet_policies",
        "policies",
        {},
        5,
        includes_pagination_meta=True,
        objects=policy_objects,
        object_kind="policy",
        scan=False,
    )
    assert policy_paths == [
        "/api/v1/fleet/global/policies?page=0&per_page=100",
        "/api/v1/fleet/global/policies?page=1&per_page=100",
        "/api/v1/fleet/global/policies?page=2&per_page=100",
    ]
    assert [row["id"] for row in policy_objects] == [1, 2, 3, 4, 5]
    assert policy_collector.source_manifest.result()[0]["complete"] is True

    def repeated_source(collector, _pool, _base, _path, *, source_class, **_kwargs):
        key = collector.module + "." + source_class
        collector.source_manifest.request(key)
        collector.source_manifest.finish(key, complete=True)
        return {"hosts": [{"id": 1}, {"id": 2}]}

    monkeypatch.setattr(fleetdm, "read_source", repeated_source)
    repeated_collector = Collector()
    prior_objects = SpoolingRecords()
    fleetdm._discover_collection(
        repeated_collector,
        _Pool([]),
        "https://fleet.test",
        "/api/v1/fleet/hosts",
        "fleet_hosts",
        "hosts",
        {},
        5,
        includes_pagination_meta=False,
        objects=prior_objects,
        object_kind="host",
        scan=False,
    )
    assert [row["id"] for row in prior_objects] == [1, 2]
    assert repeated_collector.partials == [("fleet_hosts", "repeated_page_objects")]
    assert repeated_collector.source_manifest.result()[0]["complete"] is False


def test_fleet_show_inventory_exposes_partial_source_manifest_without_secret_discovery(monkeypatch):
    class Collector:
        module = "fleetdm"

        def __init__(self):
            self.source_manifest = SourceManifest()
            self.partial_reasons = []

        def partial(self, source, reason):
            self.partial_reasons.append(f"{source}: {reason}")

        def result(self):
            return {
                "status": "partial",
                "sources": self.source_manifest.result(),
                "partial_reasons": self.partial_reasons,
            }

    collector = Collector()
    monkeypatch.setattr(fleetdm, "new_collector", lambda *_args, **_kwargs: collector)

    def partial_page(source_collector, _pool, _base, _path, source, *_args, **_kwargs):
        key = "fleetdm.fleet_hosts"
        source_collector.source_manifest.request(key)
        source_collector.source_manifest.finish(key, complete=False)
        source_collector.partial(source, "page_unavailable")

    monkeypatch.setattr(fleetdm, "_discover_collection", partial_page)
    monkeypatch.setattr(fleetdm, "_discover_configuration", lambda *_args, **_kwargs: None)
    pool = _Pool([_response(200, _version()), _response(200, {"count": 0}), _response(403, {})])
    result = fleetdm.inspect("https://fleet.test", pool, token=None, show_inventory=True)
    assert result["object_inventory"]["status"] == "partial"
    assert result["object_inventory"]["sources"][0]["id"] == "fleetdm.fleet_hosts"
    assert result["object_inventory"]["sources"][0]["complete"] is False
    assert result["object_inventory"]["partial_reasons"] == [
        "fleet_hosts: page_unavailable",
        "fleet_policies: access_denied",
    ]
    denied = next(item for item in result["object_inventory"]["sources"] if item["id"] == "fleetdm.fleet_policies")
    assert denied["denied"] == 1 and not denied["complete"]
    assert "content_discovery" not in result


def test_fleet_default_inspection_never_requests_configuration():
    pool = _Pool(
        [
            _response(401, {}),
            _response(200, _version()),
            _response(401, {}),
            _response(200, {"count": 0}),
            _response(401, {}),
            _response(200, {"count": 0}),
            _response(200, _me()),
        ]
    )
    result = fleetdm.inspect("https://fleet.test", pool, token="api-token")
    assert result["sources"]["configuration_access"] == "unknown"
    assert all("/api/v1/fleet/config" not in call[1] for call in pool.calls)


def test_fleet_explicit_discovery_scans_typed_full_config_and_finds_real_private_key():
    pool = _ConfigPool()
    result = fleetdm.inspect("https://fleet.test", pool, token="api-token", discover=True)

    assert result["auth"]["status"] == "accepted"
    assert result["sources"]["configuration_access"] == "allowed"
    config_call = next(call for call in pool.calls if call[1].endswith("/api/v1/fleet/config"))
    assert config_call[2]["headers"] == {"Authorization": "Bearer api-token"}
    assert config_call[2]["follow_redirects_enabled"] is False

    findings = result["content_discovery"]["findings"]
    private_key = next(finding for finding in findings if finding["type"] == "private_key")
    assert private_key["fingerprint"] == sha256(_PRIVATE_KEY_FIXTURE.strip().encode()).hexdigest()
    assert "integrations.google_calendar" in private_key["object_path"]
    assert "api_key_json.private_key" in private_key["object_path"]
    assert all("smtp_settings.password" not in finding["object_path"] for finding in findings)


def test_fleet_show_inventory_projects_only_fixed_config_section_metadata():
    pool = _ConfigPool()
    result = fleetdm.inspect("https://fleet.test", pool, token="api-token", show_inventory=True)

    assert result["sources"]["configuration_access"] == "allowed"
    assert result["inventory"]["configuration_section_count"] == 5
    rows = result["objects"]["fleet_configuration"]
    assert list(rows) == [
        {"type": "configuration_section", "name": "org_info"},
        {"type": "configuration_section", "name": "server_settings"},
        {"type": "configuration_section", "name": "smtp_settings"},
        {"type": "configuration_section", "name": "features"},
        {"type": "configuration_section", "name": "integrations"},
    ]
    assert "content_discovery" not in result
    assert _PRIVATE_KEY_FIXTURE not in repr(rows)
    assert "fixture.invalid" not in repr(rows)
    assert result["object_inventory"]["sources"][-1]["id"] == "fleetdm.fleet_configuration"


def test_fleet_config_denial_and_malformed_schema_are_not_zero_and_keep_prior_findings():
    host_key = "-----BEGIN PRIVATE KEY-----\nS2V5LWZyb20taG9zdA==\n-----END PRIVATE KEY-----\n"
    denied_pool = _ConfigPool(
        config_status=403,
        host_rows=[{"id": 1, "hostname": "synthetic-host", "private_key": host_key}],
    )
    denied = fleetdm.inspect("https://fleet.test", denied_pool, token="api-token", discover=True, show_inventory=True)
    assert denied["sources"]["configuration_access"] == "denied"
    assert "configuration_section_count" not in denied["inventory"]
    assert any(
        finding["fingerprint"] == sha256(host_key.strip().encode()).hexdigest()
        for finding in denied["content_discovery"]["findings"]
    )
    config_manifest = next(
        row for row in denied["object_inventory"]["sources"] if row["id"] == "fleetdm.fleet_configuration"
    )
    assert config_manifest["denied"] == 1 and config_manifest["complete"] is False

    malformed_pool = _ConfigPool(config_doc=_config_doc(valid=False))
    malformed = fleetdm.inspect(
        "https://fleet.test", malformed_pool, token="api-token", discover=True, show_inventory=True
    )
    assert malformed["sources"]["configuration_access"] == "unknown"
    assert "configuration_section_count" not in malformed["inventory"]
    malformed_manifest = next(
        row for row in malformed["object_inventory"]["sources"] if row["id"] == "fleetdm.fleet_configuration"
    )
    assert malformed_manifest["complete"] is False
    assert malformed["content_discovery"]["findings"] == []
