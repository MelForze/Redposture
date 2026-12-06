from __future__ import annotations

import base64
import json
from types import SimpleNamespace

from redposture_core.discovery_sources import SourceManifest
from redposture_core.discovery_spool import SpoolingRecords
from redposture_core.inventory_adapters import awx


def _response(status: int, body: object, *, error: str | None = None):
    return SimpleNamespace(status=status, body=json.dumps(body).encode(), error=error, truncated=False)


def _identity(username: str = "operator"):
    return {
        "count": 1,
        "next": None,
        "previous": None,
        "results": [{"id": 17, "username": username, "first_name": "SECRET"}],
    }


def _root():
    return {key: "/api/v2/" + key + "/" for key in awx._API_ROOT_KEYS}


def _ping(version: str = "24.6.1"):
    return {
        "ha": False,
        "version": version,
        "active_node": "awx-test-node",
        "install_uuid": "00000000-0000-4000-8000-000000000001",
        "instances": [
            {
                "node": "awx-test-node",
                "node_type": "hybrid",
                "uuid": "00000000-0000-4000-8000-000000000002",
                "capacity": 100,
                "version": version,
            }
        ],
        "instance_groups": [{"name": "default", "capacity": 100, "instances": ["awx-test-node"]}],
    }


def _collection(count: int, *, next_page: str | None = None):
    return {
        "count": count,
        "next": next_page or ("https://awx.test/api/v2/page/2/" if count > 1 else None),
        "previous": None,
        "results": [{"name": "SECRET object"}] if count > 0 else [],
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


def test_awx_identifies_and_accepts_token_only_after_protected_me_evidence():
    pool = _Pool(
        [
            _response(200, {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}),
            _response(200, _root()),
            _response(200, _ping()),
            _response(403, {"detail": "authentication required"}),
            _response(200, _identity()),
            _response(200, _collection(13, next_page="https://other-origin.invalid/page/2")),
            _response(200, _collection(21)),
            _response(403, _collection(99)),
            _response(200, _collection(34)),
        ]
    )
    result = awx.inspect("https://awx.test", pool, token="operator-token")
    assert result == {
        "product": "awx",
        "status": "identified",
        "product_version": "24.6.1",
        "auth": {"status": "accepted"},
        "auth_required": True,
        "auth_required_evidence": {"source": "GET /api/v2/me/", "reason": "anonymous_access_denied"},
        "sources": {
            "identity_access": "allowed",
            "organization_catalog_access": "allowed",
            "project_catalog_access": "allowed",
            "inventory_catalog_access": "denied",
            "job_template_catalog_access": "allowed",
        },
        "inventory": {"organization_count": 13, "project_count": 21, "job_template_count": 34},
    }
    assert all(call[0] == "GET" for call in pool.calls)
    assert all(call[1].startswith("https://awx.test/") for call in pool.calls)
    assert pool.calls[4][2]["headers"] == {"Authorization": "Bearer operator-token"}
    assert all("page_size=1" in call[1] for call in pool.calls[5:])
    assert len(pool.calls) == 9
    assert "SECRET" not in repr(result)


def test_awx_anonymous_baseline_does_not_claim_token_acceptance_or_account_identity():
    root = {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}
    pool = _Pool(
        [
            _response(200, root),
            _response(200, _root()),
            _response(200, _ping()),
            _response(200, _identity("same-public-response")),
            _response(200, _identity("same-public-response")),
        ]
    )
    result = awx.inspect("https://awx.test", pool, token="token")
    assert result["status"] == "identified"
    assert result["auth"]["status"] == "unknown"
    assert result["sources"]["identity_access"] == "allowed"
    assert result["sources"]["inventory_catalog_access"] == "unknown"
    assert result["inventory"] == {}


def test_awx_rejects_malformed_paginated_me_identity_before_accepting_token():
    malformed_identities = [
        {
            "id": 17,
            "username": "operator",
            "count": 0,
            "next": None,
            "previous": None,
            "results": [{"id": 17, "username": "operator"}],
        },
        {"count": 2, "next": None, "previous": None, "results": [{"id": 17, "username": "operator"}]},
        {"count": 1, "next": "/api/v2/me/?page=2", "previous": None, "results": [{"id": 17, "username": "operator"}]},
        {"count": 1, "next": None, "previous": "/api/v2/me/?page=1", "results": [{"id": 17, "username": "operator"}]},
    ]
    for malformed in malformed_identities:
        pool = _Pool(
            [
                _response(200, {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}),
                _response(200, _root()),
                _response(200, _ping()),
                _response(403, {}),
                _response(200, malformed),
            ]
        )
        result = awx.inspect("https://awx.test", pool, token="operator-token")
        assert result["status"] == "identified"
        assert result["auth"]["status"] == "unknown"
        assert result["sources"]["identity_access"] == "unknown"
        assert result["inventory"] == {}
        assert len(pool.calls) == 5


def test_awx_basic_auth_requires_matching_me_principal_before_reuse():
    pool = _Pool(
        [
            _response(200, {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}),
            _response(200, _root()),
            _response(200, _ping()),
            _response(403, {}),
            _response(200, _identity("operator")),
            _response(200, _collection(1)),
            _response(200, _collection(0)),
            _response(403, {}),
            _response(200, _collection(3)),
        ]
    )
    result = awx.inspect("https://awx.test", pool, token=None, username="operator", password="s3cret")
    expected_auth = "Basic " + base64.b64encode(b"operator:s3cret").decode("ascii")
    assert result["auth"] == {"status": "accepted"}
    assert result["inventory"] == {"organization_count": 1, "project_count": 0, "job_template_count": 3}
    assert pool.calls[4][2]["headers"]["Authorization"] == expected_auth
    assert all(call[2]["headers"].get("Authorization") == expected_auth for call in pool.calls[5:])
    assert "s3cret" not in repr(result)


def test_awx_basic_auth_401_rejected_but_403_or_principal_mismatch_unknown():
    for status, identity, expected in (
        (401, {}, "rejected"),
        (403, {}, "unknown"),
        (200, _identity("another-user"), "unknown"),
    ):
        pool = _Pool(
            [
                _response(200, {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}),
                _response(200, _root()),
                _response(200, _ping()),
                _response(403, {}),
                _response(status, identity),
            ]
        )
        result = awx.inspect("https://awx.test", pool, token=None, username="operator", password="s3cret")
        assert result["auth"]["status"] == expected
        assert result["inventory"] == {}
        assert len(pool.calls) == 5


def test_awx_basic_pair_does_not_accept_public_matching_me_identity():
    public = _identity("operator")
    pool = _Pool(
        [
            _response(200, {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}),
            _response(200, _root()),
            _response(200, _ping()),
            _response(200, public),
            _response(200, public),
        ]
    )
    result = awx.inspect("https://awx.test", pool, token=None, username="operator", password="wrong")
    assert result["auth"]["status"] == "unknown"
    assert result["sources"]["identity_access"] == "allowed"
    assert result["inventory"] == {}


def test_awx_basic_auth_accepts_explicit_empty_password_after_protected_identity():
    pool = _Pool(
        [
            _response(200, {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}),
            _response(200, _root()),
            _response(200, _ping()),
            _response(403, {}),
            _response(200, _identity()),
            _response(200, _collection(0)),
            _response(200, _collection(0)),
            _response(200, _collection(0)),
            _response(200, _collection(0)),
        ]
    )
    result = awx.inspect("https://awx.test", pool, token=None, username="operator", password="")
    expected_auth = "Basic " + base64.b64encode(b"operator:").decode("ascii")
    assert result["auth"]["status"] == "accepted"
    assert pool.calls[4][2]["headers"]["Authorization"] == expected_auth
    assert all(call[2]["headers"].get("Authorization") == expected_auth for call in pool.calls[5:])


def test_awx_anonymous_inventory_denial_keeps_service_identity_and_counts_only_success():
    pool = _Pool(
        [
            _response(200, {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}),
            _response(200, _root()),
            _response(200, _ping()),
            _response(403, {}),
            _response(200, _collection(2)),
            _response(200, _collection(3)),
            _response(403, _collection(77)),
            _response(200, _collection(4)),
        ]
    )
    result = awx.inspect("https://awx.test", pool, token=None)
    assert result["status"] == "identified" and result["product"] == "awx"
    assert result["auth"]["status"] == "anonymous"
    assert result["sources"]["inventory_catalog_access"] == "denied"
    assert result["inventory"] == {"organization_count": 2, "project_count": 3, "job_template_count": 4}


def test_awx_rejects_contradictory_first_page_totals_without_following_server_links():
    pool = _Pool(
        [
            _response(200, {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}),
            _response(200, _root()),
            _response(200, _ping()),
            _response(403, {}),
            _response(
                200,
                {"count": 12, "next": "https://outside.invalid/page/2", "previous": None, "results": []},
            ),
            _response(200, _collection(0)),
            _response(200, _collection(1)),
            _response(200, _collection(2)),
        ]
    )
    result = awx.inspect("https://awx.test", pool, token=None)
    assert result["sources"]["organization_catalog_access"] == "unknown"
    assert result["sources"]["project_catalog_access"] == "allowed"
    assert result["inventory"]["project_count"] == 0
    assert result["inventory"]["inventory_count"] == 1
    assert result["inventory"]["job_template_count"] == 2
    assert "organization_count" not in result["inventory"]
    assert all(call[1].startswith("https://awx.test/") for call in pool.calls)


def test_awx_rejects_bogus_count_types_and_overfull_first_pages():
    pool = _Pool(
        [
            _response(200, {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}),
            _response(200, _root()),
            _response(200, _ping()),
            _response(403, {}),
            _response(200, {"count": True, "next": None, "previous": None, "results": [{}]}),
            _response(200, {"count": 2, "next": "/api/v2/projects/?page=2", "previous": None, "results": [{}, {}]}),
            _response(200, _collection(1)),
            _response(200, _collection(0)),
        ]
    )
    result = awx.inspect("https://awx.test", pool, token=None)
    assert result["sources"]["organization_catalog_access"] == "unknown"
    assert result["sources"]["project_catalog_access"] == "unknown"
    assert "organization_count" not in result["inventory"]
    assert "project_count" not in result["inventory"]
    assert result["inventory"]["inventory_count"] == 1
    assert result["inventory"]["job_template_count"] == 0


def test_awx_generic_or_malformed_responses_and_transport_failures_stay_unverified():
    generic = awx.inspect("https://proxy.test", _Pool([_response(200, {"description": "API"})]), token=None)
    assert generic["status"] == "unverified" and "product" not in generic
    malformed = awx.inspect(
        "https://awx.test",
        _Pool(
            [
                _response(200, {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}),
                _response(200, _root()),
                _response(200, _ping("unknown")),
            ]
        ),
        token=None,
    )
    assert malformed["status"] == "unverified" and "product" not in malformed
    failed = awx.inspect("https://proxy.test", _Pool([RuntimeError("proxy secret detail")]), token=None)
    assert failed["status"] == "unverified" and "proxy secret detail" not in repr(failed)


def test_awx_discovery_uses_computed_pages_and_rejects_mismatched_page_totals(monkeypatch):
    read_paths = []

    def fake_read_source(_collector, _pool, _base, path, **_kwargs):
        read_paths.append(path)
        return {
            "count": 1,
            "next": None,
            "previous": None,
            "results": [{"id": 4, "name": "fixture", "credential": "PRIVATE"}],
        }

    class Collector:
        def __init__(self):
            self.items = []
            self.partials = []
            self.module = "awx"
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
            raise AssertionError("nonempty result must be added")

    monkeypatch.setattr(awx, "read_source", fake_read_source)
    collector = Collector()
    objects = SpoolingRecords()
    awx._discover_collection(
        collector,
        _Pool([]),
        "https://awx.test",
        "projects",
        "project_count",
        {},
        1,
        objects=objects,
        object_kind="project",
        scan=False,
    )
    assert read_paths == ["/api/v2/projects/?page_size=100&page=1"]
    assert collector.items == []
    assert list(objects) == [{"id": 4, "type": "project", "name": "fixture"}]
    assert collector.partials == []

    monkeypatch.setattr(
        awx,
        "read_source",
        lambda *_args, **_kwargs: {
            "count": 2,
            "next": "/api/v2/projects/?page=2",
            "previous": None,
            "results": [{"id": True}],
        },
    )
    malformed = Collector()
    awx._discover_collection(
        malformed,
        _Pool([]),
        "https://awx.test",
        "projects",
        "project_count",
        {},
        2,
        objects=None,
        object_kind="project",
        scan=False,
    )
    assert malformed.partials == [("project_count", "invalid_pagination_schema")]
    assert malformed.items == []


def test_awx_discovery_accepts_server_page_cap_and_marks_repeat_incomplete(monkeypatch):
    class Collector:
        def __init__(self):
            self.items = []
            self.partials = []
            self.module = "awx"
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

    pages = {
        1: {"count": 5, "next": "/api/v2/projects/?page=2", "previous": None, "results": [{"id": 1}, {"id": 2}]},
        2: {
            "count": 5,
            "next": "/api/v2/projects/?page=3",
            "previous": "/api/v2/projects/?page=1",
            "results": [{"id": 3}, {"id": 4}],
        },
        3: {"count": 5, "next": None, "previous": "/api/v2/projects/?page=2", "results": [{"id": 5}]},
    }
    requested = []

    def page_source(collector, _pool, _base, path, *, source_class, **_kwargs):
        page = int(path.rsplit("=", 1)[1])
        requested.append(path)
        manifest_source = collector.module + "." + source_class
        collector.source_manifest.request(manifest_source)
        collector.source_manifest.finish(manifest_source, complete=True)
        return pages[page]

    monkeypatch.setattr(awx, "read_source", page_source)
    objects = SpoolingRecords()
    collector = Collector()
    awx._discover_collection(
        collector,
        _Pool([]),
        "https://awx.test",
        "projects",
        "project_count",
        {},
        5,
        objects=objects,
        object_kind="project",
        scan=False,
    )
    assert requested == [
        "/api/v2/projects/?page_size=100&page=1",
        "/api/v2/projects/?page_size=100&page=2",
        "/api/v2/projects/?page_size=100&page=3",
    ]
    assert [item["id"] for item in objects] == [1, 2, 3, 4, 5]
    assert collector.source_manifest.result()[0]["complete"] is True

    repeated = {
        "count": 5,
        "next": "/api/v2/projects/?page=2",
        "previous": None,
        "results": [{"id": 1}, {"id": 2}],
    }
    repeated_second = {
        "count": 5,
        "next": "/api/v2/projects/?page=3",
        "previous": "/api/v2/projects/?page=1",
        "results": [{"id": 1}, {"id": 2}],
    }

    def repeated_source(collector, _pool, _base, path, *, source_class, **_kwargs):
        manifest_source = collector.module + "." + source_class
        collector.source_manifest.request(manifest_source)
        collector.source_manifest.finish(manifest_source, complete=True)
        return repeated if "page=1" in path else repeated_second

    monkeypatch.setattr(awx, "read_source", repeated_source)
    repeated_collector = Collector()
    prior_objects = SpoolingRecords()
    awx._discover_collection(
        repeated_collector,
        _Pool([]),
        "https://awx.test",
        "projects",
        "project_count",
        {},
        5,
        objects=prior_objects,
        object_kind="project",
        scan=False,
    )
    assert [item["id"] for item in prior_objects] == [1, 2]
    assert repeated_collector.partials == [("project_count", "repeated_page_objects")]
    assert repeated_collector.source_manifest.result()[0]["complete"] is False


def test_awx_show_inventory_exposes_partial_source_manifest_without_secret_discovery(monkeypatch):
    class Collector:
        module = "awx"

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
    monkeypatch.setattr(awx, "new_collector", lambda *_args, **_kwargs: collector)

    def partial_page(source_collector, _pool, _base, _path, source, *_args, **_kwargs):
        key = "awx.awx_organizations"
        source_collector.source_manifest.request(key)
        source_collector.source_manifest.finish(key, complete=False)
        source_collector.partial(source, "page_unavailable")

    monkeypatch.setattr(awx, "_discover_collection", partial_page)
    pool = _Pool(
        [
            _response(200, {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}),
            _response(200, _root()),
            _response(200, _ping()),
            _response(403, {}),
            _response(200, _collection(1)),
            _response(403, {}),
            _response(403, {}),
            _response(403, {}),
        ]
    )
    result = awx.inspect("https://awx.test", pool, token=None, show_inventory=True)
    assert result["object_inventory"]["status"] == "partial"
    assert result["object_inventory"]["sources"][0]["id"] == "awx.awx_organizations"
    assert result["object_inventory"]["sources"][0]["complete"] is False
    assert result["object_inventory"]["partial_reasons"] == [
        "organization_count: page_unavailable",
        "awx_projects: access_denied",
        "awx_inventories: access_denied",
        "awx_job_templates: access_denied",
    ]
    denied = result["object_inventory"]["sources"][1:]
    assert len(denied) == 3 and all(item["denied"] == 1 and not item["complete"] for item in denied)
    assert "content_discovery" not in result
