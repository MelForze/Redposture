"""Synthetic response-shape corpus for Veeam, KSC, and FleetDM adapters.

All response documents here are locally authored schema fixtures, not sanitized
captures and not evidence of acceptance by a real product release. Opt in with
REDPOSTURE_INPUT_FUZZ=1; this is Advanced-only offline coverage.
"""

from __future__ import annotations

import json
import os
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run synthetic inventory corpus cases", allow_module_level=True)

from redposture_core.clients.http_api import HttpResponse  # noqa: E402
from redposture_core.inventory_adapters import fleetdm, ksc, veeam  # noqa: E402


def _response(status: int, document: Any = None, *, raw: bytes | None = None) -> HttpResponse:
    body = raw if raw is not None else json.dumps(document).encode()
    return HttpResponse(status=status, headers={"Content-Type": "application/json"}, body=body)


class _SequencePool:
    def __init__(self, replies: list[HttpResponse]) -> None:
        self.replies = iter(replies)
        self.expected_count = len(replies)
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def assert_consumed(self) -> None:
        assert len(self.calls) == self.expected_count
        assert next(self.replies, None) is None

    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append((method, url, kwargs))
        return next(self.replies)

    def request_stream(self, method: str, url: str, *, on_response, on_chunk, **kwargs: Any) -> Any:
        self.calls.append((method, url, kwargs))
        response = next(self.replies)
        on_response(response.status, response.headers)
        if response.body:
            on_chunk(response.body)
        return SimpleNamespace(status=response.status, error=response.error, truncated=response.truncated)


_VBR_ID = "b2838e12-c368-4023-8801-a61629788def"
_VBR_INFO = {"vbrId": _VBR_ID, "platform": "Linux", "buildVersion": "13.1.2.57"}
_VBR_EMPTY = {"pagination": {"total": 0, "count": 0}, "data": []}


def _finish_objects(result: dict[str, Any]) -> None:
    for records in result.get("objects", {}).values():
        records.finish()
        records._temporary.cleanup()


def test_veeam_typed_version_accepts_json_format_variants_and_rejects_html_login_page() -> None:
    # Synthetic variants use the exact serverInfo fields and VBR 13 build shape
    # checked by _identity_build; whitespace and key order are wire-format only.
    for raw in (
        json.dumps(_VBR_INFO, separators=(",", ":")).encode(),
        json.dumps({"buildVersion": "13.1.2.57", "platform": "Linux", "vbrId": _VBR_ID}, indent=2).encode(),
    ):
        pool = _SequencePool([_response(200, raw=raw), _response(200, _VBR_EMPTY), _response(200, _VBR_EMPTY)])
        result = veeam.inspect("https://vbr.synthetic.invalid", pool, token=None)
        assert result["status"] == "identified"
        assert result["product_version"] == "13.1.2.57"
        pool.assert_consumed()

    html_pool = _SequencePool([_response(200, raw=b"<html><title>Sign in</title></html>")])
    html = veeam.inspect("https://vbr.synthetic.invalid", html_pool, token=None)
    assert html["status"] == "unverified"
    assert html["product_version"] is None
    html_pool.assert_consumed()


def test_veeam_bad_catalog_pagination_keeps_completed_sibling_catalog() -> None:
    # VBR REST catalog schema is pagination{total,count} plus data rows. The
    # repository total below intentionally disagrees with returned page rows.
    pool = _SequencePool(
        [
            _response(200, _VBR_INFO),
            _response(200, {"pagination": {"total": 2, "count": 1}, "data": [{}]}),
            _response(200, _VBR_EMPTY),
            _response(
                200,
                {
                    "pagination": {"total": 2, "count": 1, "skip": 0, "limit": 100},
                    "data": [{"id": "r1", "name": "repo"}],
                },
            ),
            _response(200, {"pagination": {"total": 0, "count": 0, "skip": 0, "limit": 100}, "data": []}),
        ]
    )
    result = veeam.inspect("https://vbr.synthetic.invalid", pool, token=None, show_inventory=True)
    try:
        assert result["status"] == "identified"
        assert result["object_inventory"]["status"] == "partial"
        assert "repositories" not in result["objects"]
        assert list(result["objects"]["backups"]) == []
        pool.assert_consumed()
        assert [url.split(".invalid", 1)[1] for _, url, _ in pool.calls] == [
            "/api/v1/serverInfo",
            "/api/v1/backupInfrastructure/repositories?limit=1",
            "/api/v1/backups?limit=1",
            "/api/v1/backupInfrastructure/repositories?limit=100&skip=0",
            "/api/v1/backups?limit=100&skip=0",
        ]
    finally:
        _finish_objects(result)


def test_ksc_version_metadata_variants_and_denied_anonymous_evidence() -> None:
    # Synthetic metadata follows the documented GetStaticInfo PxgRetVal wire
    # fields already consumed by the adapter. Missing release ID is not a
    # product-version variant the implementation recognizes.
    base_info = {
        "KLADMSRV_PRODUCT_NAME": "Kaspersky Security Center Linux",
        "KLADMSRV_PRODUCT_FULL_VERSION": "17.0.0.3992",
        "KLADMSRV_SERVER_VERSION_ID": 100,
    }
    for values in (base_info, dict(reversed(list(base_info.items())))):
        pool = _SequencePool([_response(200, {"PxgRetVal": values})])
        result = ksc.inspect("https://ksc.synthetic.invalid", pool, token=None)
        assert result["status"] == "identified"
        assert result["product_version"] == "17.0.0.3992"
        assert result["auth"]["status"] == "anonymous"
        assert result["auth_required"] is None
        pool.assert_consumed()

    restricted_pool = _SequencePool(
        [
            _response(200, {"PxgRetVal": base_info}),
            _response(200, {"PxgRetVal": base_info}),
            _response(403, {}),
            _response(200, {}),
        ]
    )
    restricted = ksc.inspect(
        "https://ksc.synthetic.invalid",
        restricted_pool,
        token="fixture-session",
    )
    assert restricted["status"] == "identified"
    assert restricted["auth"]["status"] == "accepted"
    assert restricted["auth_required"] is True
    assert [url.rsplit("/", 1)[-1] for _, url, _ in restricted_pool.calls] == [
        "HostGroup.GetStaticInfo",
        "HostGroup.GetStaticInfo",
        "Session.Ping",
        "Session.Ping",
    ]
    restricted_pool.assert_consumed()

    unavailable = ksc.inspect("https://ksc.synthetic.invalid", _SequencePool([_response(503, {})]), token=None)
    assert unavailable["status"] == "unverified"
    assert unavailable["auth_required"] is None


@pytest.mark.parametrize("login_status,expected", [(401, "rejected"), (503, "unknown")])
def test_ksc_pair_rejection_is_distinct_from_unavailable_verification(login_status: int, expected: str) -> None:
    info = {
        "PxgRetVal": {
            "KLADMSRV_PRODUCT_NAME": "Kaspersky Security Center Linux",
            "KLADMSRV_PRODUCT_FULL_VERSION": "17.0.0.3992",
            "KLADMSRV_SERVER_VERSION_ID": 100,
        }
    }
    pool = _SequencePool([_response(login_status, {}), _response(200, info)])
    result = ksc.inspect(
        "https://ksc.synthetic.invalid",
        pool,
        token=None,
        username="fixture-user",
        password="fixture-password",
    )
    assert result["status"] == "identified"
    assert result["auth"]["status"] == expected
    pool.assert_consumed()


class _FleetPool:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append(url)
        if url.endswith("/api/v1/fleet/version"):
            return _response(200, {"version": "4.70.0", "branch": "version", "revision": "0123456789abcdef"})
        if url.endswith("/hosts/count?page=0&per_page=1"):
            return _response(200, {"count": 1})
        if url.endswith("/policies/count"):
            return _response(200, {"count": 0})
        raise AssertionError(f"unexpected synthetic FleetDM route: {url}")

    def request_stream(self, method: str, url: str, *, on_response, on_chunk, **kwargs: Any) -> Any:
        self.calls.append(url)
        document: dict[str, Any]
        if "/fleet/hosts?page=0&per_page=100" in url:
            status, document = 200, {"hosts": [{"id": "not-an-integer", "hostname": "synthetic"}]}
        elif "/fleet/global/policies?page=0&per_page=100" in url:
            status, document = (
                200,
                {
                    "policies": [],
                    "count": 0,
                    "meta": {"has_next_results": False, "has_previous_results": False},
                },
            )
        elif url.endswith("/fleet/config"):
            status, document = 503, {}
        else:
            raise AssertionError(f"unexpected synthetic FleetDM stream route: {url}")
        on_response(status, {"content-type": "application/json"})
        if status == 200:
            on_chunk(json.dumps(document).encode())
        return SimpleNamespace(status=status, error=None, truncated=False)


def test_fleetdm_malformed_host_page_preserves_completed_policy_sibling_and_partial_state() -> None:
    pool = _FleetPool()
    result = fleetdm.inspect("https://fleet.synthetic.invalid", pool, token=None, discover=True, show_inventory=True)
    try:
        assert result["status"] == "identified"
        assert result["auth_required"] is False
        assert result["inventory"]["host_count"] == 1
        assert result["inventory"]["policy_count"] == 0
        assert result["object_inventory"]["status"] == "partial"
        assert list(result["objects"]["fleet_hosts"]) == []
        assert list(result["objects"]["fleet_policies"]) == []
        assert any("fleet_hosts" in reason for reason in result["object_inventory"]["partial_reasons"])
        assert len(pool.calls) == 6
    finally:
        _finish_objects(result)


def test_fleetdm_protected_counts_and_unavailable_pair_verification_are_distinct() -> None:
    # A successful login/version shape alone is not target-bound evidence that
    # auth is required. This token has no anonymous denial and remains unknown.
    pool = _SequencePool(
        [
            _response(200, {"version": "4.70.0", "branch": "version", "revision": "0123456789abcdef"}),
            _response(503, {}),
            _response(503, {}),
            _response(503, {}),
        ]
    )
    result = fleetdm.inspect(
        "https://fleet.synthetic.invalid",
        pool,
        token="fixture-token",
    )
    assert result["status"] == "identified"
    assert result["auth"]["status"] == "unknown"
    assert result["auth_required"] is None
    assert result["sources"]["host_catalog_access"] == "unknown"
    assert result["sources"]["policy_catalog_access"] == "unknown"
    pool.assert_consumed()


@pytest.mark.parametrize("module", ["veeam", "ksc", "fleetdm"])
@pytest.mark.parametrize("version", [None, 13, "", "unknown", "13.1.2.57"])
def test_synthetic_version_shape_corpus_does_not_invent_release_or_auth_requirement(module: str, version: Any) -> None:
    valid = version == "13.1.2.57"
    adapter: ModuleType
    if module == "veeam":
        document = {**_VBR_INFO, "buildVersion": version}
        replies = [_response(200, document)]
        if valid:
            replies += [_response(200, _VBR_EMPTY), _response(200, _VBR_EMPTY)]
        adapter = veeam
    elif module == "ksc":
        document = {
            "PxgRetVal": {
                "KLADMSRV_PRODUCT_NAME": "Kaspersky Security Center Linux",
                "KLADMSRV_PRODUCT_FULL_VERSION": version,
                "KLADMSRV_SERVER_VERSION_ID": 100,
            }
        }
        replies = [_response(200, document)]
        adapter = ksc
    else:
        document = {"version": version, "branch": "synthetic", "revision": "0123456789abcdef"}
        replies = [_response(200, document)]
        if valid:
            replies += [_response(403, {}), _response(403, {})]
        adapter = fleetdm
    pool = _SequencePool(replies)
    result = adapter.inspect("https://corpus.synthetic.invalid", pool, token=None)
    assert result["status"] == ("identified" if valid else "unverified")
    assert result["product_version"] == (version if valid else None)
    expected_auth = (False if module == "veeam" else True if module == "fleetdm" else None) if valid else None
    assert result["auth_required"] is expected_auth
    pool.assert_consumed()


def test_veeam_restricted_token_proves_identity_without_inventing_catalog_access() -> None:
    pool = _SequencePool(
        [
            _response(403, {}),
            _response(200, _VBR_INFO),
            _response(403, {}),
            _response(403, {}),
        ]
    )
    result = veeam.inspect("https://vbr.synthetic.invalid", pool, token="fixture-token")
    assert result["status"] == "identified"
    assert result["auth_required"] is True
    assert result["auth"]["status"] == "accepted"
    assert result["sources"]["repositories"] == "denied"
    assert result["sources"]["backups"] == "denied"
    assert result["inventory"] == {}
    assert "Authorization" not in pool.calls[0][2]["headers"]
    assert pool.calls[1][2]["headers"]["Authorization"] == "Bearer fixture-token"
    pool.assert_consumed()


def test_fleetdm_restricted_token_keeps_allowed_and_denied_counts_separate() -> None:
    pool = _SequencePool(
        [
            _response(200, {"version": "4.70.0", "branch": "synthetic", "revision": "0123456789abcdef"}),
            _response(403, {}),
            _response(200, {"count": 2}),
            _response(403, {}),
            _response(403, {}),
            _response(200, {"user": {"id": 1}, "available_teams": []}),
        ]
    )
    result = fleetdm.inspect("https://fleet.synthetic.invalid", pool, token="fixture-token")
    assert result["status"] == "identified"
    assert result["auth_required"] is True
    assert result["auth"]["status"] == "accepted"
    assert result["inventory"]["host_count"] == 2
    assert "policy_count" not in result["inventory"]
    assert result["inventory"]["visible_team_count"] == 0
    assert result["sources"]["host_catalog_access"] == "allowed"
    assert result["sources"]["policy_catalog_access"] == "denied"
    assert pool.calls[1][2]["headers"] == {}
    assert pool.calls[2][2]["headers"]["Authorization"] == "Bearer fixture-token"
    pool.assert_consumed()


"""Corpus provenance: synthetic, locally authored schema cases only.

Veeam cases use the VBR 13 serverInfo/catalog fields validated in
inventory_adapters.veeam; KSC uses the existing GetStaticInfo DTO field names;
FleetDM uses the adapter's /api/v1/fleet version, count, and paginated collection
schemas. No sanitized product captures or claims about real product behavior are
included. Each service is exercised only through its adapter's inspect entrypoint
and local response doubles.
"""
