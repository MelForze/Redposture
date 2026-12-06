"""Transport failures must never prove credential acceptance or rejection."""

from __future__ import annotations

import json
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters import awx, fleetdm


def response(status: int, document: Any = None, **flags: Any) -> HttpResponse:
    return HttpResponse(status=status, headers={}, body=json.dumps(document or {}).encode(), **flags)


_FAULTS = [{"error": "response interrupted"}, {"truncated": True}, {"redirect_history": ("https://proxy.invalid/",)}]


def awx_metadata() -> list[HttpResponse]:
    return [
        response(200, {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}}),
        response(200, {key: "/api/v2/" + key + "/" for key in awx._API_ROOT_KEYS}),
        response(
            200,
            {
                "version": "24.6.1",
                "ha": False,
                "active_node": "node",
                "install_uuid": "00000000-0000-4000-8000-000000000001",
                "instances": [
                    {
                        "node": "node",
                        "node_type": "hybrid",
                        "capacity": 10,
                        "uuid": "00000000-0000-4000-8000-000000000002",
                        "version": "24.6.1",
                    }
                ],
                "instance_groups": [{"name": "default", "capacity": 10, "instances": ["node"]}],
            },
        ),
    ]


class Pool:
    def __init__(self, replies: list[HttpResponse]) -> None:
        self.replies = iter(replies)
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append((method, url, kwargs))
        return next(self.replies, response(503))


@pytest.mark.parametrize("flags", _FAULTS)
@pytest.mark.parametrize("credential", ["token", "pair"])
def test_awx_broken_anonymous_denial_never_accepts_credentials(flags: Any, credential: str) -> None:
    pool = Pool(awx_metadata() + [response(401, **flags), response(200, {"id": 1, "username": "reader"})])
    row = awx.inspect(
        "https://awx.invalid",
        pool,
        token="token" if credential == "token" else None,
        **({"username": "reader", "password": "pass"} if credential == "pair" else {}),
    )
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "unknown"
    assert row["auth_required"] is None
    assert len(pool.calls) == 5


@pytest.mark.parametrize("flags", _FAULTS)
@pytest.mark.parametrize("status", [200, 401])
@pytest.mark.parametrize("credential", ["token", "pair"])
def test_awx_broken_supplied_identity_never_decides_credentials(flags: Any, status: int, credential: str) -> None:
    pool = Pool(awx_metadata() + [response(401), response(status, {"id": 1, "username": "reader"}, **flags)])
    row = awx.inspect(
        "https://awx.invalid",
        pool,
        token="token" if credential == "token" else None,
        **({"username": "reader", "password": "pass"} if credential == "pair" else {}),
    )
    assert row["auth"]["status"] == "unknown"
    assert row["auth_required"] is True
    assert row["sources"]["identity_access"] == "unknown"


_VERSION = {"version": "4.70.0", "branch": "version", "revision": "0123456789abcdef"}
_USER = {"id": 1, "email": "reader@example.invalid"}


@pytest.mark.parametrize("flags", _FAULTS)
def test_fleet_broken_password_rejection_stays_unverified(flags: Any) -> None:
    pool = Pool([response(200, _VERSION), response(401, **flags), response(503), response(503)])
    row = fleetdm.inspect("https://fleet.invalid", pool, token=None, username=_USER["email"], password="pass")
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "unknown"
    assert not any(url.endswith("/logout") for _, url, _ in pool.calls)


@pytest.mark.parametrize("flags", _FAULTS)
@pytest.mark.parametrize("dirty", ["anonymous", "supplied"])
def test_fleet_broken_count_never_decides_token(flags: Any, dirty: str) -> None:
    anonymous = response(401, **flags) if dirty == "anonymous" else response(401)
    supplied = response(200, {"count": 0}) if dirty == "anonymous" else response(401, **flags)
    pool = Pool([response(200, _VERSION), anonymous, supplied, response(503)])
    row = fleetdm.inspect("https://fleet.invalid", pool, token="token")
    assert row["auth"]["status"] == "unknown"
    assert row["auth_required"] is (None if dirty == "anonymous" else True)


@pytest.mark.parametrize("flags", _FAULTS)
@pytest.mark.parametrize("dirty", ["login", "me"])
def test_fleet_broken_login_or_identity_never_accepts_pair(flags: Any, dirty: str) -> None:
    login = response(200, {"user": _USER, "token": "temporary-token"}, **(flags if dirty == "login" else {}))
    me = response(200, {"user": _USER}, **(flags if dirty == "me" else {}))
    pool = Pool([response(200, _VERSION), login] + ([me] if dirty == "me" else []) + [response(503)] * 4)
    row = fleetdm.inspect("https://fleet.invalid", pool, token=None, username=_USER["email"], password="pass")
    assert row["auth"]["status"] == "unknown"
    assert not any(url.endswith("/config") for _, url, _ in pool.calls)
