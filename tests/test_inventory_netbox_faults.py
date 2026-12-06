"""Damaged login/identity responses do not decide NetBox credential states."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters import netbox

_FAULTS = [{"error": "read failed"}, {"truncated": True}, {"redirect_history": ("https://other.invalid",)}]
_ROOT = {"dcim": "/api/dcim/", "ipam": "/api/ipam/", "status": "/api/status/"}


def reply(status: int, document: Any, **kwargs: Any) -> HttpResponse:
    body = document.encode() if isinstance(document, str) else json.dumps(document).encode()
    return HttpResponse(status=status, body=body, headers=kwargs.pop("headers", {}), **kwargs)


def form() -> HttpResponse:
    return reply(
        200,
        '<input type="hidden" name="csrfmiddlewaretoken" value="csrf-value">',
        headers={"Set-Cookie": "csrftoken=csrf-cookie; Path=/"},
    )


def login() -> HttpResponse:
    return reply(302, "", headers={"Set-Cookie": "sessionid=owned-session; Path=/; HttpOnly", "Location": "/api/"})


class Pool:
    def __init__(self, replies: list[HttpResponse]) -> None:
        self.replies = iter(replies)
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append((method, url, kwargs))
        return next(self.replies)


@pytest.mark.parametrize("flags", _FAULTS)
def test_invalid_login_401_is_unknown_when_response_is_incomplete(flags: dict[str, Any]) -> None:
    pool = Pool([form(), replace(reply(401, {}), **flags)])
    assert netbox._session_login(pool, "https://netbox.invalid", "u", "p") == (None, "unknown", False)


@pytest.mark.parametrize("flags", _FAULTS)
def test_damaged_session_creation_is_not_reused_for_identity_or_catalogs(flags: dict[str, Any]) -> None:
    pool = Pool([form(), replace(login(), **flags)])
    assert netbox._session_login(pool, "https://netbox.invalid", "u", "p") == (None, "unknown", False)
    assert len(pool.calls) == 2


@pytest.mark.parametrize("flags", _FAULTS)
def test_invalid_identity_does_not_accept_but_preserves_owned_session_for_cleanup(flags: dict[str, Any]) -> None:
    pool = Pool([form(), login(), replace(reply(200, {"id": 7, "username": "u"}), **flags)])
    headers, state, created = netbox._session_login(pool, "https://netbox.invalid", "u", "p")
    assert state == "unknown" and created is True
    assert headers == {"Cookie": "sessionid=owned-session"}


def test_clean_302_is_a_login_result_not_a_followed_redirect_failure() -> None:
    pool = Pool([form(), login(), reply(200, {"id": 7, "username": "u"})])
    _headers, state, created = netbox._session_login(pool, "https://netbox.invalid", "u", "p")
    assert state == "accepted" and created is True


@pytest.mark.parametrize("flags", _FAULTS)
def test_damaged_anonymous_count_denial_does_not_admit_token(flags: dict[str, Any]) -> None:
    pool = Pool(
        [
            reply(200, _ROOT, headers={"API-Version": "4.5"}),
            reply(200, {"netbox-version": "4.5.3"}),
            replace(reply(401, {}), **flags),
            reply(403, {}),
            reply(403, {}),
        ]
    )
    row = netbox.inspect("https://netbox.invalid", pool, token="preissued")
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "unknown"
    assert all("Authorization" not in call[2].get("headers", {}) for call in pool.calls)


@pytest.mark.parametrize("flags", _FAULTS)
def test_damaged_authenticated_root_never_verifies_product_or_token(flags: dict[str, Any]) -> None:
    pool = Pool([reply(401, {}), replace(reply(200, _ROOT, headers={"API-Version": "4.5"}), **flags)])
    row = netbox.inspect("https://netbox.invalid", pool, token="preissued")
    assert row["status"] == "unverified"
    assert row["auth"]["status"] == "unknown"
