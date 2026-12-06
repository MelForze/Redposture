"""Mocked credential-session tests for direct VBR REST inventory."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs

from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters import veeam


def _response(
    status: int,
    payload: Any = None,
    *,
    error: str | None = None,
    truncated: bool = False,
) -> HttpResponse:
    body = b"" if payload is None else json.dumps(payload).encode()
    return HttpResponse(status=status, headers={}, body=body, error=error, truncated=truncated)


_SERVER = {
    "vbrId": "b2838e12-c368-4023-8801-a61629788def",
    "platform": "Windows",
    "buildVersion": "13.1.2.57",
}
_REPOSITORIES = {"pagination": {"total": 2, "count": 1}, "data": [{}]}
_BACKUPS = {"pagination": {"total": 0, "count": 0}, "data": []}


class _Pool:
    def __init__(self, responses: list[HttpResponse]) -> None:
        self.responses = iter(responses)
        self.calls: list[tuple[str, str, dict[str, str], bytes | None]] = []

    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append((method, url, kwargs["headers"], kwargs.get("body")))
        return next(self.responses)


def test_vbr_username_password_requires_denied_anonymous_server_info_and_logs_out() -> None:
    access = "fixture-access-token-never-render"
    pool = _Pool(
        [
            _response(401),
            _response(200, {"access_token": access, "token_type": "bearer", "expires_in": 900}),
            _response(200, _SERVER),
            _response(200, _REPOSITORIES),
            _response(200, _BACKUPS),
            _response(200, {}),
        ]
    )

    result = veeam.inspect(
        "https://vbr.invalid",
        pool,
        token=None,
        username="fixture-reader",
        password="input-only-password",
    )

    assert result["product"] == "veeam" and result["status"] == "identified"
    assert result["product_version"] == "13.1.2.57"
    assert result["auth"] == {"status": "accepted"}
    assert result["inventory"] == {"visible_repository_count": 2, "visible_backup_count": 0}
    assert result["sources"]["session_cleanup"] == "allowed"
    assert [call[:2] for call in pool.calls] == [
        ("GET", "https://vbr.invalid/api/v1/serverInfo"),
        ("POST", "https://vbr.invalid/api/oauth2/token"),
        ("GET", "https://vbr.invalid/api/v1/serverInfo"),
        ("GET", "https://vbr.invalid/api/v1/backupInfrastructure/repositories?limit=1"),
        ("GET", "https://vbr.invalid/api/v1/backups?limit=1"),
        ("POST", "https://vbr.invalid/api/oauth2/logout"),
    ]
    form = parse_qs(pool.calls[1][3].decode())
    assert form == {
        "grant_type": ["Password"],
        "username": ["fixture-reader"],
        "password": ["input-only-password"],
    }
    assert pool.calls[1][2]["Content-Type"] == "application/x-www-form-urlencoded"
    assert pool.calls[2][2]["Authorization"] == f"Bearer {access}"
    assert pool.calls[3][2]["Authorization"] == f"Bearer {access}"
    assert pool.calls[5][2]["Authorization"] == f"Bearer {access}"
    assert "input-only-password" not in repr(result) and access not in repr(result)


def test_vbr_public_server_info_does_not_skip_the_explicit_password_check() -> None:
    pool = _Pool(
        [
            _response(200, _SERVER),
            _response(
                200, {"access_token": "owned-public-metadata-session", "token_type": "bearer", "expires_in": 900}
            ),
            _response(200, _REPOSITORIES),
            _response(401),
            _response(200, _BACKUPS),
            _response(401),
            _response(200, {}),
        ]
    )

    result = veeam.inspect("https://vbr.invalid", pool, token=None, username="reader", password="input-only-password")

    assert result["status"] == "identified"
    assert result["auth"] == {"status": "accepted"}
    assert result["auth_required"] is True
    assert len(pool.calls) == 7
    assert pool.calls[1][:2] == ("POST", "https://vbr.invalid/api/oauth2/token")
    assert pool.calls[-1][:2] == ("POST", "https://vbr.invalid/api/oauth2/logout")
    assert result["sources"]["session_cleanup"] == "allowed"


def test_vbr_login_401_does_not_claim_pair_rejected_without_identity() -> None:
    pool = _Pool([_response(401), _response(401), _response(404)])

    result = veeam.inspect("https://vbr.invalid", pool, token=None, username="reader", password="wrong")

    assert result["status"] == "unverified"
    assert result["auth"] == {"status": "unknown"}
    assert result["sources"]["server_info"] == "denied"
    assert result["sources"]["password_grant"] == "denied"
    assert len(pool.calls) == 3
    assert pool.calls[-1][1] == "https://vbr.invalid/swagger/index.html"
    assert "wrong" not in repr(result)


def test_vbr_lower_privilege_grant_is_observed_but_identity_remains_unverified() -> None:
    access = "fixture-limited-access-token"
    pool = _Pool(
        [
            _response(401),
            _response(200, {"access_token": access, "token_type": "bearer", "expires_in": 900}),
            _response(403),
            _response(404),
            _response(200, {}),
        ]
    )

    result = veeam.inspect("https://vbr.invalid", pool, token=None, username="readonly", password="fixture-pass")

    assert result["status"] == "unverified" and "product" not in result
    assert result["product_version"] is None
    assert result["auth"] == {"status": "unknown", "reason": "VBR identity access denied"}
    assert result["sources"] == {
        "server_info": "denied",
        "password_grant": "allowed",
        "swagger_identity": "unknown",
        "session_cleanup": "allowed",
    }
    assert result["inventory"] == {}
    assert [call[:2] for call in pool.calls] == [
        ("GET", "https://vbr.invalid/api/v1/serverInfo"),
        ("POST", "https://vbr.invalid/api/oauth2/token"),
        ("GET", "https://vbr.invalid/api/v1/serverInfo"),
        ("GET", "https://vbr.invalid/swagger/index.html"),
        ("POST", "https://vbr.invalid/api/oauth2/logout"),
    ]
    assert pool.calls[4][2]["Authorization"] == f"Bearer {access}"
    assert "fixture-pass" not in repr(result) and access not in repr(result)


def test_malformed_vbr_oauth_response_is_not_used_and_access_token_is_revoked() -> None:
    token = "fixture-malformed-access"
    pool = _Pool(
        [
            _response(403),
            _response(200, {"access_token": token, "token_type": "not-bearer", "expires_in": 900}),
            _response(404),
            _response(200, {}),
        ]
    )

    result = veeam.inspect("https://vbr.invalid", pool, token=None, username="reader", password="secret")

    assert result["status"] == "unverified"
    assert result["auth"] == {"status": "unknown"}
    assert result["inventory"] == {}
    assert [url for _, url, _, _ in pool.calls] == [
        "https://vbr.invalid/api/v1/serverInfo",
        "https://vbr.invalid/api/oauth2/token",
        "https://vbr.invalid/swagger/index.html",
        "https://vbr.invalid/api/oauth2/logout",
    ]
    assert pool.calls[3][2]["Authorization"] == f"Bearer {token}"
    assert token not in repr(result) and "secret" not in repr(result)
