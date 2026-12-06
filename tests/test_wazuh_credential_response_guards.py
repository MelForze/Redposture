"""Damaged auth responses cannot prove acceptance or credential rejection."""

from __future__ import annotations

import json
from typing import Any

import pytest

from redposture_core import wazuh_live
from redposture_core.clients.http_session import HttpResponse


def response(value: Any = None, status: int = 200, *, fault: str | None = None) -> HttpResponse:
    return HttpResponse(
        status=status,
        headers={},
        body=json.dumps(value if value is not None else {}).encode(),
        error="body read interrupted" if fault == "error" else None,
        truncated=fault == "truncated",
        redirect_history=("https://other.invalid/",) if fault == "redirected" else (),
    )


class Pool:
    def __init__(self, replies: list[HttpResponse]) -> None:
        self.replies = list(replies)
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def request_once(self, method: str, url: str, **options: Any) -> HttpResponse:
        self.calls.append((method, url, options))
        assert self.replies, f"unexpected request {method} {url}"
        return self.replies.pop(0)


INDEXER = {"version": {"number": "2.19.0", "distribution": "opensearch"}}
MANAGER = {"title": "Wazuh API", "api_version": "4.14.11"}
INFO = {"data": {"affected_items": [{"version": "4.14.11"}]}}
CURRENT = {"data": {"affected_items": [{"username": "reader"}]}}
FAULTS = ("error", "truncated", "redirected")


@pytest.mark.parametrize("fault", FAULTS)
@pytest.mark.parametrize("status", (401, 403))
def test_indexer_broken_anonymous_denial_does_not_accept_credentials(fault: str, status: int) -> None:
    pool = Pool(
        [response(INDEXER), response({"user_name": "reader"}), response(status=status, fault=fault), response()]
    )
    row = wazuh_live._indexer("https://indexer.invalid", pool, "reader", "secret")
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "unknown"
    assert row["auth_required"] is None
    assert "auth_required_evidence" not in row
    assert len(pool.calls) == 3
    assert pool.calls[-1][2].get("headers") is None


@pytest.mark.parametrize("fault", FAULTS)
def test_indexer_broken_supplied_identity_does_not_accept_or_read_more(fault: str) -> None:
    pool = Pool([response(INDEXER), response({"user_name": "reader"}, fault=fault), response(status=401), response()])
    row = wazuh_live._indexer("https://indexer.invalid", pool, "reader", "secret")
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "unknown"
    assert row["auth_required"] is None
    assert len(pool.calls) == 2


@pytest.mark.parametrize("fault", FAULTS)
@pytest.mark.parametrize("status", (200, 401))
def test_manager_broken_login_does_not_accept_or_reject_password(fault: str, status: int) -> None:
    login = {"data": {"token": "temporary-session"}} if status == 200 else {}
    pool = Pool(
        [response(login, status, fault=fault), response(MANAGER), response(INFO), response(CURRENT), response()]
    )
    row = wazuh_live._manager("https://manager.invalid", pool, "reader", "secret")
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "unknown"
    assert row["auth_required"] is False
    assert len(pool.calls) == 3
    assert all(not call[2].get("headers") for call in pool.calls[1:])


@pytest.mark.parametrize("fault", FAULTS)
def test_manager_broken_current_principal_does_not_accept_password(fault: str) -> None:
    pool = Pool(
        [
            response({"data": {"token": "temporary-session"}}),
            response(MANAGER),
            response(INFO),
            response(CURRENT, fault=fault),
            response(),
        ]
    )
    row = wazuh_live._manager("https://manager.invalid", pool, "reader", "secret")
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "unknown"
    assert row["auth"]["session_cleanup"] == "token_expires_server_side"
    assert row["auth_required"] is None
    assert len(pool.calls) == 4


@pytest.mark.parametrize("status", (401, 403))
def test_indexer_clean_protected_identity_still_accepts_credentials(status: int) -> None:
    pool = Pool(
        [
            response(INDEXER),
            response({"user_name": "reader"}),
            response(status=status),
            response({"status": "green", "number_of_nodes": 1}),
        ]
    )
    row = wazuh_live._indexer("https://indexer.invalid", pool, "reader", "secret")
    assert row["auth"]["status"] == "accepted"
    assert row["auth_required"] is True
    assert row["inventory"]["nodes"] == 1
    assert len(pool.calls) == 4


@pytest.mark.parametrize("status, verdict", [(401, "rejected"), (403, "unknown")])
def test_manager_clean_denial_preserves_rejection_vs_permission(status: int, verdict: str) -> None:
    pool = Pool([response(status=status), response(MANAGER), response(INFO)])
    row = wazuh_live._manager("https://manager.invalid", pool, "reader", "secret")
    assert row["auth"]["status"] == verdict
    assert row["auth_required"] is False
    assert len(pool.calls) == 3
