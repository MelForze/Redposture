"""JSON-RPC authentication requires a complete response from the chosen route."""

from __future__ import annotations

from typing import Any

import pytest

from redposture_core.inventory_adapters import zabbix
from tests.test_inventory_auth_required import Pool, response, rpc

FAULTS: tuple[dict[str, Any], ...] = (
    {"error": "body read interrupted"},
    {"truncated": True},
    {"redirect_history": ("https://other.invalid/",)},
)


@pytest.mark.parametrize("flags", FAULTS)
@pytest.mark.parametrize("status", (200, 401))
def test_damaged_login_response_does_not_accept_or_reject_password(flags: dict[str, Any], status: int) -> None:
    pool = Pool(
        [
            response(body=rpc("7.0.32")),
            response(body=rpc(denied=True)),
            response(status, rpc("temporary-session"), **flags),
            response(body=rpc("0")),
            response(body=rpc("0")),
        ]
    )
    row = zabbix.inspect("https://zabbix.invalid", pool, token=None, username="reader", password="secret")
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "unknown"
    assert row["auth_required"] is True
    assert len(pool.calls) == 5
    assert all("Authorization" not in call[2]["headers"] for call in pool.calls)


@pytest.mark.parametrize("flags", FAULTS)
def test_damaged_token_host_response_does_not_accept_or_reuse_token(flags: dict[str, Any]) -> None:
    pool = Pool(
        [
            response(body=rpc("7.0.32")),
            response(body=rpc(denied=True)),
            response(body=rpc("2"), **flags),
            response(body=rpc("0")),
            response(body=rpc("0")),
        ]
    )
    row = zabbix.inspect("https://zabbix.invalid", pool, token="supplied-token")
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "unknown"
    assert row["auth_required"] is True
    assert len(pool.calls) == 5
    assert all("Authorization" not in call[2]["headers"] for call in pool.calls[3:])


@pytest.mark.parametrize("flags", FAULTS)
def test_damaged_anonymous_vendor_denial_never_starts_credential_checks(flags: dict[str, Any]) -> None:
    pool = Pool([response(body=rpc("7.0.32")), response(body=rpc(denied=True), **flags)])
    row = zabbix.inspect("https://zabbix.invalid", pool, token=None, username="reader", password="secret")
    assert row["status"] == "unverified"
    assert row["auth"]["status"] == "unknown"
    assert row["auth_required"] is None
    assert len(pool.calls) == 2
