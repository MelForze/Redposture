"""Async Oracle policy follows the selected descriptor evidence.

Listener presence and named REDPOSTURE_PROBE acceptance do not establish an
anonymous-policy verdict. Keep concrete descriptor rejection and selected-row
policy, with no borrowing from another protocol/service/SID or cache context.
"""

from __future__ import annotations

import asyncio
import socket
from types import SimpleNamespace

import pytest

from redposture_core.modules.oracle import actions, async_detect

REASON = "explicit probe credentials accepted; anonymous access was not tested"
PROBE_ERROR = "DPY-4011: connection closed by owned test peer"
NORMALIZED_PROBE_ERROR = "database or network closed the connection"


def context(service="OWN"):
    return SimpleNamespace(
        host="127.0.0.1",
        port=1521,
        args=SimpleNamespace(timeout=1, retries=0, protocol="tcp", service=service, discover=False),
        lifecycle_state={},
        debug_emit=None,
    )


def cached(ctx, rows, *, restricted=False):
    ctx.lifecycle_state["oracle_detection"] = {
        "listener_targets": rows,
        "listener_reachable": True,
        "protocol": "tcp",
        "service": ctx.args.service or "FREEPDB1",
        "sid": None,
        "auth_target": any(row["status"] in {"accepted", "available", "restricted"} for row in rows),
        "auth_probes": [row for row in rows if row["status"] in {"accepted", "available", "restricted"}],
        "listener_dump": None,
        "listener_restricted": restricted,
        "listener_password_protected": False,
    }


@pytest.fixture(autouse=True)
def no_unowned_network(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("controlled policy draft must use no real socket")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)


def assert_policy(record, expected):
    assert record.extra["is_oracle"] is True and record.status == "auth_required"
    assert record.auth_required is expected
    selected = actions._selected_listener_auth_required(
        record.extra["listener_targets"],
        protocol=record.extra["transport_mode"],
        service=record.extra["connect_service"],
        sid=record.extra["connect_sid"],
    )
    assert selected is expected and record.auth_required is selected
    assert record.extra.get("error") == ("authentication required" if expected is True else None)
    assert not record.extra.get("credential_attempts")


def test_accepted_named_probe_matches_sync_unknown_reason_and_closes_once(monkeypatch):
    async_calls, sync_calls = [], []

    class AsyncConnection:
        closes = 0

        async def close(self):
            self.closes += 1
            assert self.closes == 1

    class SyncConnection:
        closes = 0

        def close(self):
            self.closes += 1
            assert self.closes == 1

    async_peer, sync_peer = AsyncConnection(), SyncConnection()

    async def connect(**kwargs):
        async_calls.append(kwargs)
        return async_peer

    def open_client(*_args, **kwargs):
        sync_calls.append(kwargs)
        return sync_peer

    monkeypatch.setattr(
        async_detect.client_helpers,
        "_load_oracledb",
        lambda: SimpleNamespace(is_thin_mode=lambda: True, connect_async=connect),
    )
    monkeypatch.setattr(actions, "_open_client", open_client)
    options = dict(
        protocol_candidates=["tcp"],
        target_candidates=[{"service": "OWN", "sid": None}],
        wallet=None,
        ssl_server_dn=None,
        insecure=True,
    )
    async_rows = asyncio.run(async_detect.probe_targets("127.0.0.1", 1521, 1, **options))
    sync_rows = actions._probe_listener_targets("127.0.0.1", 1521, 1, **options)
    for row in (async_rows[0], sync_rows[0]):
        assert row["status"] == "accepted" and row["exists"] is True
        assert row["auth_required"] is None and row["auth_required_reason"] == REASON
    assert async_peer.closes == sync_peer.closes == 1
    assert len(async_calls) == len(sync_calls) == 1
    assert async_calls[0]["user"] == sync_calls[0]["username"] == "REDPOSTURE_PROBE"
    assert async_calls[0]["password"] == sync_calls[0]["password"] == "redposture-probe-password"


@pytest.mark.parametrize("from_cache", [False, True])
@pytest.mark.parametrize("denial", [False, True])
def test_selected_auth_policy_not_listener_presence_fresh_and_cached(monkeypatch, from_cache, denial):
    calls = []
    target_error = "invalid credentials" if denial else NORMALIZED_PROBE_ERROR
    expected = True if denial else None

    async def listener(*_args, **_kwargs):
        calls.append("listener")
        assert not from_cache
        return {
            "ok": True,
            "text": "TNSLSNR (SERVICE_NAME=OWN)",
            "listener_password_protected": False,
            "listener_restricted": False,
        }

    async def connect(*_args, **_kwargs):
        calls.append("probe")
        assert not from_cache
        if denial:
            raise actions.OracleAuthError("ORA-01017: invalid username/password; logon denied")
        raise actions.OracleClientError(PROBE_ERROR)

    monkeypatch.setattr(async_detect, "listener_command", listener)
    monkeypatch.setattr(async_detect, "connect_probe", connect)
    ctx = context()
    if from_cache:
        cached(
            ctx,
            [
                {
                    "protocol": "tcp",
                    "service": "OWN",
                    "sid": None,
                    "status": "available" if denial else "fail",
                    "exists": True if denial else None,
                    "auth_required": expected,
                    "error": target_error,
                }
            ],
        )
    record = asyncio.run(async_detect.detect(ctx, None))
    assert_policy(record, expected)
    rows = record.extra["listener_targets"]
    assert len(rows) == 1 and rows[0]["error"] == target_error
    assert calls == ([] if from_cache else ["listener", "probe"])
    assert ctx.lifecycle_state["oracle_detection"]["listener_targets"] == rows


@pytest.mark.parametrize("from_cache", [False, True])
def test_listener_only_reachability_has_no_selected_auth_policy(monkeypatch, from_cache):
    calls = []

    async def listener(*_args, **_kwargs):
        calls.append("listener")
        assert not from_cache
        return {
            "ok": True,
            "text": "TNS-01194 (ERR=1194)",
            "listener_restricted": True,
            "listener_password_protected": False,
        }

    async def forbidden(*_args, **_kwargs):
        pytest.fail("restricted listener without explicit descriptor must not probe guessed credentials")

    monkeypatch.setattr(async_detect, "listener_command", listener)
    monkeypatch.setattr(async_detect, "connect_probe", forbidden)
    ctx = context(service=None)
    if from_cache:
        cached(ctx, [], restricted=True)
    record = asyncio.run(async_detect.detect(ctx, None))
    assert_policy(record, None)
    assert record.extra["listener_restricted"] is True
    assert record.extra["listener_targets"] == []
    assert calls == ([] if from_cache else ["listener"])


def test_cached_foreign_descriptor_policy_cannot_supply_selected_unknown(monkeypatch):
    async def forbidden(*_args, **_kwargs):
        pytest.fail("cached descriptor state must not open another listener/driver probe")

    monkeypatch.setattr(async_detect, "listener_command", forbidden)
    monkeypatch.setattr(async_detect, "connect_probe", forbidden)
    rows = [
        {"protocol": "tcps", "service": "OWN", "sid": None, "status": "available", "auth_required": True},
        {"protocol": "tcp", "service": "OTHER", "sid": None, "status": "available", "auth_required": True},
        {"protocol": "tcp", "service": "OWN", "sid": "OTHER", "status": "available", "auth_required": True},
        {
            "protocol": "tcp",
            "service": "OWN",
            "sid": None,
            "status": "fail",
            "auth_required": None,
            "error": PROBE_ERROR,
        },
    ]
    ctx = context()
    cached(ctx, rows)
    record = asyncio.run(async_detect.detect(ctx, None))
    assert_policy(record, None)
    assert record.extra["listener_targets"] == rows
    assert record.extra["connect_service"] == "OWN" and record.extra["connect_sid"] is None
