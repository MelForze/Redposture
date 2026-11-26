"""Exact topic-permission projection using the existing real client codec."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core.clients.rabbitmq_api import RabbitMQClient
from redposture_core.modules.rabbitmq import actions
from tests.test_rabbitmq_native_state_evidence import Pool, reply


@pytest.mark.parametrize("case", ["empty", "complete", "limit", "mixed", "unavailable"])
def test_topic_truncation_keeps_own_status_and_rows_without_claiming_completeness(monkeypatch, case):
    row = {"vhost": "/", "read": ".*", "write": ""}
    response = (
        reply({}, 503)
        if case == "unavailable"
        else reply(
            [] if case == "empty" else [row, None] if case == "mixed" else [row, row] if case == "limit" else [row]
        )
    )
    pool = Pool([reply({"rabbitmq_version": "4.1.8", "cluster_name": "qa"}), reply([]), response])
    peer = RabbitMQClient(pool, host="qa.invalid", port=15672, scheme="http", username="reader", password="own")
    monkeypatch.setattr(actions, "_state", lambda _ctx: SimpleNamespace(client=lambda *_a: peer))
    ctx = SimpleNamespace(
        credential=SimpleNamespace(username="reader", password="own"),
        args=SimpleNamespace(limit=1 if case == "limit" else 2, page_size=1, vhost=None),
    )
    record = actions.capabilities_record(ctx, {"provided_credentials_ok": True, "effective_username": "reader"})
    assert record["topic_permissions_truncated"] is (case in {"limit", "mixed"})
    assert record["topic_permissions"] == ([] if case in {"empty", "unavailable"} else [row])
    if case == "unavailable":
        assert record["topic_permissions_status"] == "unexpected_response"
        assert "HTTP 503" in record["topic_permissions_error_detail"]
        # False truncation with no prefix does NOT mean a completed/allowed read.
    elif case == "mixed":
        assert record["topic_permissions_status"] == "unexpected_response"
        assert "invalid collection row" in record["topic_permissions_error_detail"]
    else:
        assert record["topic_permissions_status"] == "ok"
    assert len(pool.calls) == 3
    assert pool.calls[-1]["url"].endswith("/api/users/reader/topic-permissions")


def test_topic_truncation_is_absent_without_an_eligible_read(monkeypatch):
    monkeypatch.setattr(actions, "_state", lambda _ctx: pytest.fail("client requested without eligible read"))
    record = actions.capabilities_record(SimpleNamespace(), {"auth_required": True, "provided_credentials_ok": False})
    assert "topic_permissions_truncated" not in record
    assert "topic_permissions" not in record and "topic_permissions_status" not in record
