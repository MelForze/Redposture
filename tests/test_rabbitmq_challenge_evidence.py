"""Actual RabbitMQ detection must distinguish branded and foreign challenges."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.rabbitmq_api import RabbitMQCollection, RabbitMQResponse
from redposture_core.modules.rabbitmq import actions
from tests.test_rabbitmq import FakePool, response, run_broker


class ChallengePool(FakePool):
    def __init__(self, challenge: str) -> None:
        super().__init__()
        self.challenge = challenge

    def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append({"method": method, "url": url, **kwargs})
        if urlsplit(url).path.rstrip("/") == "/rabbit":
            return HttpResponse(200, b"<html><title>Unrelated Gateway</title></html>", {})
        return response(
            401,
            {"error": "not_authorised", "reason": "Not authorized"},
            headers={"www-authenticate": self.challenge},
        )


@pytest.mark.parametrize(
    "challenge",
    [
        'Basic realm="RabbitMQ Management"',
        'Basic realm="RabbitMQ Management", charset="UTF-8"',
        'bAsIc\tcharset="UTF-8", REALM="RabbitMQ Management"',
        'Bearer realm="RabbitMQ Management", error="invalid_token"',
        'Digest realm="gateway, internal", Basic realm="RabbitMQ Management"',
        'Basic realm="RabbitMQ Management", Bearer realm="other"',
        r'Basic realm="RabbitMQ\ Management"',
    ],
)
def test_legitimate_complete_management_challenge_confirms_only_product_and_anonymous_gate(
    monkeypatch: pytest.MonkeyPatch, challenge: str
) -> None:
    pool = ChallengePool(challenge)
    record, _lines = run_broker(monkeypatch, pool)
    assert record["is_rabbitmq"] is True
    assert record["detection"]["rabbitmq_realm"] is True
    assert record["detection_status"] == "confirmed"
    assert record["auth_required"] is True
    assert record.get("provided_credentials_ok") is not True
    assert not record.get("attempted_credentials")
    assert len(pool.calls) == 3
    assert not any(call["headers"].get("Authorization") for call in pool.calls)


@pytest.mark.parametrize(
    "challenge",
    [
        'Basic realm="NotRabbitMQ"',
        'Basic realm="OtherProduct-RabbitMQ-example"',
        "notrabbitmq",
        'notrabbitmq realm="Unrelated"',
        'notrabbitmq realm="RabbitMQ Management"',
        'Basic description="RabbitMQ Management", realm="other"',
        'Basic realm="RabbitMQ Management-example"',
        'Basic realm="other", realm="RabbitMQ Management"',
        'Basic realm="RabbitMQ Management", realm="other"',
        'Basic realm="RabbitMQ Management" junk',
        'Basic realm="RabbitMQ Management',
        'Basic realm="RabbitMQ Management"\r\nX-Injected: true',
        'Basic realm="other", description="Basic realm=\\"RabbitMQ Management\\""',
    ],
)
def test_foreign_lookalike_or_malformed_challenge_does_not_start_credentials(
    monkeypatch: pytest.MonkeyPatch, challenge: str
) -> None:
    pool = ChallengePool(challenge)
    record, _lines = run_broker(monkeypatch, pool, "--defcreds")
    assert record["is_rabbitmq"] is False
    assert record["detection"]["rabbitmq_realm"] is False
    assert record["detection_status"] == "not_service"
    assert record["credential_verification_status"] == "unavailable"
    assert record["auth_required"] is None
    assert record.get("provided_credentials_ok") is not True
    assert not record.get("attempted_credentials")
    assert len(pool.calls) == 2
    assert not any(call["headers"].get("Authorization") for call in pool.calls)


@pytest.mark.parametrize("fault", ["truncated", "transport"])
def test_complete_management_header_preserves_product_but_not_auth_policy(
    monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    reply = RabbitMQResponse(
        401,
        headers={"WWW-Authenticate": 'Basic realm="RabbitMQ Management"'},
        data={"error": "not_authorised"},
        truncated=fault == "truncated",
        error="body read interrupted" if fault == "transport" else None,
    )
    client = SimpleNamespace(
        get=lambda *_a, **_kw: reply,
        collection=lambda *_a, **_kw: RabbitMQCollection([], "response_limit", True, 401),
        base_url="http://qa.invalid",
    )
    monkeypatch.setattr(
        actions,
        "_state",
        lambda _: SimpleNamespace(resolve=lambda: reply, client=lambda: client, anonymous_identity=None),
    )
    record = actions.detect_record(SimpleNamespace(host="qa.invalid", port=15672))
    assert record["is_rabbitmq"] is True and record["detection"]["rabbitmq_realm"] is True
    assert record["auth_required"] is None and record["anonymous"] == "unknown"
    assert record.get("provided_credentials_ok") is not True
