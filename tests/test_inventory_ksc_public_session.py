"""Prepared regression for p33; kept outside tests tree while final suite runs."""

from __future__ import annotations

import json
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters import ksc

INFO = {
    "PxgRetVal": {
        "KLADMSRV_PRODUCT_NAME": "Kaspersky Security Center Linux",
        "KLADMSRV_PRODUCT_FULL_VERSION": "17.0.0.3992",
        "KLADMSRV_SERVER_VERSION_ID": 100,
    }
}


def response(status: int, document: Any) -> HttpResponse:
    return HttpResponse(status=status, headers={}, body=json.dumps(document).encode())


class Pool:
    timeout = 5.0

    def __init__(self, anonymous_ping: HttpResponse, session_ping: HttpResponse) -> None:
        self.anonymous_ping, self.session_ping = anonymous_ping, session_ping
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append((method, url.rsplit("/", 1)[-1], kwargs))
        route = self.calls[-1][1]
        if route == "HostGroup.GetStaticInfo":
            return response(200, INFO)
        assert route == "Session.Ping", "pre-issued session was unexpectedly changed or closed"
        return self.session_ping if "X-KSC-Session" in kwargs["headers"] else self.anonymous_ping

    def request_stream(self, method: str, url: str, **kwargs: Any) -> Any:
        assert kwargs["headers"].get("X-KSC-Session") == "preissued-session", "accepted session not reused"
        route = url.rsplit("/", 1)[-1]
        self.calls.append((method, route, kwargs))
        # Empty policy catalog + empty task iterator is sufficient to prove authenticated content routing.
        payload: dict[str, Any]
        if route == "Policy.GetPoliciesForGroup":
            payload = {"PxgRetVal": []}
        elif route == "Tasks.ResetTasksIterator":
            payload = {"strTaskIteratorId": "owned-iterator"}
        elif route == "Tasks.GetNextTask":
            payload = {"pTaskData": None}
        else:
            raise AssertionError(route)
        kwargs["on_response"](200, {"content-type": "application/json"})
        kwargs["on_chunk"](json.dumps(payload).encode())
        return SimpleNamespace(status=200, error=None, truncated=False)


class DiscoveryPool(Pool):
    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        if url.endswith("Tasks.ReleaseTasksIterator"):
            assert kwargs["headers"].get("X-KSC-Session") == "preissued-session"
            self.calls.append((method, "Tasks.ReleaseTasksIterator", kwargs))
            return response(200, {})
        return super().request_once(method, url, **kwargs)


def test_public_metadata_token_is_verified_by_private_ping_and_reused_without_logout() -> None:
    pool = DiscoveryPool(response(401, {}), response(200, {}))
    row = ksc.inspect("https://ksc.invalid", pool, token="preissued-session", discover=True)
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "accepted"
    assert row["auth_required"] is True
    assert row["content_discovery"]["status"] == "complete"
    assert [route for _, route, _ in pool.calls].count("Session.Ping") == 2
    assert not any(route == "Session.EndSession" for _, route, _ in pool.calls)
    assert "session_cleanup" not in row["auth"]


@pytest.mark.parametrize("status", [200, 401, 403, 429, 503])
def test_only_private_ping_success_proves_a_public_metadata_session(status: int) -> None:
    pool = Pool(response(401, {}), response(status, {}))
    row = ksc.inspect("https://ksc.invalid", pool, token="preissued-session")
    assert row["auth"]["status"] == ("accepted" if status == 200 else "unknown")
    assert not any(route == "Session.EndSession" for _, route, _ in pool.calls)
    assert [route for _, route, _ in pool.calls].count("Session.Ping") == 2


def test_public_ping_never_accepts_arbitrary_supplied_session() -> None:
    pool = Pool(response(200, {}), response(200, {}))
    row = ksc.inspect("https://ksc.invalid", pool, token="preissued-session")
    assert row["auth"]["status"] == "unknown"
    assert [route for _, route, _ in pool.calls].count("Session.Ping") == 2


@pytest.mark.parametrize(
    "flags", [{"error": "read failed"}, {"truncated": True}, {"redirect_history": ("https://other.invalid",)}]
)
@pytest.mark.parametrize("fault_side", ["anonymous", "session"])
def test_damaged_ping_does_not_verify_preissued_session(flags: dict[str, Any], fault_side: str) -> None:
    anonymous, session = response(401, {}), response(200, {})
    if fault_side == "anonymous":
        anonymous = replace(anonymous, **flags)
    else:
        session = replace(session, **flags)
    pool = Pool(anonymous, session)
    row = ksc.inspect("https://ksc.invalid", pool, token="preissued-session")
    assert row["auth"]["status"] == "unknown"
    assert [route for _, route, _ in pool.calls].count("Session.Ping") == 2


@pytest.mark.parametrize("body", [b'{"error":"MFA required"}', b'{"message":"denied"}', b'{"PxgRetVal":null}', b""])
def test_business_error_or_empty_http_body_is_not_a_valid_void_success(body: bytes) -> None:
    pool = Pool(response(401, {}), HttpResponse(status=200, headers={}, body=body))
    row = ksc.inspect("https://ksc.invalid", pool, token="preissued-session")
    assert row["auth"]["status"] == "unknown"


def test_whitespace_empty_json_object_is_a_valid_void_response() -> None:
    pool = Pool(response(401, {}), HttpResponse(status=200, headers={}, body=b" \r\n{ } \n"))
    row = ksc.inspect("https://ksc.invalid", pool, token="preissued-session")
    assert row["auth"]["status"] == "accepted"
