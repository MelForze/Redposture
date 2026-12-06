"""Damaged or redirected replies cannot prove credentials or API denials."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters import splunk, veeam
from redposture_core.inventory_adapters import veeam_enterprise_manager as em
from tests.test_inventory_splunk import WebPool
from tests.test_inventory_veeam_enterprise_manager import _query, _root, _session

_FAULTS = ("error", "truncated", "redirected")
_VBR_SERVER = {
    "vbrId": "b2838e12-c368-4023-8801-a61629788def",
    "platform": "Windows",
    "buildVersion": "13.1.2.57",
}
_SPLUNK_SERVER = {"entry": [{"content": {"_product_type": "enterprise", "_version": "9.2.2"}}]}


def _reply(status: int, document: Any = None, *, fault: str | None = None) -> HttpResponse:
    body = document.encode() if isinstance(document, str) else json.dumps(document or {}).encode()
    return HttpResponse(
        status=status,
        headers={},
        body=body,
        error="incomplete body" if fault == "error" else None,
        truncated=fault == "truncated",
        redirect_history=("https://other.invalid/followed",) if fault == "redirected" else (),
    )


class _SequencePool:
    def __init__(self, replies: list[HttpResponse]) -> None:
        self.replies = replies
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append((method, url, kwargs))
        return self.replies.pop(0) if self.replies else _reply(503)


@pytest.mark.parametrize("fault", _FAULTS)
@pytest.mark.parametrize("credential", ["token", "password"])
def test_vbr_broken_anonymous_denial_cannot_prove_token_or_trigger_password_login(fault: str, credential: str) -> None:
    pool = _SequencePool([_reply(401, fault=fault), _reply(200, _VBR_SERVER), _reply(503), _reply(503)])
    arguments = (
        {"token": "preissued"} if credential == "token" else {"token": None, "username": "reader", "password": "pw"}
    )
    result = veeam.inspect("https://vbr.invalid", pool, **arguments)
    assert result["auth"]["status"] == "unknown"
    assert result["auth_required"] is None
    assert not any("/api/oauth2/token" in url for _, url, _ in pool.calls)


@pytest.mark.parametrize("fault", _FAULTS)
def test_vbr_faulty_typed_authenticated_identity_does_not_confirm_product_or_token(fault: str) -> None:
    pool = _SequencePool([_reply(401), _reply(200, _VBR_SERVER, fault=fault), _reply(403), _reply(403)])
    result = veeam.inspect("https://vbr.invalid", pool, token="preissued")
    assert result["status"] == "unverified"
    assert result["auth"]["status"] == "unknown"
    assert not result["inventory"]


@pytest.mark.parametrize("fault", _FAULTS)
def test_vbr_faulty_password_grant_is_never_used_as_an_access_token(fault: str) -> None:
    pool = _SequencePool(
        [
            _reply(401),
            _reply(200, {"access_token": "fixture", "token_type": "bearer", "expires_in": 60}, fault=fault),
            _reply(200, _VBR_SERVER),
            _reply(403),
            _reply(403),
            _reply(200),
        ]
    )
    result = veeam.inspect("https://vbr.invalid", pool, token=None, username="reader", password="pw")
    assert result["status"] == "unverified"
    assert result["auth"]["status"] == "unknown"
    assert result["sources"]["password_grant"] == "unknown"
    assert not any("Authorization" in kwargs.get("headers", {}) for _, _, kwargs in pool.calls)


@pytest.mark.parametrize("fault", _FAULTS)
def test_em_faulty_anonymous_denial_does_not_send_or_accept_a_preissued_session(fault: str) -> None:
    pool = _SequencePool([_reply(200, _root()), _reply(401, fault=fault), _reply(200, _query(1))])
    result = em.inspect("https://em.invalid", pool, token="preissued")
    assert result["status"] == "identified"
    assert result["auth"]["status"] == "unknown"
    assert result["auth_required"] is None
    assert result["sources"]["backup_servers"] == "unknown"
    assert not any("X-RestSvcSessionId" in kwargs["headers"] for _, _, kwargs in pool.calls)


@pytest.mark.parametrize("fault", _FAULTS)
@pytest.mark.parametrize("status", [200, 401])
def test_em_faulty_authenticated_query_proves_neither_acceptance_nor_rejection(fault: str, status: int) -> None:
    pool = _SequencePool([_reply(200, _root()), _reply(401), _reply(status, _query(1), fault=fault)])
    result = em.inspect("https://em.invalid", pool, token="preissued")
    assert result["auth"]["status"] == "unknown"
    assert result["sources"]["backup_servers"] == "unknown"
    assert "visible_backup_server_count" not in result["inventory"]


@pytest.mark.parametrize("fault", _FAULTS)
def test_em_faulty_root_metadata_cannot_confirm_product_or_open_a_session(fault: str) -> None:
    pool = _SequencePool([_reply(200, _root(), fault=fault), _reply(401), _reply(200, _query(1))])
    result = em.inspect("https://em.invalid", pool, token="preissued")
    assert result["status"] == "unverified"
    assert result["auth"]["status"] == "unknown"
    assert len(pool.calls) == 1


@pytest.mark.parametrize("principal", ["another\\reader", "fixture\\someone_else", "reader", "reader@fixture.invalid"])
def test_em_created_session_for_an_unmatched_principal_is_unknown_but_cleaned(principal: str) -> None:
    session = _reply(201, _session(username=principal))
    session.headers["X-RestSvcSessionId"] = "owned-session"
    pool = _SequencePool([_reply(200, _root()), _reply(401), session, _reply(204)])
    result = em.inspect("https://em.invalid", pool, token=None, username="fixture\\reader", password="pw")
    assert result["auth"]["status"] == "unknown"
    assert result["sources"]["session_cleanup"] == "allowed"
    assert "visible_backup_server_count" not in result["inventory"]
    assert [method for method, _, _ in pool.calls] == ["GET", "GET", "POST", "DELETE"]


def test_em_same_fully_qualified_windows_principal_with_case_differences_is_accepted() -> None:
    session = _reply(201, _session(username="FIXTURE\\Reader"))
    session.headers["X-RestSvcSessionId"] = "owned-session"
    pool = _SequencePool([_reply(200, _root()), _reply(401), session, _reply(200, _query(1)), _reply(204)])
    result = em.inspect("https://em.invalid", pool, token=None, username="fixture\\reader", password="pw")
    assert result["auth"]["status"] == "accepted"
    assert result["sources"]["session_cleanup"] == "allowed"
    assert result["inventory"]["visible_backup_server_count"] == 1


@pytest.mark.parametrize("fault", _FAULTS)
def test_splunk_faulty_basic_401_never_rejects_pair_even_if_anonymous_metadata_is_typed(fault: str) -> None:
    pool = _SequencePool([_reply(401, fault=fault), _reply(200, _SPLUNK_SERVER)])
    result = splunk.inspect("https://splunk.invalid", pool, token=None, username="reader", password="pw")
    assert result["auth"]["status"] == "unknown"
    assert result["sources"]["server_info"] == "unknown"


@pytest.mark.parametrize("fault", _FAULTS)
@pytest.mark.parametrize("source", ["current_context", "indexes"])
def test_splunk_faulty_403_does_not_claim_capability_denial(fault: str, source: str) -> None:
    current = (
        _reply(403, fault=fault)
        if source == "current_context"
        else _reply(200, {"entry": [{"content": {"username": "reader"}}]})
    )
    replies = [_reply(200, _SPLUNK_SERVER), current]
    if source == "indexes":
        replies.append(_reply(401))
    replies.append(_reply(403, fault=fault) if source == "indexes" else _reply(403))
    result = splunk.inspect(
        "https://splunk.invalid", _SequencePool(replies), token=None, username="reader", password="pw"
    )
    assert result["status"] == "identified"
    assert result["sources"][source] == "unknown"


@pytest.mark.parametrize("fault", _FAULTS)
def test_splunk_web_faulty_raw_401_does_not_prove_anonymous_denial(fault: str) -> None:
    class FaultyAnonymousPool(WebPool):
        def request_once(self, method: str, url: str, **kwargs: Any) -> Any:
            response = super().request_once(method, url, **kwargs)
            if urlsplit(url).path.endswith("/services/authentication/current-context") and not kwargs.get(
                "headers", {}
            ).get("Cookie"):
                return _reply(401, fault=fault)
            return response

    result = splunk.inspect(
        "https://web.example:8000",
        FaultyAnonymousPool(),
        token=None,
        username="operator",
        password="pw",
        surface="web",
    )
    assert result["status"] == "identified"
    assert result["auth"]["status"] == "unknown"
    assert result["auth_required"] is None


def test_clean_em_and_vbr_token_comparisons_keep_confirmed_acceptance() -> None:
    vbr_pool = _SequencePool([_reply(401), _reply(200, _VBR_SERVER), _reply(403), _reply(403)])
    em_pool = _SequencePool([_reply(200, _root()), _reply(401), _reply(200, _query(1))])
    assert veeam.inspect("https://vbr.invalid", vbr_pool, token="preissued")["auth"]["status"] == "accepted"
    assert em.inspect("https://em.invalid", em_pool, token="preissued")["auth"]["status"] == "accepted"
