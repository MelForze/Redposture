"""All inventory adapters share a complete, route-bound HTTP evidence boundary."""

from __future__ import annotations

from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters.common import permission, read_document


@pytest.mark.parametrize("status", [200, 401, 403])
@pytest.mark.parametrize(
    "fault",
    [{"error": "body interrupted"}, {"truncated": True}, {"redirect_history": ("https://another.invalid/identity",)}],
)
def test_failed_or_relocated_http_reply_proves_neither_access_nor_product_schema(status: int, fault: Any) -> None:
    reply = HttpResponse(status=status, headers={}, body=b'{"product":"fixture","password":"untrusted"}', **fault)
    assert permission(reply, observed=True) == "unknown"
    assert read_document(reply) == {}


@pytest.mark.parametrize("status,state", [(200, "allowed"), (401, "denied"), (403, "denied"), (404, "unknown")])
def test_clean_reply_keeps_original_access_and_typed_payload_contract(status: int, state: str) -> None:
    reply = HttpResponse(status=status, headers={}, body=b'{"product":"fixture"}')
    assert permission(reply, observed=True) == state
    assert read_document(reply) == ({"product": "fixture"} if status == 200 else {})
