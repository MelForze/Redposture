"""A resource access proof needs a complete response, not only a status."""

from __future__ import annotations

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.token_api import access


@pytest.mark.parametrize("status", [200, 401, 403])
@pytest.mark.parametrize("fault", ["error", "truncated"])
def test_incomplete_response_never_proves_access_or_denial(status, fault):
    response = HttpResponse(
        status, b"{}", {}, error="read failed" if fault == "error" else None, truncated=fault == "truncated"
    )
    assert access(response, True) == "unknown"


@pytest.mark.parametrize(
    ("status", "valid", "expected"),
    [
        (200, True, "allowed"),
        (200, False, "unknown"),
        (401, False, "denied"),
        (403, False, "denied"),
        (429, False, "rate_limited"),
        (0, False, "unknown"),
    ],
)
def test_complete_existing_access_contract_is_preserved(status, valid, expected):
    assert access(HttpResponse(status, b"{}", {}), valid) == expected
