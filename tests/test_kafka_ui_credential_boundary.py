"""Credential proof through the current form verifier and independent control."""

from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.kafka import ui


@pytest.mark.parametrize("vendor", ["provectus", "kafbat", "kafka_ui_unbranded"])
@pytest.mark.parametrize(
    "fault,expected",
    [
        ("protected_identity", True),
        ("anonymous_user_null", True),
        ("public_identity", None),
        ("unavailable_control", None),
        ("truncated_rejection", None),
        ("transport_rejection", None),
        ("complete_rejection", False),
        ("failed_login_page", None),
        ("rate_limited_login_page", None),
        ("upstream_login_redirect", None),
        ("rate_limit_redirect", None),
    ],
)
def test_actual_form_verifier_requires_own_completed_session(vendor, fault, expected):
    calls: list[tuple[str, str, dict[str, Any]]] = []
    detail = "gateway failed " + "complete-detail-" * 50

    class Pool:
        def request_once(self, method, url, **kwargs):
            calls.append((method, url, kwargs))
            cookie = (kwargs.get("headers") or {}).get("Cookie", "")
            if url.endswith("/login"):
                if method == "GET":
                    code = 429 if fault == "rate_limited_login_page" else 503 if fault == "failed_login_page" else 200
                    return HttpResponse(code, detail.encode(), {})
                if fault in {"upstream_login_redirect", "rate_limit_redirect"}:
                    return HttpResponse(
                        429 if fault == "rate_limit_redirect" else 503, detail.encode(), {"Location": "/login?error"}
                    )
                if fault in {"truncated_rejection", "transport_rejection", "complete_rejection"}:
                    return HttpResponse(
                        401,
                        detail.encode(),
                        {},
                        truncated=fault == "truncated_rejection",
                        error=detail if fault == "transport_rejection" else None,
                    )
                return HttpResponse(302, b"", {"Location": "/", "Set-Cookie": "SESSION=owned"})
            if url.endswith("/api/authorization"):
                if cookie == "SESSION=owned" or fault == "public_identity":
                    return HttpResponse(200, b'{"rbacEnabled":false,"userInfo":{"username":"qa"}}', {})
                if fault == "anonymous_user_null":
                    return HttpResponse(200, b'{"rbacEnabled":false,"userInfo":null}', {})
                return HttpResponse(503 if fault == "unavailable_control" else 401, detail.encode(), {})
            if url.endswith("/api/info"):
                return HttpResponse(200, b'{"version":"0.7.2"}', {})
            raise AssertionError((method, url))

        request = request_once

    state = SimpleNamespace(
        ui_http=Pool(), ui_base="http://qa.invalid:8080", ui_auth_type="LOGIN_FORM", ui_cookie="", ui_csrf=""
    )
    context = SimpleNamespace(credential=SimpleNamespace(username="qa", password="candidate", source="provided"))
    record = {"is_kafka": True, "is_kafka_ui": True, "ui_vendor": vendor, "status": "auth_required"}
    result = ui.authenticate_ui(context, record, state)
    assert result["provided_credentials_ok"] is expected
    assert result["credential_attempts"][0]["ok"] is expected
    assert bool(state.ui_cookie) is (expected is True)
    if fault in {
        "truncated_rejection",
        "transport_rejection",
        "unavailable_control",
        "failed_login_page",
        "upstream_login_redirect",
    }:
        assert detail in result["error"]
    if fault in {"failed_login_page", "rate_limited_login_page"}:
        assert all(method == "GET" for method, _, _ in calls)
    if fault in {"rate_limited_login_page", "rate_limit_redirect"}:
        assert result["status"] == "rate_limited"
    assert record == {"is_kafka": True, "is_kafka_ui": True, "ui_vendor": vendor, "status": "auth_required"}
