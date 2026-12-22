"""Malformed peer redirects cannot erase identity or decide credentials."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters import splunk
from redposture_core.modules.gitlab import actions as gitlab
from redposture_core.modules.keycloak import actions as keycloak
from tests.test_inventory_splunk import WebPool

_BAD_URLS = (
    "https://[",
    "https://service.test:invalid/en-US/account/login",
    "https://service.test:65536/en-US/account/login",
    "https://\u2100.invalid/en-US/account/login",
)


@pytest.mark.parametrize("location", _BAD_URLS)
def test_splunk_invalid_login_redirect_is_not_a_denial(location: str) -> None:
    response = HttpResponse(303, b"", {"Location": location})
    assert splunk._same_origin_login_redirect(response, "https://service.test") is False


@pytest.mark.parametrize("location", _BAD_URLS)
def test_splunk_optional_bad_redirect_preserves_independent_product(location: str) -> None:
    result: dict[str, Any] = {}
    pool = WebPool(anonymous_location=location)
    base = "https://service.test"
    proxy = base + "/en-US/splunkd/__raw"
    splunk._web_read_session(
        result,
        base,
        cast(Any, pool),
        username="operator",
        discover=False,
        discover_time=1,
        show_inventory=False,
        proxy_base=proxy,
        server_url=proxy + "/services/server/info?output_mode=json",
        context_url=proxy + "/services/authentication/current-context?output_mode=json",
        index_url=proxy + "/services/data/indexes?output_mode=json",
        web_headers={"Cookie": "fixture-session"},
        timeout=1,
    )
    assert result["product"] == "splunk" and result["status"] == "identified"
    assert result["product_version"] == "9.2.2"
    assert result["auth"]["status"] == "unknown"
    assert result["evidence"]["anonymous_context_denied"] is False
    assert result["inventory"]["visible_index_count"] == 3


@pytest.mark.parametrize("stage", ["form", "submit"])
@pytest.mark.parametrize("header", ["location", "Location"])
@pytest.mark.parametrize("location", _BAD_URLS)
def test_gitlab_invalid_login_redirect_is_inconclusive_and_does_not_block_other_pairs(
    stage: str, header: str, location: str
) -> None:
    calls: list[str] = []

    class Pool:
        def request_once(self, method: str, _url: str, **_kwargs: Any) -> HttpResponse:
            calls.append(method)
            if stage == "form" or method == "POST":
                return HttpResponse(303, b"", {header: location})
            return HttpResponse(
                200,
                b'<form action="/users/sign_in"><input name="authenticity_token" value="fixture-csrf"></form>',
                {"Set-Cookie": "_gitlab_session=fixture-session; Path=/; Secure"},
            )

    state = gitlab.GitLabLifecycleState(http=cast(Any, Pool()), scheme="https", host="service.test", port=443)
    ctx = SimpleNamespace(host="service.test", port=443, lifecycle_state=state, args=SimpleNamespace(timeout=1))
    verified, reason = gitlab.verify_gitlab_web_credentials(ctx, "fixture-user", "fixture-password")
    assert verified is None and reason and "redirect" in reason.lower()
    assert state.web_auth_blocked is False and state.web_observed_user is None
    assert calls == (["GET"] if stage == "form" else ["GET", "POST"])


@pytest.mark.parametrize("location", [value.replace("/en-US/account/login", "/realms/master") for value in _BAD_URLS])
def test_keycloak_malformed_public_redirect_preserves_response_and_does_not_follow(location: str) -> None:
    response = HttpResponse(302, b"", {"Location": location})
    requests = keycloak._public_requests("https://service.test/realms/master")
    assert next(requests) == ("", "https://service.test/realms/master")
    with pytest.raises(StopIteration) as stopped:
        requests.send(response)
    assert stopped.value.value is response
