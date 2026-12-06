from __future__ import annotations

import base64
import hashlib
import json
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

from redposture_core.inventory_adapters import splunk


class Pool:
    def __init__(
        self,
        status=200,
        body=None,
        anonymous_status=None,
        index_status=200,
        index_body=None,
        index_flags=None,
        context_status=200,
        context_body=None,
        anonymous_context_status=401,
        anonymous_context_body=None,
        discovery_pages=None,
        **flags,
    ):
        self.response = (status, json.dumps(body).encode() if isinstance(body, (dict, list)) else (body or b""), flags)
        self.anonymous_status = anonymous_status
        self.context_response = (
            context_status,
            json.dumps(
                context_body if context_body is not None else {"entry": [{"content": {"username": "operator"}}]}
            ).encode(),
        )
        self.anonymous_context_response = (
            anonymous_context_status,
            json.dumps(anonymous_context_body).encode()
            if isinstance(anonymous_context_body, (dict, list))
            else (anonymous_context_body or b""),
        )
        self.index_response = (
            index_status,
            json.dumps(
                index_body
                if index_body is not None
                else {"entry": [{"name": "fixture-index"}], "paging": {"total": 3, "perPage": 1, "offset": 0}}
            ).encode(),
            index_flags or {},
        )
        self.calls = []
        self.discovery_pages = discovery_pages or {}

    def request_once(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        if "/services/authentication/current-context?" in url:
            status, body = (
                self.context_response
                if kwargs.get("headers", {}).get("Authorization")
                else self.anonymous_context_response
            )
            return SimpleNamespace(status=status, body=body, error=None, truncated=False, redirected=False)
        if "/services/data/indexes?" in url:
            status, body, flags = self.index_response
            return SimpleNamespace(
                status=status,
                body=body,
                error=flags.get("error"),
                truncated=flags.get("truncated", False),
                redirected=flags.get("redirected", False),
            )
        status, body, flags = self.response
        info_calls = sum("/services/server/info?" in call_url for _, call_url, _ in self.calls)
        if info_calls > 1 and self.anonymous_status is not None:
            anonymous_body = self.response[1] if self.anonymous_status == 200 else b""
            status, body, flags = self.anonymous_status, anonymous_body, {}
        return SimpleNamespace(
            status=status,
            body=body,
            error=flags.get("error"),
            truncated=flags.get("truncated", False),
            redirected=flags.get("redirected", False),
        )

    def request_stream(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        query = parse_qs(urlsplit(url).query)
        offset = int(query.get("offset", ["0"])[0])
        status, payload = self.discovery_pages.get(
            offset,
            (
                200,
                {
                    "entry": [],
                    "paging": {
                        "total": 0,
                        "perPage": 50,
                        "offset": offset,
                    },
                },
            ),
        )
        kwargs["on_response"](status, {"content-type": "application/json"})
        kwargs["on_chunk"](json.dumps(payload).encode())
        return SimpleNamespace(status=status, error=None, truncated=False)


class WebPool:
    def __init__(
        self,
        *,
        current_status=200,
        logout_context_status=None,
        logout_redirect_location="/en-US/account/login?session_expired=1",
        anonymous_status=303,
        anonymous_location="/en-US/account/login?session_expired=1",
        anonymous_body=None,
        identity=None,
        logout_status=200,
        current_username="operator",
        cval_cookie="cval=fixture-cval; Path=/",
        session_cookie="splunkd_8000=fixture-session; Path=/",
        csrf_cookie="splunkweb_csrf_token_8000=fixture-csrf; Path=/",
        discovery_pages=None,
    ):
        self.identity = identity or _splunk()
        self.current_status = current_status
        self.logout_context_status = logout_context_status
        self.logout_redirect_location = logout_redirect_location
        self.anonymous_status = anonymous_status
        self.anonymous_location = anonymous_location
        self.anonymous_body = anonymous_body
        self.current_username = current_username
        self.cval_cookie = cval_cookie
        self.session_cookie = session_cookie
        self.csrf_cookie = csrf_cookie
        self.logout_status = logout_status
        self.protected_context_calls = 0
        self.calls = []
        self.discovery_pages = discovery_pages or {}
        self.stream_calls = []

    def request_once(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        path = urlsplit(url).path
        headers = {"Content-Type": "application/json"}
        if path.endswith("/en-US/account/login") and method == "GET":
            status, body = 200, b'<form><input name="cval" value="fixture-cval"></form>'
            headers.update({"Content-Type": "text/html", "Set-Cookie": self.cval_cookie})
        elif path.endswith("/en-US/account/login") and method == "POST":
            status, body = 200, b""
            headers.update({"Content-Type": "text/html", "Set-Cookie": self.session_cookie + "\n" + self.csrf_cookie})
        elif path.endswith("/en-US/splunkd/__raw/services/server/info"):
            status, body = 200, json.dumps(self.identity).encode()
        elif path.endswith("/en-US/splunkd/__raw/services/authentication/current-context"):
            if kwargs.get("headers", {}).get("Cookie"):
                self.protected_context_calls += 1
                status = (
                    self.current_status
                    if self.protected_context_calls == 1 or self.logout_context_status is None
                    else self.logout_context_status
                )
                body = json.dumps(_current_context(self.current_username)).encode() if status == 200 else b""
                if status == 303 and self.logout_redirect_location is not None:
                    headers["Location"] = self.logout_redirect_location
            else:
                status = self.anonymous_status
                body = json.dumps(self.anonymous_body or {}).encode() if status == 200 else b""
                if status in (301, 302, 303, 307, 308) and self.anonymous_location is not None:
                    headers["Location"] = self.anonymous_location
        elif path.endswith("/en-US/splunkd/__raw/services/data/indexes"):
            status = 200
            body = json.dumps(
                {"entry": [{"name": "fixture-index"}], "paging": {"total": 3, "perPage": 1, "offset": 0}}
            ).encode()
        elif path.endswith("/en-US/account/logout"):
            status, body = self.logout_status, b""
            headers["Content-Type"] = "text/html"
        else:
            raise AssertionError(f"unexpected Web request path: {path}")
        return SimpleNamespace(
            status=status,
            body=body,
            headers=headers,
            error=None,
            truncated=False,
            redirected=status in (301, 302, 303, 307, 308),
        )

    def request_stream(self, method, url, **kwargs):
        self.stream_calls.append((method, url, kwargs))
        query = parse_qs(urlsplit(url).query)
        offset = int(query.get("offset", ["0"])[0])
        status, payload = self.discovery_pages.get(
            offset,
            (200, {"entry": [], "paging": {"total": 0, "perPage": 50, "offset": offset}}),
        )
        kwargs["on_response"](status, {"content-type": "application/json"})
        kwargs["on_chunk"](json.dumps(payload).encode())
        return SimpleNamespace(status=status, error=None, truncated=False)


def _splunk(version="9.2.2", product_type="enterprise"):
    return {"entry": [{"content": {"_product_type": product_type, "_version": version}}]}


def _current_context(username="operator"):
    return {"entry": [{"content": {"username": username, "email": "private@example.invalid"}}]}


def test_web_surface_uses_same_origin_cval_cookie_csrf_and_typed_identity():
    pool = WebPool()

    result = splunk.inspect(
        "https://web.example:8000",
        pool,
        token=None,
        username="operator",
        password="fixture-password",
        surface="web",
    )

    assert result["product"] == "splunk"
    assert result["surface"] == "web"
    assert result["auth"] == {
        "status": "accepted",
        "principal": "operator",
        "session_cleanup": "unconfirmed",
    }
    assert result["product_version"] == "9.2.2"
    assert result["inventory"] == {"visible_index_count": 3}
    assert result["sources"]["server_info"] == "allowed"
    assert result["sources"]["indexes"] == "allowed"
    assert result["sources"]["session_logout"] == "unknown"
    assert [call[0] for call in pool.calls] == ["GET", "POST", "GET", "GET", "GET", "GET", "GET", "GET"]
    assert all(url.startswith("https://web.example:8000/") for _, url, _ in pool.calls)
    assert "fixture-password" in pool.calls[1][2]["body"].decode()
    assert pool.calls[2][2]["headers"]["X-Splunk-Form-Key"] == "fixture-csrf"
    assert "fixture-password" not in repr(result)
    assert "fixture-session" not in repr(result)
    assert "fixture-csrf" not in repr(result)


def test_web_surface_records_logout_only_when_old_session_is_denied_or_redirected():
    pool = WebPool(logout_context_status=303)
    result = splunk.inspect(
        "https://web.example:8000", pool, token=None, username="operator", password="secret", surface="web"
    )
    assert result["auth"]["status"] == "accepted"
    assert result["auth"]["session_cleanup"] == "confirmed"
    assert result["sources"]["session_logout"] == "allowed"


def test_web_surface_does_not_confirm_cleanup_from_an_external_redirect():
    pool = WebPool(logout_context_status=303, logout_redirect_location="https://other.invalid/login")
    result = splunk.inspect(
        "https://web.example:8000", pool, token=None, username="operator", password="secret", surface="web"
    )
    assert result["auth"]["session_cleanup"] == "unconfirmed"
    assert result["sources"]["session_logout"] == "unknown"


def test_web_surface_does_not_reject_a_different_typed_principal():
    pool = WebPool(current_username="other-principal")
    result = splunk.inspect(
        "https://web.example:8000", pool, token=None, username="operator", password="secret", surface="web"
    )
    assert result["product"] == "splunk"
    assert result["auth"]["status"] == "unknown"
    assert result["auth"]["principal"] is None
    assert result["evidence"]["principal_matches_supplied_username"] is False


def test_web_surface_needs_anonymous_denial_even_when_current_context_matches():
    pool = WebPool(anonymous_status=200, anonymous_body=_current_context("operator"))
    result = splunk.inspect(
        "https://web.example:8000", pool, token=None, username="operator", password="secret", surface="web"
    )
    assert result["product"] == "splunk"
    assert result["auth"]["status"] == "unknown"
    assert result["inventory"]["visible_index_count"] == 3
    assert result["sources"]["current_context"] == "allowed"


def test_web_surface_same_principal_is_unknown_when_anonymous_login_redirect_is_external():
    pool = WebPool(anonymous_status=303, anonymous_location="https://other.invalid/en-US/account/login")
    result = splunk.inspect(
        "https://web.example:8000", pool, token=None, username="operator", password="secret", surface="web"
    )
    assert result["auth"]["status"] == "unknown"
    assert result["inventory"]["visible_index_count"] == 3


def test_web_surface_applies_cookie_domain_path_and_secure_attributes():
    cases = (
        (
            "https://web.example:8000",
            "splunkd_8000=fixture-session; Domain=other.invalid; Path=/",
            "splunkweb_csrf_token_8000=fixture-csrf; Path=/",
        ),
        (
            "https://web.example:8000",
            "splunkd_8000=fixture-session; Path=/en-US/account",
            "splunkweb_csrf_token_8000=fixture-csrf; Path=/",
        ),
        (
            "http://web.example:8000",
            "splunkd_8000=fixture-session; Path=/; Secure",
            "splunkweb_csrf_token_8000=fixture-csrf; Path=/; Secure",
        ),
    )
    for base, session_cookie, csrf_cookie in cases:
        pool = WebPool(session_cookie=session_cookie, csrf_cookie=csrf_cookie)
        result = splunk.inspect(base, pool, token=None, username="operator", password="secret", surface="web")
        assert result["auth"]["status"] == "unknown"
        assert all("/splunkd/" not in url for _, url, _ in pool.calls)
        if "Path=/en-US/account" in session_cookie:
            logout = next(call for call in pool.calls if call[1].endswith("/en-US/account/logout"))
            assert "splunkd_8000=fixture-session" in logout[2]["headers"]["Cookie"]


def test_web_surface_does_not_send_out_of_scope_cval_cookie():
    pool = WebPool(cval_cookie="cval=fixture-cval; Domain=other.invalid; Path=/")
    splunk.inspect("https://web.example:8000", pool, token=None, username="operator", password="secret", surface="web")
    post = pool.calls[1]
    assert post[0] == "POST"
    assert "Cookie" not in post[2]["headers"]


def test_cookie_helper_rejects_secure_cookie_for_http_proxy_destination():
    response = SimpleNamespace(
        headers={"Set-Cookie": "splunkd_8000=fixture-session; Path=/; Secure"},
    )
    cookies = splunk._set_cookies(
        response,
        "http://web.example:8000/en-US/account/login",
        also_for=("http://web.example:8000/en-US/splunkd/__raw/services/server/info",),
    )
    assert cookies == {}


def test_web_surface_accepts_same_origin_303_login_redirect_as_anonymous_denial():
    pool = WebPool(anonymous_status=303)
    result = splunk.inspect(
        "https://web.example:8000", pool, token=None, username="operator", password="secret", surface="web"
    )
    assert result["auth"]["status"] == "accepted"


def test_web_surface_rejects_external_anonymous_303_as_auth_evidence():
    pool = WebPool(anonymous_status=303, anonymous_location="https://other.invalid/login")
    result = splunk.inspect(
        "https://web.example:8000", pool, token=None, username="operator", password="secret", surface="web"
    )
    assert result["auth"]["status"] == "unknown"
    assert result["inventory"]["visible_index_count"] == 3


def test_web_surface_never_forwards_a_management_token_or_follows_redirects():
    pool = WebPool()
    result = splunk.inspect("https://web.example:8000", pool, token="management-token", surface="web")
    assert result["product"] is None
    assert result["auth"]["status"] == "unknown"
    assert pool.calls == []


def test_web_surface_redirected_login_is_not_followed_or_accepted():
    class RedirectPool:
        calls = []

        def request_once(self, method, url, **kwargs):
            self.calls.append((method, url, kwargs))
            return SimpleNamespace(
                status=303,
                body=b"",
                headers={"Location": "https://other.invalid/login"},
                error=None,
                truncated=False,
                redirected=True,
            )

    pool = RedirectPool()
    result = splunk.inspect(
        "https://web.example:8000", pool, token=None, username="operator", password="secret", surface="web"
    )
    assert result["product"] is None
    assert result["auth"]["status"] == "unknown"
    assert len(pool.calls) == 1
    assert "other.invalid" not in repr(result)


def test_web_surface_generic_json_and_login_cookies_do_not_confirm_product():
    pool = WebPool(identity={"message": "welcome"})
    result = splunk.inspect(
        "https://web.example:8000", pool, token=None, username="operator", password="secret", surface="web"
    )
    assert result["product"] is None
    assert result["status"] == "unverified"
    assert result["auth"]["status"] == "unknown"
    assert "fixture-session" not in repr(result)


def test_web_surface_never_uses_management_endpoints_or_basic_auth():
    pool = WebPool()
    splunk.inspect("https://web.example:8000", pool, token=None, username="operator", password="secret", surface="web")
    assert all(urlsplit(url).path.startswith("/en-US/splunkd/__raw/") or "account/" in url for _, url, _ in pool.calls)
    assert all("Authorization" not in kwargs.get("headers", {}) for _, _, kwargs in pool.calls)


def test_web_surface_show_inventory_reads_only_permission_visible_page_metadata():
    pool = WebPool(
        discovery_pages={
            0: (
                200,
                {
                    "entry": [{"name": "fixture-index", "content": {"homePath": "/private/path"}}],
                    "paging": {"total": 1, "perPage": 50, "offset": 0},
                },
            )
        }
    )

    result = splunk.inspect(
        "https://web.example:8000",
        pool,
        token=None,
        username="operator",
        password="fixture-password",
        surface="web",
        show_inventory=True,
    )

    assert result["objects"]["indexes"][0] == {
        "id": "fixture-index",
        "name": "fixture-index",
        "type": "index",
    }
    assert result["inventory"]["visible_index_count"] == 1
    assert pool.stream_calls[0][1].startswith("https://web.example:8000/en-US/splunkd/__raw/services/data/indexes?")
    assert pool.stream_calls[0][2]["follow_redirects_enabled"] is False
    assert "/private/path" not in repr(result)


def test_web_session_logout_runs_in_finally_when_page_reader_raises(monkeypatch):
    pool = WebPool()

    def fail_read(*args, **kwargs):
        raise RuntimeError("synthetic page read failure")

    monkeypatch.setattr(splunk, "read_source", fail_read)
    with pytest.raises(RuntimeError, match="synthetic page read failure"):
        splunk.inspect(
            "https://web.example:8000",
            pool,
            token=None,
            username="operator",
            password="secret",
            surface="web",
            discover=True,
        )
    assert any(urlsplit(url).path.endswith("/en-US/account/logout") for _, url, _ in pool.calls)
    assert any("authentication/current-context" in url for _, url, _ in pool.calls[-1:])


def test_identifies_splunk_and_reads_one_bounded_index_metadata_page():
    pool = Pool(body=_splunk(), anonymous_status=401)

    result = splunk.inspect("https://host:8089/prefix/", pool, token="operator-token")

    assert result["product"] == "splunk"
    assert result["product_version"] == "9.2.2"
    assert result["auth"]["status"] == "accepted"
    assert result["inventory"] == {"visible_index_count": 3}
    assert result["sources"] == {"server_info": "allowed", "indexes": "allowed"}
    method, url, kwargs = pool.calls[0]
    assert method == "GET"
    assert url == "https://host:8089/prefix/services/server/info?output_mode=json"
    assert kwargs["headers"]["Authorization"] == "Bearer operator-token"
    assert kwargs["response_size_cap"] <= 256 * 1024
    index_method, index_url, index_kwargs = pool.calls[2]
    assert index_method == "GET"
    assert index_url == "https://host:8089/prefix/services/data/indexes?count=1&f=name&output_mode=json"
    assert index_kwargs["headers"]["Authorization"] == "Bearer operator-token"
    assert index_kwargs["response_size_cap"] <= 256 * 1024
    assert len(pool.calls) == 3


def test_denial_is_reported_without_claiming_identity_or_success():
    result = splunk.inspect("https://host:8089", Pool(status=403), token="bad")
    assert result["product"] is None
    assert result["auth"]["status"] == "unknown"
    assert result["evidence"]["denial"] == "forbidden_permission_denied"
    assert result["sources"]["server_info"] == "denied"


def test_unauthorized_challenge_on_unidentified_origin_does_not_reject_token():
    result = splunk.inspect("https://host:8089", Pool(status=401), token="bad")
    assert result["product"] is None
    assert result["auth"]["status"] == "unknown"
    assert result["evidence"]["denial"] == "unauthorized_challenge"


def test_generic_200_and_malformed_payload_do_not_confirm_product_or_auth():
    for body in ({"message": "welcome"}, b"not-json", {"entry": [{"content": {"version": "9.2.2"}}]}):
        result = splunk.inspect("https://host:8089", Pool(body=body), token="secret-token")
        assert result["status"] == "unverified"
        assert result["product"] is None
        assert result["auth"]["status"] == "unknown"
        assert "secret-token" not in repr(result)


def test_transport_failures_are_unknown_and_response_content_is_not_returned():
    pool = Pool(body=_splunk(), error="upstream secret diagnostic")
    result = splunk.inspect("https://host:8089", pool, token="secret-token")
    assert result["status"] == "unverified"
    assert result["auth"]["status"] == "unknown"
    assert "secret" not in repr(result)


def test_token_is_unknown_when_the_same_identity_is_publicly_readable():
    result = splunk.inspect("https://host:8089", Pool(body=_splunk()), token="token")
    assert result["product"] == "splunk"
    assert result["auth"]["status"] == "unknown"


def test_redirected_identity_response_is_not_trusted():
    result = splunk.inspect("https://host:8089", Pool(status=302, body=_splunk()), token=None)
    assert result["status"] == "unverified"
    assert result["product"] is None


def test_legacy_lite_edition_is_not_splunk_enterprise():
    result = splunk.inspect("https://host:8089", Pool(body=_splunk(product_type="lite")), token=None)
    assert result["status"] == "unverified"


def test_index_permission_denial_is_reported_separately_from_identity():
    result = splunk.inspect(
        "https://host:8089",
        Pool(body=_splunk(), index_status=403),
        token=None,
    )
    assert result["product"] == "splunk"
    assert result["sources"] == {"server_info": "allowed", "indexes": "denied"}
    assert result["inventory"] == {}


def test_malformed_index_page_does_not_guess_count_or_leak_metadata():
    malformed = {
        "entry": [{"name": "secret-index", "content": {"homePath": "/private/path"}}],
        "paging": {"total": 8, "perPage": 2, "offset": 0},
    }
    result = splunk.inspect(
        "https://host:8089",
        Pool(body=_splunk(), index_body=malformed),
        token=None,
    )
    assert result["sources"] == {"server_info": "allowed", "indexes": "unknown"}
    assert result["inventory"] == {}
    assert "secret-index" not in repr(result)
    assert "/private/path" not in repr(result)


def test_index_total_must_have_a_consistent_single_item_page():
    for paging in (
        {"total": "3", "perPage": 1, "offset": 0},
        {"total": 3, "perPage": 1, "offset": 1},
        {"total": 0, "perPage": 1, "offset": 0},
    ):
        body = {"entry": [{"name": "fixture-index"}], "paging": paging}
        result = splunk.inspect("https://host:8089", Pool(body=_splunk(), index_body=body), token=None)
        assert result["sources"]["indexes"] == "unknown"
        assert "visible_index_count" not in result["inventory"]


def test_basic_credentials_require_typed_current_principal_match():
    pool = Pool(body=_splunk(), context_body=_current_context("operator"))

    result = splunk.inspect("https://host:8089", pool, token=None, username="operator", password="secret-pass")

    expected = "Basic " + base64.b64encode(b"operator:secret-pass").decode("ascii")
    assert result["product"] == "splunk"
    assert result["auth"]["status"] == "accepted"
    assert result["evidence"]["principal_matches_supplied_username"] is True
    assert result["sources"]["current_context"] == "allowed"
    assert pool.calls[0][2]["headers"]["Authorization"] == expected
    assert any("authentication/current-context" in call[1] for call in pool.calls)
    assert "secret-pass" not in repr(result)
    assert "private@example.invalid" not in repr(result)


def test_basic_principal_mismatch_is_unknown_without_leaking_server_username():
    result = splunk.inspect(
        "https://host:8089",
        Pool(body=_splunk(), context_body=_current_context("different")),
        token=None,
        username="operator",
        password="secret-pass",
    )

    assert result["product"] == "splunk"
    assert result["auth"]["status"] == "unknown"
    assert result["evidence"]["principal_matches_supplied_username"] is False
    assert result["evidence"]["anonymous_context_denied"] is False
    assert "different" not in repr(result)


def test_basic_matching_current_context_does_not_prove_auth_when_public():
    pool = Pool(
        body=_splunk(),
        context_body=_current_context("operator"),
        anonymous_context_status=200,
        anonymous_context_body=_current_context("operator"),
    )
    result = splunk.inspect("https://host:8089", pool, token=None, username="operator", password="secret-pass")
    assert result["product"] == "splunk"
    assert result["auth"]["status"] == "unknown"
    assert result["evidence"]["principal_matches_supplied_username"] is True


def test_basic_401_is_rejected_only_after_typed_anonymous_identity():
    result = splunk.inspect(
        "https://host:8089",
        Pool(status=401, body=_splunk(), anonymous_status=200),
        token=None,
        username="operator",
        password="wrong",
    )

    assert result["product"] == "splunk"
    assert result["status"] == "identified"
    assert result["auth"]["status"] == "rejected"
    assert result["product_version"] == "9.2.2"


def test_partial_or_invalid_basic_pair_does_not_send_anonymous_request():
    for pair in (("operator", None), (None, "password"), ("bad:name", "password")):
        pool = Pool(body=_splunk())
        result = splunk.inspect("https://host:8089", pool, token=None, username=pair[0], password=pair[1])
        assert result["status"] == "unverified"
        assert result["auth"]["status"] == "unknown"
        assert pool.calls == []


def _index_page(offset, names):
    return {
        "entry": [{"name": name, "content": {"homePath": "/private/" + name}} for name in names],
        "paging": {"total": 9999, "perPage": 50, "offset": offset},
    }


def test_explicit_discovery_pages_index_configs_and_records_complete_source():
    first_names = [f"fixture-{number}" for number in range(50)]
    pages = {
        0: (200, _index_page(0, first_names)),
        50: (200, _index_page(50, ["fixture-last"])),
    }
    pool = Pool(body=_splunk(), discovery_pages=pages)

    result = splunk.inspect("https://host:8089", pool, token=None, discover=True)

    assert result["sources"]["indexes"] == "allowed"
    assert result["content_discovery"]["status"] == "complete"
    calls = [call for call in pool.calls if "count=50" in call[1]]
    assert [parse_qs(urlsplit(call[1]).query)["offset"] for call in calls] == [["0"], ["50"]]
    assert all(call[2]["follow_redirects_enabled"] is False for call in calls)
    assert "fixture-last" not in repr(result)
    assert "/private/fixture-last" not in repr(result)


def test_explicit_discovery_emits_typed_index_finding_with_exact_path_and_fingerprint():
    value = "qa-splunk-fixture-password-93!"
    page = _index_page(0, ["fixture-index"])
    page["entry"][0]["content"]["password"] = value
    result = splunk.inspect(
        "https://host:8089",
        Pool(body=_splunk(), discovery_pages={0: (200, page)}),
        token=None,
        discover=True,
    )

    findings = result["content_discovery"]["findings"]
    assert len(findings) == 1
    assert findings[0]["type"] == "password"
    assert findings[0]["value"] == value
    assert findings[0]["fingerprint"] == hashlib.sha256(value.encode()).hexdigest()
    assert findings[0]["object_path"] == (
        "$./services/data/indexes?count=50&offset=0&output_mode=json.entry[0].content.password"
    )


def test_discovery_continues_past_legacy_page_limit_and_marks_complete_source(monkeypatch):
    monkeypatch.setattr(splunk, "_DISCOVERY_MAX_PAGES", 1, raising=False)
    first = [f"fixture-{number}" for number in range(50)]
    pool = Pool(
        body=_splunk(),
        discovery_pages={0: (200, _index_page(0, first)), 50: (200, _index_page(50, ["fixture-last"]))},
    )

    result = splunk.inspect("https://host:8089", pool, token=None, discover=True, show_inventory=True)

    assert result["inventory"]["visible_index_count"] == 51
    assert len(result["objects"]["indexes"]) == 51
    source = next(row for row in result["content_discovery"]["sources"] if row["id"] == "splunk.indexes")
    assert source["complete"] is True


def test_index_discovery_progresses_using_lowered_server_page_size():
    first = _index_page(0, ["fixture-a", "fixture-b"])
    first["paging"]["perPage"] = 2
    last = _index_page(2, ["fixture-c"])
    last["paging"]["perPage"] = 2
    pool = Pool(body=_splunk(), discovery_pages={0: (200, first), 2: (200, last)})

    result = splunk.inspect("https://host:8089", pool, token=None, show_inventory=True)

    assert result["inventory"]["visible_index_count"] == 3
    assert len(result["objects"]["indexes"]) == 3
    assert result["object_inventory"] == {
        "status": "complete",
        "sources": {"indexes": {"status": "complete", "observed_count": 3}},
    }


def test_partial_index_pages_preserve_observed_objects_and_mark_manifest_incomplete():
    first = [f"fixture-{number}" for number in range(50)]
    pool = Pool(
        body=_splunk(),
        discovery_pages={
            0: (200, _index_page(0, first)),
            50: (200, {"entry": [{"name": "unseen"}], "paging": {"total": 999, "perPage": 1, "offset": 49}}),
        },
    )

    result = splunk.inspect("https://host:8089", pool, token=None, discover=True, show_inventory=True)

    assert len(result["objects"]["indexes"]) == 50
    assert result["object_inventory"] == {
        "status": "partial",
        "sources": {"indexes": {"status": "partial", "observed_count": 50}},
    }
    source = next(row for row in result["content_discovery"]["sources"] if row["id"] == "splunk.indexes")
    assert source["complete"] is False
    assert "unseen" not in repr(result)


def test_explicit_discovery_rejects_malformed_and_redirected_index_pages():
    bad_shape = Pool(
        body=_splunk(),
        discovery_pages={0: (200, _index_page(50, ["should-not-scan"]))},
    )
    bad_result = splunk.inspect("https://host:8089", bad_shape, token=None, discover=True)
    assert bad_result["sources"]["indexes"] == "allowed"
    assert bad_result["content_discovery"]["status"] == "partial"
    assert "should-not-scan" not in repr(bad_result)

    redirected = Pool(body=_splunk(), discovery_pages={0: (302, _index_page(0, ["redirected"]))})
    redirect_result = splunk.inspect("https://host:8089", redirected, token=None, discover=True)
    assert redirect_result["sources"]["indexes"] == "allowed"
    assert redirect_result["content_discovery"]["status"] == "partial"
    assert "redirected" not in repr(redirect_result)


def test_show_inventory_emits_index_names_without_configuration_values():
    pool = Pool(
        body=_splunk(),
        discovery_pages={0: (200, _index_page(0, ["fixture-index"]))},
    )

    result = splunk.inspect("https://host:8089", pool, token=None, show_inventory=True)

    assert result["objects"]["indexes"][0] == {
        "id": "fixture-index",
        "name": "fixture-index",
        "type": "index",
    }
    assert result["inventory"]["visible_index_count"] == 1
    assert "homePath" not in repr(result)
    assert "/private/fixture-index" not in repr(result)
