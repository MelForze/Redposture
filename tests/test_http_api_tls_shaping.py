"""urllib-backed API HTTPS shares existing TLS framing without replacing overrides."""

from __future__ import annotations

import http.client
import ssl
import urllib.request
from types import SimpleNamespace

import pytest

from redposture_core.clients import http_api
from redposture_core.clients.http_redirects import NoAutomaticRedirects
from redposture_core.clients.http_tls import FragmentingHTTPSConnection
from tests.test_http_detect_handoff import peer
from tests.test_http_tls_shaping import foreign_tls_peer


def _capture_open(monkeypatch):
    calls = []
    handlers = []
    marker = object()

    def do_open(self, constructor, request, **kwargs):
        calls.append((constructor, request, kwargs))
        return marker

    def build_opener(*items):
        handlers.extend(items)

        def open_request(request, *, timeout):
            request.timeout = timeout
            if request.type == "https":
                return items[-1].https_open(request)
            return urllib.request.HTTPHandler().http_open(request)

        return SimpleNamespace(open=open_request)

    monkeypatch.setattr(urllib.request.AbstractHTTPHandler, "do_open", do_open)
    monkeypatch.setattr(urllib.request, "build_opener", build_opener)
    return calls, handlers, marker


@pytest.mark.parametrize("explicit_context", [False, True])
def test_original_https_handler_uses_scoped_connection_and_original_context(monkeypatch, explicit_context):
    calls, handlers, marker = _capture_open(monkeypatch)
    context = ssl.create_default_context() if explicit_context else None
    request = urllib.request.Request(
        "https://qa.invalid:8443/path?q=1",
        data=b"exact-body",
        method="POST",
        headers={"Authorization": "Basic exact", "Cookie": "sid=exact", "X-QA": "header"},
    )

    assert http_api._open_http_request(request, timeout=0.375, context=context) is marker

    constructor, received, kwargs = calls[0]
    assert constructor is FragmentingHTTPSConnection
    assert received is request and received.data == b"exact-body"
    assert received.get_method() == "POST" and received.timeout == 0.375
    assert received.get_header("Authorization") == "Basic exact"
    assert received.get_header("Cookie") == "sid=exact"
    assert received.get_header("X-qa") == "header"
    assert len(handlers) == 2 and isinstance(handlers[0], NoAutomaticRedirects)
    assert kwargs == {"context": handlers[1]._context}
    if explicit_context:
        assert kwargs["context"] is context
    else:
        assert kwargs["context"].check_hostname is True
        assert kwargs["context"].verify_mode == ssl.CERT_REQUIRED


def test_original_urllib_api_path_shapes_one_first_flight_without_new_connections():
    with foreign_tls_peer() as (url, seen):
        response = http_api.HttpApiClient(http_api.HttpClientConfig(timeout=0.2, retries=0, insecure=True)).get(url)
    assert response.status == 0 and response.body == b""
    assert len(seen) == 1
    assert seen[0][:3] == b"\x16\x03\x01"
    assert int.from_bytes(seen[0][3:5], "big") == 266


@pytest.mark.parametrize("override", ["class", "method"])
def test_explicit_https_handler_override_keeps_its_original_execution(monkeypatch, override):
    _calls, _handlers, _marker = _capture_open(monkeypatch)
    received = []
    marker = object()
    context = ssl.create_default_context()

    def custom_open(self, request):
        received.append((self._context, request))
        return marker

    if override == "class":

        class CustomHandler(urllib.request.HTTPSHandler):
            https_open = custom_open

        monkeypatch.setattr(urllib.request, "HTTPSHandler", CustomHandler)
    else:
        monkeypatch.setattr(urllib.request.HTTPSHandler, "https_open", custom_open)
    request = urllib.request.Request("https://qa.invalid/")

    assert http_api._open_http_request(request, timeout=0.5, context=context) is marker
    assert received == [(context, request)]


def test_explicit_stdlib_https_factory_is_not_replaced(monkeypatch):
    calls, _handlers, marker = _capture_open(monkeypatch)

    class CustomConnection(http.client.HTTPSConnection):
        pass

    monkeypatch.setattr(http.client, "HTTPSConnection", CustomConnection)
    request = urllib.request.Request("https://qa.invalid/")
    context = ssl.create_default_context()
    assert http_api._open_http_request(request, timeout=0.5, context=context) is marker
    assert calls == [(CustomConnection, request, {"context": context})]


@pytest.mark.parametrize("connection_class", [http.client.HTTPConnection, http.client.HTTPSConnection])
@pytest.mark.parametrize("late_override", [False, True])
def test_in_place_connect_override_keeps_stdlib_constructor_without_network(
    monkeypatch, connection_class, late_override
):
    calls, _handlers, marker = _capture_open(monkeypatch)
    overrides = []

    class OverrideReached(Exception):
        pass

    def custom_connect(self):
        overrides.append(self)
        raise OverrideReached

    def do_open(self, constructor, request, **kwargs):
        calls.append((constructor, request, kwargs))
        # Fail before any connect call if the override would be bypassed.
        assert constructor is http.client.HTTPSConnection
        connection = constructor(request.host, timeout=request.timeout, **kwargs)
        try:
            with pytest.raises(OverrideReached):
                connection.connect()
        finally:
            connection.close()
        return marker

    monkeypatch.setattr(urllib.request.AbstractHTTPHandler, "do_open", do_open)
    if late_override:
        build = urllib.request.build_opener

        def late_build(*handlers):
            opener = build(*handlers)
            open_request = opener.open

            def open_after_override(request, *, timeout):
                monkeypatch.setattr(connection_class, "connect", custom_connect)
                return open_request(request, timeout=timeout)

            return SimpleNamespace(open=open_after_override)

        monkeypatch.setattr(urllib.request, "build_opener", late_build)
    else:
        monkeypatch.setattr(connection_class, "connect", custom_connect)
    request = urllib.request.Request("https://qa.invalid/path")
    context = ssl.create_default_context()

    assert http_api._open_http_request(request, timeout=0.375, context=context) is marker
    assert calls == [(http.client.HTTPSConnection, request, {"context": context})]
    assert len(overrides) == 1 and overrides[0].timeout == 0.375


def test_plain_http_uses_original_http_factory_and_request(monkeypatch):
    calls, _handlers, marker = _capture_open(monkeypatch)
    request = urllib.request.Request("http://qa.invalid/path", data=b"body", method="POST")
    assert http_api._open_http_request(request, timeout=0.25) is marker
    assert calls == [(http.client.HTTPConnection, request, {})]


def test_explicit_context_wrapper_delegates_before_shaped_tls_io():
    wrapped = []

    class CustomContext(ssl.SSLContext):
        def wrap_socket(self, sock, *args, **kwargs):
            wrapped.append(kwargs)
            return super().wrap_socket(sock, *args, **kwargs)

    context = CustomContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with foreign_tls_peer() as (url, seen):
        response = http_api.HttpApiClient(http_api.HttpClientConfig(timeout=0.2, retries=0, ssl_context=context)).get(
            url
        )
    assert response.status == 0
    assert len(wrapped) == len(seen) == 1
    assert wrapped[0]["server_hostname"] == "127.0.0.1"
    assert int.from_bytes(seen[0][3:5], "big") != 266


@pytest.mark.parametrize("secure", [False, True])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_request_redirect_credentials_and_response_cap_remain_urllib_policy(secure, method, mtls_material):
    def respond(url):
        if url.endswith("/start"):
            return http_api.HttpResponse(307, b"", {"Location": "/final"})
        return http_api.HttpResponse(200, b"response-body", {})

    with peer(secure=secure, material=mtls_material, responder=respond) as (url, connections, requests):
        url = url.replace("127.0.0.1", "localhost")
        client = http_api.HttpApiClient(
            http_api.HttpClientConfig(timeout=1, retries=0, ca_file=str(mtls_material["ca_cert"]), response_size_cap=4)
        )
        response = client.request(
            method,
            url + "/start",
            body=b"exact-body" if method == "POST" else None,
            headers={"Authorization": "Basic exact", "Cookie": "sid=exact"},
        )
    assert response.status == 200 and response.body == b"resp" and response.truncated
    assert response.final_url == url + "/final"
    assert response.redirect_history == (url + "/start",)
    assert requests == [("/start", "Basic exact", "sid=exact"), ("/final", "Basic exact", "sid=exact")]
    assert len(connections) == 2  # urllib retains its original one-connection-per-hop policy.


def test_layered_https_proxy_keeps_original_manual_route(monkeypatch):
    calls = []
    expected = http_api.HttpResponse(200, b"layered", {})

    def manual(self, request, **kwargs):
        calls.append((request, kwargs))
        return expected

    def forbidden(*_args, **_kwargs):
        pytest.fail("layered HTTPS proxy entered urllib")

    monkeypatch.setattr(http_api.HttpApiClient, "_send_https_target_via_https_proxy", manual)
    monkeypatch.setattr(http_api, "_open_http_request", forbidden)
    config = http_api.HttpClientConfig(timeout=0.375, retries=0, proxy="https://qa.invalid:8443")
    response = http_api.HttpApiClient(config).get("https://target.invalid/path")
    assert response.status == expected.status and response.body == expected.body and response.error is None
    assert len(calls) == 1
    assert calls[0][0].full_url == "https://target.invalid/path"
    assert calls[0][1] == {"body": None, "timeout": 0.375, "deadline": None}
