"""Vendor auth-header contracts, including caller-owned Avi sessions."""

from __future__ import annotations

import argparse
import base64
import json
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from redposture_core import vmware_live as live
from redposture_core.clients.http_api import HttpClientConfig

SESSION = "fixture-avi-session"
PASSWORD = "fixture-avi-source-password-831b"
BASIC = "Basic " + base64.b64encode(b"reader:fixture-pass").decode()
IDENTITY = {
    "user_initial_setup": False,
    "welcome_workflow_complete": True,
    "version": {
        "product": "controller",
        "product_name": "Avi Vantage",
        "version": "30.2.1",
        "min_version": "21.1.1",
        "build": 1234,
        "date": "2026-01-01",
        "tag": "30.2.1-1234-20260101",
    },
}


def arguments(product="avi", **overrides):
    return argparse.Namespace(
        **{
            "product": product,
            "username": None,
            "password": None,
            "api_token": SESSION,
            "api_version": "30.2.1",
            "discover": True,
            "discover_time": 30,
            "enum_cve": False,
            **overrides,
        }
    )


@pytest.mark.parametrize(
    "product,name,value",
    [
        ("avi", "Cookie", "sessionid=" + SESSION),
        ("cloud-director", "x-vcloud-authorization", SESSION),
        ("hcx", "x-hm-authorization", SESSION),
        ("vcf-operations-networks", "Authorization", "NetworkInsight " + SESSION),
        ("live-site-recovery", "x-dr-session", SESSION),
        ("vsphere-replication", "x-dr-session", SESSION),
    ],
)
def test_existing_sessions_use_only_the_selected_product_scheme(product, name, value):
    headers = live._extended_headers(product, arguments(product))
    assert headers.get(name) == value
    credential_names = {"Authorization", "Cookie", "x-vcloud-authorization", "x-hm-authorization", "x-dr-session"}
    assert credential_names.intersection(headers) == {name}


@pytest.mark.parametrize(
    "token", ["fixture=session==", "fixture; other=not-another-cookie", 'fixture"session', "fixture\\session"]
)
def test_avi_opaque_session_is_one_quoted_cookie(token):
    headers = live._extended_headers("avi", arguments(api_token=token))
    cookies = SimpleCookie()
    cookies.load(headers.get("Cookie", ""))
    assert set(cookies) == {"sessionid"}
    assert cookies["sessionid"].value == token
    assert "Authorization" not in headers


@pytest.fixture
def avi_http():
    events = []
    forwarded = []

    class Sink(BaseHTTPRequestHandler):
        def do_GET(self):
            forwarded.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_args):
            pass

    sink = ThreadingHTTPServer(("127.0.0.1", 0), Sink)

    class Controller(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def send(self, status, payload, location=None):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if location:
                self.send_header("Location", location)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            events.append(("GET", self.path, dict(self.headers)))
            mode, _, path = urlsplit(self.path).path.lstrip("/").partition("/")
            endpoint = "/" + path
            # A valid non-secret version header belongs on the initial probe too.
            if self.headers.get("X-Avi-Version") != "30.2.1":
                self.send(400, {"error": "compatible_API_version_required"})
                return
            if endpoint == "/api/initial-data" and mode == "public":
                self.send(200, IDENTITY)
                return
            cookie = SimpleCookie()
            cookie.load(self.headers.get("Cookie", ""))
            session = cookie.get("sessionid")
            if not (
                session is not None
                and session.value == SESSION
                and set(cookie) == {"sessionid"}
                or self.headers.get("Authorization") == BASIC
            ):
                self.send(401, {"error": "authentication_required"})
                return
            if endpoint == "/api/initial-data":
                self.send(200, IDENTITY)
            elif endpoint == "/api/pool" and mode == "redirect":
                self.send(302, {}, f"http://127.0.0.1:{sink.server_port}/sink")
            elif endpoint == "/api/tenant":
                self.send(200, {"count": 1, "results": [{"uuid": "tenant-1", "password": PASSWORD}]})
            elif endpoint in {"/api/virtualservice", "/api/pool"}:
                self.send(200, {"count": 0, "results": []})
            else:
                self.send(404, {})

        def do_POST(self):
            events.append(("POST", self.path, dict(self.headers)))
            self.send(405, {})

        def log_message(self, *_args):
            pass

    origin = ThreadingHTTPServer(("127.0.0.1", 0), Controller)
    threads = [
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        for server in (origin, sink)
    ]
    for thread in threads:
        thread.start()
    try:
        yield f"http://127.0.0.1:{origin.server_port}", events, forwarded
    finally:
        for server in (origin, sink):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=2)


@pytest.mark.parametrize(
    "mode,credential",
    [
        ("protected", "session"),
        ("protected", "wrong"),
        ("protected", "basic"),
        ("public", "session"),
        ("redirect", "session"),
    ],
)
def test_real_avi_readonly_access_uses_vendor_session_and_version_headers(avi_http, mode, credential):
    base, events, forwarded = avi_http
    options = arguments(api_token="wrong-session" if credential == "wrong" else SESSION)
    if credential == "basic":
        options = arguments(api_token=None, username="reader", password="fixture-pass")
    result = live._collect(base + "/" + mode, HttpClientConfig(timeout=1), options)
    assert all(headers.get("X-Avi-Version") == "30.2.1" for _, _, headers in events)
    assert events[0][2].get("Cookie") is None and events[0][2].get("Authorization") is None
    assert all(method == "GET" for method, _, _ in events), "caller-owned sessions must not be logged out"
    assert forwarded == [], "session cookies must not reach the redirect origin"
    if credential == "wrong":
        assert not result["detected"] and result["auth"]["status"] != "accepted"
        assert not result["discovery"]["findings"]
        assert all(path.endswith("/api/initial-data") for _, path, _ in events)
        return
    assert result["detected"] and result["product"] == "vmware.avi_load_balancer"
    assert result["auth"]["status"] == ("unknown" if mode == "public" else "accepted")
    assert {finding["value"] for finding in result["discovery"]["findings"]} == {PASSWORD}
    assert len(result["discovery"]["findings"]) == 1
    if mode == "redirect":
        assert any(source["endpoint"] == "/api/pool" and not source["complete"] for source in result["sources"])
