"""Independent HTTP contracts for the OpenSearch Dashboards session helper."""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.wazuh_dashboard import read_dashboard


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, handler):
        super().__init__(("127.0.0.1", 0), handler)
        self.requests = []


def _serve(handler):
    server = _Server(handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _json(handler, status, value, *, headers=()):
    body = json.dumps(value).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    for name, value in headers:
        handler.send_header(name, value)
    handler.end_headers()
    handler.wfile.write(body)


def _body(handler):
    return json.loads(handler.rfile.read(int(handler.headers.get("Content-Length", "0")) or "0"))


def test_dashboard_session_confirms_user_and_cleans_only_owned_cookies():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            self.server.requests.append(
                (self.command, self.path, self.headers.get("Authorization"), self.headers.get("Cookie"))
            )
            if self.path == "/api/status":
                _json(self, 200, {"statuses": [{"id": "plugin:wazuh@4.14.11"}]})
            elif self.path == "/api/v1/auth/authinfo":
                auth = self.headers.get("Authorization")
                cookie = self.headers.get("Cookie")
                try:
                    basic_pair = base64.b64decode(auth.partition(" ")[2]).decode() if auth else ""
                except (ValueError, UnicodeDecodeError):
                    basic_pair = ""
                if basic_pair == "operator:correct-password":
                    _json(
                        self,
                        200,
                        {"user_name": "operator", "roles": ["readonly"]},
                        headers=[("Set-Cookie", "security_authentication=owned-session; Path=/; HttpOnly")],
                    )
                elif cookie == "security_authentication=owned-session":
                    _json(self, 200, {"user_name": "operator", "roles": ["readonly"]})
                else:
                    _json(self, 401, {"message": "Authentication Exception"})
            else:
                _json(self, 404, {})

        def do_POST(self):
            cookie = self.headers.get("Cookie")
            self.server.requests.append((self.command, self.path, None, cookie))
            if self.path == "/auth/logout":
                assert cookie == "security_authentication=owned-session"
                _json(self, 200, {"ok": True})
            else:
                _json(self, 404, {})

    server, thread = _serve(Handler)
    pool = HttpSessionPool(timeout=2, insecure=True)
    try:
        result = read_dashboard(f"http://127.0.0.1:{server.server_port}", pool, "operator", "correct-password")
        assert result["status"] == "identified"
        assert result["product"] == "wazuh.dashboard"
        assert (
            "product_version" not in result
        )  # Status suffix is OpenSearch Dashboards' version, not the Wazuh package.
        assert result["auth"]["status"] == "accepted"
        assert result["auth"]["principal"] == "operator"
        assert result["auth"]["session_cleanup"] == ["requested"]
        assert [request[:2] for request in server.requests] == [
            ("GET", "/api/status"),
            ("GET", "/api/v1/auth/authinfo"),
            ("GET", "/api/v1/auth/authinfo"),
            ("GET", "/api/status"),
            ("GET", "/api/v1/auth/authinfo"),
            ("POST", "/auth/logout"),
        ]
        assert base64.b64decode(server.requests[1][2].partition(" ")[2]).decode() == "operator:correct-password"
        assert server.requests[2][2] is None
        assert server.requests[2][3] == "security_authentication=owned-session"
        assert server.requests[3][3] == "security_authentication=owned-session"
        assert server.requests[-1][3] == "security_authentication=owned-session"
    finally:
        pool.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_dashboard_generic_status_and_login_challenge_do_not_brand_or_accept():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            self.server.requests.append((self.command, self.path))
            if self.path == "/api/status":
                _json(self, 200, {"status": {"overall": {"state": "green"}}})
            elif self.path == "/api/v1/auth/authinfo":
                _json(self, 401, {"message": "Authentication Exception: invalid username or password"})
            else:
                _json(self, 404, {})

    server, thread = _serve(Handler)
    pool = HttpSessionPool(timeout=2, insecure=True)
    try:
        result = read_dashboard(f"http://127.0.0.1:{server.server_port}", pool, "operator", "wrong")
        assert result["status"] == "unverified"
        assert result["auth"]["status"] == "unknown"
        assert "product" not in result
        assert server.requests == [("GET", "/api/status"), ("GET", "/api/v1/auth/authinfo")]
    finally:
        pool.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_dashboard_rejects_foreign_cookie_domain_and_cross_origin_login_redirect():
    foreign, foreign_thread = _serve(
        type(
            "Foreign",
            (BaseHTTPRequestHandler,),
            {
                "do_POST": lambda self: (self.server.requests.append(self.path), _json(self, 200, {"logged": True})),
                "log_message": lambda self, *_args: None,
            },
        )
    )

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            self.server.requests.append((self.command, self.path))
            if self.path == "/api/status":
                _json(self, 200, {"statuses": [{"id": "plugin:wazuh@4.14.11"}]})
            elif self.path == "/api/v1/auth/authinfo":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{foreign.server_port}/collect")
                self.send_header("Set-Cookie", "session=wrong-domain; Domain=elsewhere.invalid; Path=/")
                self.send_header("Content-Length", "0")
                self.end_headers()

    server, thread = _serve(Handler)
    pool = HttpSessionPool(timeout=2, insecure=True)
    try:
        result = read_dashboard(f"http://127.0.0.1:{server.server_port}", pool, "operator", "secret")
        assert result["status"] == "identified"
        assert result["auth"]["status"] == "unknown"
        assert server.requests == [("GET", "/api/status"), ("GET", "/api/v1/auth/authinfo")]
        assert foreign.requests == []
    finally:
        pool.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        foreign.shutdown()
        foreign.server_close()
        foreign_thread.join(timeout=2)


def test_session_cookie_is_rejected_when_domain_or_secure_scope_does_not_match():
    from redposture_core.wazuh_dashboard import _cookies

    class Response:
        headers = {
            "Set-Cookie": "ok=1; Path=/; HttpOnly\nforeign=2; Domain=elsewhere.invalid; Path=/\nsecure=3; Path=/; Secure"
        }

    assert _cookies(Response(), "http://127.0.0.1:55000/auth/login") == ["ok=1"]


def test_dashboard_cookie_path_must_cover_all_reuse_and_logout_routes():
    from redposture_core.wazuh_dashboard import _cookies

    class Response:
        headers = {"Set-Cookie": "auth-only=1; Path=/api/v1/auth\nlogout-only=2; Path=/auth/\nwide=3; Path=/"}

    auth_path = "http://127.0.0.1:55000/api/v1/auth/authinfo"
    dashboard_path = "http://127.0.0.1:55000/api/status"
    logout_path = "http://127.0.0.1:55000/auth/logout"
    assert _cookies(Response(), auth_path, also_for=(dashboard_path,)) == ["wide=3"]
    assert _cookies(Response(), logout_path) == ["logout-only=2", "wide=3"]


def test_nested_dashboard_status_plugin_id_is_a_wazuh_marker():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            assert self.path == "/api/status"
            _json(self, 200, {"status": {"statuses": [{"id": "plugin:wazuh@4.14.11"}]}})

    server, thread = _serve(Handler)
    pool = HttpSessionPool(timeout=2, insecure=True)
    try:
        result = read_dashboard(f"http://127.0.0.1:{server.server_port}", pool, None, None)
        assert result["product"] == "wazuh.dashboard"
        assert "product_version" not in result
        assert result["auth"]["status"] == "anonymous"
    finally:
        pool.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
