"""A clean final GET cannot erase connection-bound state from an audit job.

This local mock deliberately binds a principal to its TCP connection. The
candidate must preserve the original source job's behavior while preventing
that connection state from being attributed to a fresh anonymous detector.
Runtime execution is coordinated by the root agent.
"""

from __future__ import annotations

import threading
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import cast

import pytest

from redposture_core.clients.http_session import HttpSessionPool
from tests.test_proxy_end_to_end import _running
from tests.test_scan_audit_handoff import _endpoint, _owner


class _SessionPeer(ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True
    request_queue_size = 128

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _SessionHandler)
        self.lock = threading.Lock()
        self.connections = 0
        self.requests: list[tuple[int, str, str, str | None]] = []


class _SessionHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def setup(self):
        super().setup()
        self.connection.settimeout(2)
        self.principal = b"anonymous"
        server = cast(_SessionPeer, self.server)
        with server.lock:
            server.connections += 1
            self.connection_number = server.connections

    def do_GET(self):
        self._reply()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self._reply()

    def _reply(self):
        server = cast(_SessionPeer, self.server)
        auth = self.headers.get("Authorization")
        with server.lock:
            server.requests.append((self.connection_number, self.command, self.path, auth))
        headers = {}
        status = 200
        if self.path == "/set-cookie":
            headers["Set-Cookie"] = "session=mock-connection-session; HttpOnly"
            self.principal = b"bound-user"
        elif self.path in {"/ntlm", "/negotiate"}:
            headers["WWW-Authenticate"] = "NTLM" if self.path == "/ntlm" else "Negotiate"
            status = 401
            self.principal = b"bound-user"
        elif self.path == "/auth" and auth:
            self.principal = b"bound-user"
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(self.principal)))
        self.end_headers()
        self.wfile.write(self.principal)
        self.wfile.flush()

    def log_message(self, *_args):
        pass


@pytest.mark.parametrize(
    "history", ["set-cookie", "ntlm", "negotiate", "post-auth", "get-auth", "raw-auth", "raw-stream-auth"]
)
def test_session_changing_history_stays_tainted_after_later_clean_get(history):
    server = _SessionPeer()
    with _running(server), closing(_owner(budget=1)) as owner:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        with closing(HttpSessionPool(timeout=1)) as source:
            with owner.scope(_endpoint(url)):
                # Automatic production request hooks are essential here: the
                # raw request_once/stream calls intentionally bypass them.
                assert source.request("GET", url + "/clean").body == b"anonymous"
                if history in {"set-cookie", "ntlm", "negotiate"}:
                    changed = source.request("GET", url + "/" + history)
                    assert changed.status == (200 if history == "set-cookie" else 401)
                elif history == "post-auth":
                    changed = source.request(
                        "POST", url + "/auth", headers={"Authorization": "Basic mock-user"}, body=b"mock-login"
                    )
                elif history == "get-auth":
                    changed = source.request("GET", url + "/auth", headers={"Authorization": "Basic mock-user"})
                elif history == "raw-auth":
                    changed = source.request_once("GET", url + "/auth", headers={"Authorization": "Basic mock-user"})
                else:
                    chunks: list[bytes] = []
                    changed = source.request_stream(
                        "GET", url + "/auth", headers={"Authorization": "Basic mock-user"}, on_chunk=chunks.append
                    )
                    assert b"".join(chunks) == b"bound-user"
                assert not changed.error
                # Preserve the source job's original keep-alive/session state.
                final = source.request("GET", url + "/clean")
                assert final.status == 200 and final.body == b"bound-user"
            # A fresh-looking final request must not relabel this connection
            # as a transferable anonymous transport.
            assert owner.stats()["idle"] == owner.stats()["offered"] == 0
        with closing(HttpSessionPool(timeout=1)) as destination:
            with owner.scope(_endpoint(url)):
                fresh = destination.request("GET", url + "/clean")
                assert fresh.status == 200 and fresh.body == b"anonymous"
        assert owner.stats()["adopted"] == 0
        assert server.connections == 2
        assert len(server.requests) == 4
        assert [number for number, *_ in server.requests] == [1, 1, 1, 2]
        assert [method for _, method, *_ in server.requests] == [
            "GET",
            "POST" if history == "post-auth" else "GET",
            "GET",
            "GET",
        ]
