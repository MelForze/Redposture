"""Independent review regressions for opt-in audit transport transfer.

Runtime execution is coordinated by the root agent; these fixtures are local.
"""

from __future__ import annotations

import io
import socket
import socketserver
import struct
import threading
from contextlib import closing, nullcontext

import pytest

from redposture_core.clients.http_session import HttpSessionPool
from tests.test_proxy_end_to_end import _running
from tests.test_scan_audit_handoff import _endpoint, _owner, _request


class _ResetSecondRequestPeer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = False
    block_on_close = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _ResetSecondRequestHandler)
        self.lock = threading.Lock()
        self.connections = self.requests = 0


class _ResetSecondRequestHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(2)
        own_requests = 0
        with self.server.lock:
            self.server.connections += 1
        while True:
            request = bytearray()
            try:
                while b"\r\n\r\n" not in request:
                    data = self.request.recv(4096)
                    if not data:
                        return
                    request.extend(data)
                own_requests += 1
                with self.server.lock:
                    self.server.requests += 1
                if own_requests == 2:
                    # Reset with ZERO response bytes after a reused GET.
                    # A fresh baseline connection gets its first 200 response.
                    self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    self.request.close()
                    return
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            except OSError:
                return


@pytest.mark.parametrize("handoff", [False, True])
def test_empty_response_reset_on_reused_get_preserves_fresh_baseline_identity(handoff):
    server = _ResetSecondRequestPeer()
    with _running(server), closing(_owner()) as owner:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        statuses = []
        for path in ("/first", "/after"):
            with closing(HttpSessionPool(timeout=1)) as pool:
                with owner.scope(_endpoint(url)) if handoff else nullcontext():
                    response = _request(pool, url + path) if handoff else pool.request("GET", url + path)
                    statuses.append(response.status)
                    if path == "/after":
                        assert not response.error, response.error
        assert statuses == [200, 200]
        assert server.connections == 2
        # The handoff version may use only the already-permitted one
        # empty-response GET reconnect; it must never replay partial data.
        assert server.requests == (3 if handoff else 2)


@pytest.mark.parametrize("prefix", [b"HTTP/1.1 20", b"HTTP/1.1 200 OK\r\nX-Partial: accepted"])
def test_reset_inside_buffered_status_or_header_retains_accepted_byte_proof(prefix):
    from redposture_core.clients.http_session import _ObservedHTTPResponse

    class ResetAfterPrefix(io.RawIOBase):
        sent = False

        def readable(self):
            return True

        def readinto(self, buffer):
            if self.sent:
                raise ConnectionResetError("reset after an accepted prefix")
            self.sent = True
            buffer[: len(prefix)] = prefix
            return len(prefix)

    class Socket:
        def makefile(self, mode, buffering):
            return ResetAfterPrefix()

    count = [0]
    response = _ObservedHTTPResponse(Socket(), received=count)
    try:
        with pytest.raises(ConnectionResetError):
            response.begin()
        assert count[0] > 0, "an incomplete buffered line must not look like a zero-byte response"
    finally:
        response.close()
