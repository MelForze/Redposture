"""Negative protocol evidence requires a complete original wire frame."""

from __future__ import annotations

import asyncio
import socketserver
import threading
from contextlib import closing, contextmanager

import pytest

from redposture_core.clients.async_http_detect import AsyncDetectionHttp
from redposture_core.clients.foreign_protocol import foreign_resp_line
from redposture_core.clients.http_session import HttpSessionPool


@pytest.mark.parametrize(
    "frame", [b"-ERR unknown command\r\n", b"-ERR unknown command 'GET', with args beginning with: '/'\r\n"]
)
def test_only_complete_unknown_command_resp_is_terminal(frame):
    assert foreign_resp_line(frame) == "resp_unknown_command"


@pytest.mark.parametrize(
    "frame",
    [
        b"-ERR unknown command",
        b"-ERR unknown command\n",
        b"-NOAUTH Authentication required\r\n",
        b"-ERR access denied\r\n",
        b"-ERR unknown command\r\nHTTP/1.1 200 OK\r\n",
        b"-ERR unknown command \0\r\n",
        b"HTTP/1.1 401 Unauthorized\r\n",
        b"",
        b"-ERR unknown command " + b"x" * 65536 + b"\r\n",
    ],
)
def test_gate_partial_malformed_or_mixed_bytes_are_not_terminal(frame):
    assert foreign_resp_line(frame) is None


@contextmanager
def wire(frame):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(1)
            try:
                self.request.recv(65536)
                self.request.sendall(frame)
                self.request.recv(1)  # Keep open: a full foreign frame must not need EOF.
            except OSError:
                pass

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    server = Server(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        t.join(2)


@pytest.mark.parametrize("native", (False, True))
@pytest.mark.parametrize(
    "frame,proof",
    [
        (b"-ERR unknown command\r\n", "resp_unknown_command"),
        (b"-ERR wrong number of arguments for 'get' command\r\n", "resp_wrong_arity"),
        (b"-ERR unknown command", None),
        (b"-NOAUTH Authentication required\r\n", None),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 21\r\n\r\n-ERR unknown command\r\n", None),
    ],
)
def test_wire_evidence_sync_async_never_parses_http_body_as_status(frame, proof, native):
    with wire(frame) as url:
        if native:

            async def get():
                async with AsyncDetectionHttp(timeout=0.2, retries=0, max_bytes=65536) as http:
                    return await http.get(url)

            response = asyncio.run(get())
        else:
            with closing(HttpSessionPool(timeout=0.2, retries=0)) as pool:
                response = pool.request_once("GET", url)
        assert response.foreign_protocol == proof
        if proof:
            assert response.status == 0 and response.error


@pytest.mark.parametrize("during_status", [False, True])
def test_proxy_handshake_bad_status_is_not_target_protocol_evidence(monkeypatch, during_status):
    import http.client

    class Connection:
        sock = None

        def request(self, *_a, **_kw):
            if not during_status:
                raise http.client.BadStatusLine("-ERR unknown command\r\n")

        def getresponse(self):
            raise http.client.BadStatusLine("-ERR unknown command\r\n")

        def close(self):
            pass

    with closing(HttpSessionPool(timeout=0.1, retries=0)) as pool:
        monkeypatch.setattr(pool, "_acquire", lambda *_: (Connection(), False))
        response = pool.request_once("GET", "http://target.invalid/")
    assert response.foreign_protocol == ("resp_unknown_command" if during_status else None)


def test_mixed_auth_wall_never_becomes_a_terminal_foreign_negative():
    from redposture_core.clients.http_api import HttpResponse
    from redposture_core.detect_diagnostics import HttpDetectionDiagnostics
    from redposture_core.stage_scan import _normalize_probe_row

    diagnostics = HttpDetectionDiagnostics()
    diagnostics.observe("http://target.invalid/", HttpResponse(0, b"", {}, foreign_protocol="resp_unknown_command"))
    diagnostics.observe("https://target.invalid/", HttpResponse(401, b"", {}))
    row = _normalize_probe_row({"status": "unverified", "diagnostics": diagnostics.payload()})
    assert row["status"] == "unverified"


@pytest.mark.parametrize(
    "error",
    [
        "[Errno 49] Can't assign requested address",
        "[Errno 99] Cannot assign requested address",
        "[Errno 24] Too many open files",
        "[Errno 55] No buffer space available",
    ],
)
def test_local_socket_resource_failure_is_availability_not_identity(error):
    from redposture_core.stage_scan import _normalize_probe_row

    row = _normalize_probe_row({"status": "unverified", "error": error})
    assert row["status"] == "unavailable"
    assert row["reason_kind"] == "local_resource_exhausted"


@pytest.mark.parametrize("foreign", [False, True])
def test_new_probe_outcomes_keep_airflow_palette_and_plain_text(foreign):
    import io
    import re

    from redposture_core.console import Console
    from redposture_core.stage_scan import _normalize_probe_row, _text

    class Terminal(io.StringIO):
        def isatty(self):
            return True

    row = {
        "module": "zabbix",
        "host": "127.0.0.1",
        "port": 80,
        "status": "unverified",
        "error": "-ERR unknown command" if foreign else "[Errno 49] Can't assign requested address",
    }
    if foreign:
        row["diagnostics"] = {"foreign_protocol_only": True}
    row = _normalize_probe_row(row)
    console, terminal = Console(debug=True, no_color=False), Terminal()
    line = _text(row, console, terminal)
    for value, shade in [
        ("ZABBIX", "blue"),
        ("[*]", "cyan"),
        ("Probe result", "white"),
        ("status:" + row["status"], "bright_green" if foreign else "orange"),
        ("reason:" + row["error"], "orange"),
    ]:
        assert console._paint(value, shade, terminal) in line
    plain = _text(row, Console(debug=True, no_color=True), terminal)
    assert "\x1b" not in plain
    assert re.sub(r"\x1b\[[0-9;]*m", "", line) == plain


@pytest.mark.parametrize(
    "frame",
    [
        b"-ERR wrong number of arguments for 'get' command\r\n",
        b"-ERR wrong number of arguments for 'client|id' command\r\n",
    ],
)
def test_strict_complete_resp_wrong_arity_is_independent_foreign_evidence(frame):
    assert foreign_resp_line(frame) == "resp_wrong_arity"


@pytest.mark.parametrize(
    "frame",
    [
        b"-ERR wrong number of arguments for 'get' command",
        b"-ERR wrong number of arguments for 'get' command\n",
        b"-ERR wrong number of arguments for 'get' command\r\nHTTP/1.1 200 OK\r\n",
        b"-ERR wrong number of arguments for 'get\x00' command\r\n",
        b"-NOAUTH Authentication required\r\n",
    ],
)
def test_partial_malformed_wrong_arity_and_gates_remain_inconclusive(frame):
    assert foreign_resp_line(frame) is None


@pytest.mark.parametrize("last_status,expected", [(0, False), (401, False), (200, False)])
def test_diagnostic_scheme_merge_preserves_all_foreign_and_access_gates(last_status, expected):
    from redposture_core.clients.http_api import HttpResponse
    from redposture_core.detect_diagnostics import HttpDetectionDiagnostics

    first, second = HttpDetectionDiagnostics(), HttpDetectionDiagnostics()
    first.observe("http://qa/", HttpResponse(0, b"", {}, foreign_protocol="resp_wrong_arity"))
    second.observe(
        "https://qa/", HttpResponse(last_status, b"", {}, error="wrong version number" if not last_status else None)
    )
    total = HttpDetectionDiagnostics()
    total.merge(first)
    total.merge(second)
    assert total.payload()["attempts"] == 2
    assert total.payload()["foreign_protocol_only"] is expected
    assert total.payload()["last_attempts"][0]["foreign_protocol"] == "resp_wrong_arity"
    assert total.payload()["all_unavailable"] is False
