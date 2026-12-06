"""Scan proxy-negotiation faults and co-located management/backend identity."""

from __future__ import annotations

import json
import shutil
import signal
import socket
import socketserver
import subprocess
import threading
import time
from contextlib import ExitStack
from pathlib import Path
from typing import Any, cast

import pytest

from scripts.detection_accuracy import response_peer
from tests.test_network_fingerprint_matrix import _product_server
from tests.test_proxy_end_to_end import _relay, _running
from tests.test_scan_accuracy import MODES, ROOT, _run_cli, _scan_command, _transport_command


class _FaultProxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = False
    block_on_close = True

    def __init__(self, behavior: str, *, fast_port: int | None = None) -> None:
        super().__init__(("127.0.0.1", 0), _FaultHandler)
        self.behavior = behavior
        self.fast_port = fast_port
        self.paused = threading.Event()
        self.requests: list[bytes] = []
        self.finished: list[bool] = []
        self.accepted = 0
        self.lock = threading.Lock()


class _FaultHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server = cast(_FaultProxy, self.server)
        sock = cast(socket.socket, self.request)
        sock.settimeout(1)
        with server.lock:
            server.accepted += 1
        try:
            request = sock.recv(4096)
            if server.behavior.startswith("http"):
                while b"\r\n\r\n" not in request and len(request) < 65536:
                    part = sock.recv(4096)
                    if not part:
                        break
                    request += part
                with server.lock:
                    server.requests.append(request)
                if server.behavior == "http_wait":
                    authority = request.split(b" ", 2)[1].decode("ascii")
                    _, port_text = authority.rsplit(":", 1)
                    if int(port_text) == server.fast_port:
                        upstream = socket.create_connection(("127.0.0.1", int(port_text)), timeout=1)
                        try:
                            sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            _relay(sock, upstream)
                        finally:
                            upstream.close()
                    else:
                        server.paused.set()
                        sock.settimeout(15)
                        # Wait for the process to close its blocked CONNECT;
                        # never connect to this destination or return a body.
                        sock.recv(1)
                elif server.behavior == "http407":
                    body = b"<title>Grafana</title>Redis MongoDB ClickHouse proxy authentication required"
                    sock.sendall(
                        b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                        b"Proxy-Authenticate: Basic realm=Grafana\r\n"
                        + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                        + body
                    )
                elif server.behavior == "http502":
                    sock.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                elif server.behavior == "http_truncated_headers":
                    sock.sendall(b"HTTP/1.1 200 Connection Established\r\nContent-Len")
                elif server.behavior == "http_drop_after_connect":
                    sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                else:
                    raise AssertionError(server.behavior)
            else:
                with server.lock:
                    server.requests.append(request)
                if server.behavior == "socks_reject_methods":
                    sock.sendall(b"\x05\xff")
                    return
                sock.sendall(b"\x05\x00")
                # The request destination is deliberately never connected.
                request = sock.recv(4096)
                with server.lock:
                    server.requests.append(request)
                if server.behavior == "socks_refuse_connect":
                    sock.sendall(b"\x05\x05\x00\x01\x7f\x00\x00\x01\x00\x00")
                elif server.behavior == "socks_cut_reply":
                    sock.sendall(b"\x05\x00")
                else:
                    raise AssertionError(server.behavior)
        except OSError:
            # Disconnects and failing handshakes are the explicit fault model.
            pass
        finally:
            with server.lock:
                server.finished.append(True)


@pytest.mark.parametrize("module", ("grafana", "redis", "mongodb", "clickhouse", "zabbix"))
@pytest.mark.parametrize(
    "behavior",
    (
        "http407",
        "http502",
        "http_truncated_headers",
        "http_drop_after_connect",
        "socks_reject_methods",
        "socks_refuse_connect",
        "socks_cut_reply",
    ),
)
def test_scan_proxy_failure_is_unverified_and_never_uses_direct_origin(module: str, behavior: str) -> None:
    proxy = _FaultProxy(behavior)
    scheme = "http" if behavior.startswith("http") else "socks5h"
    # Any direct bypass is observed even if it cannot identify this sentinel
    # as the selected product. A failed proxy must not change the route.
    with _product_server("grafana") as (port, origin_requests), _running(proxy):
        extra = ["--proxy", f"{scheme}://127.0.0.1:{proxy.server_address[1]}"]
        target = f"127.0.0.1:{port}"
        report = _run_cli(_scan_command(target, module, extra))
        assert report["checks"] == 1 and report["identified"] == 0, json.dumps(report)
        assert len(report["results"]) == 1
        row = report["results"][0]
        # A transport failure may now be explained as unavailable. Both remain
        # inconclusive, never an identity match or a negative product verdict.
        assert row["status"] in {"unverified", "unavailable"}, json.dumps(report)
        assert report["unverified"] == int(row["status"] == "unverified")
        assert report["unavailable"] == int(row["status"] == "unavailable")
        assert row["product"] is row["version"] is row["auth_required"] is None
        assert not origin_requests, "proxy failure caused a direct connection to the target"
        assert proxy.requests
    assert len(proxy.finished) == proxy.accepted


def _elastic_and_kibana(method: str, path: str, headers: dict[bytes, bytes], body: bytes) -> bytes:
    assert method in {"GET", "HEAD"}, "scan must not submit mutating requests while identifying complementary surfaces"
    assert b"authorization" not in headers, "complementary detection must stay anonymous"
    route = path.split("?", 1)[0]
    response_headers = {"Content-Type": "application/json"}
    status = 200
    if route == "/":
        payload: Any = {
            "name": "node",
            "cluster_name": "cohost-test",
            "version": {"number": "8.13.4", "build_flavor": "default"},
            "tagline": "You Know, for Search",
        }
        response_headers["X-Elastic-Product"] = "Elasticsearch"
    elif route == "/api/status":
        payload = {"version": {"number": "8.13.4"}}
        response_headers["kbn-name"] = "cohost-kibana"
    elif route == "/api/spaces/space":
        payload = [{"id": "default", "name": "Default"}]
        response_headers["kbn-name"] = "cohost-kibana"
    else:
        status, payload = 404, {}
    raw = json.dumps(payload).encode()
    head = f"HTTP/1.1 {status} Reference\r\nContent-Length: {len(raw)}\r\nConnection: close\r\n"
    head += "".join(f"{key}: {value}\r\n" for key, value in response_headers.items())
    return head.encode() + b"\r\n" + raw


@pytest.mark.parametrize("mode", MODES)
def test_scan_keeps_both_confirmed_ui_and_backend_on_one_endpoint(tmp_path: Path, mode: str) -> None:
    with (
        response_peer({}, _elastic_and_kibana) as (port, requests),
        _transport_command(tmp_path, mode) as (host, prefix, extra, proxy),
    ):
        report = _run_cli(prefix + _scan_command(f"http://{host}:{port}", "elastic", extra))
        found = [row for row in report["results"] if row["status"] == "identified"]
        assert {row["product"] for row in found} == {"elastic", "kibana"}, json.dumps(report)
        assert len(found) == 2, "distinct UI/backend proofs must not suppress or duplicate each other"
        assert requests
        if proxy is not None:
            assert all(address == (host, port) for address in proxy.requested_hosts)


@pytest.mark.parametrize("mode", ("http", "proxychains4"))
@pytest.mark.parametrize("module", ("grafana", "mongodb", "clickhouse"))
def test_scan_sigint_preserves_completed_result_and_closes_blocked_proxy_connect(
    tmp_path: Path, mode: str, module: str
) -> None:
    if mode == "proxychains4" and shutil.which("proxychains4") is None:
        pytest.skip("proxychains4 is not installed")
    with _product_server(module) as (port, origin_requests), ExitStack() as listeners:
        sentinels = []
        for _ in range(32):
            sentinel = listeners.enter_context(socket.socket())
            sentinel.bind(("127.0.0.1", 0))
            sentinel.listen(4)
            sentinel.settimeout(0.01)
            sentinels.append(sentinel)
        proxy = _FaultProxy("http_wait", fast_port=port)
        with _running(proxy):
            target_file = tmp_path / "targets"
            # These owned listeners are deliberately not dialled by the proxy.
            # Queued connections on any listener expose direct fallback even
            # during SIGINT/SDK factory cleanup, without touching host services.
            scheme = "http://" if module == "grafana" else ""
            target_file.write_text(
                f"{scheme}127.0.0.1:{port}\n" + "".join(f"{scheme}127.0.0.1:{s.getsockname()[1]}\n" for s in sentinels)
            )
            output = tmp_path / "partial.json"
            command = _scan_command(str(target_file), module, ["--timeout", "30", "--workers", "2", "-o", str(output)])
            if mode == "http":
                command += ["--proxy", f"http://127.0.0.1:{proxy.server_address[1]}"]
            else:
                config = tmp_path / "proxychains.conf"
                config.write_text(
                    "strict_chain\nquiet_mode\ntcp_read_time_out 30000\ntcp_connect_time_out 30000\n"
                    f"[ProxyList]\nhttp 127.0.0.1 {proxy.server_address[1]}\n"
                )
                command = [str(shutil.which("proxychains4")), "-q", "-f", str(config), *command]
            process = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if output.exists() and '"status": "identified"' in output.read_text() and proxy.paused.is_set():
                        break
                    if process.poll() is not None:
                        pytest.fail(f"scan exited before cancellation: {process.communicate()}")
                    time.sleep(0.01)
                else:
                    pytest.fail("completed result was not emitted while other proxy CONNECTs were pending")
                process.send_signal(signal.SIGINT)
                stdout, stderr = process.communicate(timeout=5)
                assert process.returncode == 130, (stdout, stderr)
                assert "Traceback (most recent call last)" not in stdout + stderr
                report = json.loads(output.read_text())
                assert report["complete"] is False
                assert report["identified"] == 1
                assert report["checks"] < 33
                assert report["results"][0]["status"] == "identified"
                assert "\x1b" not in output.read_text()
                assert origin_requests
                for sentinel in sentinels:
                    with pytest.raises(socket.timeout):
                        connection, _ = sentinel.accept()
                        connection.close()
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=3)
        assert len(proxy.finished) == proxy.accepted


@pytest.mark.parametrize("mode", MODES)
def test_scan_sigint_after_primary_ui_preserves_it_while_complement_is_blocked(tmp_path: Path, mode: str) -> None:
    backend_started = threading.Event()
    release_backend = threading.Event()

    def reply(method: str, path: str, headers: dict[bytes, bytes], body: bytes) -> bytes:
        if path.split("?", 1)[0] == "/":
            backend_started.set()
            if not release_backend.wait(15):
                raise TimeoutError("test backend was not released")
        return _elastic_and_kibana(method, path, headers, body)

    with (
        response_peer({}, reply) as (port, requests),
        _transport_command(tmp_path, mode) as (host, prefix, extra, proxy),
    ):
        output = tmp_path / "primary-before-cancel.json"
        command = prefix + _scan_command(
            f"http://{host}:{port}", "elastic", extra + ["--timeout", "30", "-o", str(output)]
        )
        process = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                published = output.exists() and '"product": "kibana"' in output.read_text()
                if published and backend_started.is_set():
                    break
                if process.poll() is not None:
                    pytest.fail(f"scan exited before pending complementary probe: {process.communicate()}")
                time.sleep(0.01)
            else:
                pytest.fail("Kibana proof was not streamed before the pending backend completed")
            process.send_signal(signal.SIGINT)
            stdout, stderr = process.communicate(timeout=5)
            assert process.returncode == 130, (stdout, stderr)
            assert "Traceback (most recent call last)" not in stdout + stderr
            report = json.loads(output.read_text())
            assert report["complete"] is False
            # A logical endpoint check finishes only after its complement.
            assert report["checks"] == 0
            assert report["identified"] == 1
            found = [row for row in report["results"] if row["status"] == "identified"]
            assert len(found) == 1 and found[0]["product"] == "kibana"
            assert not any(row.get("product") == "elastic" for row in report["results"])
            assert "\x1b" not in output.read_text()
            assert requests
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=3)
            release_backend.set()
        if proxy is not None:
            assert all(address == (host, port) for address in proxy.requested_hosts)


def test_scan_32_native_roots_keep_both_surfaces_and_count_each_root_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # This one origin represents32 independent logical roots. Give its real
    # socket listener sufficient backlog for the tested native burst.
    monkeypatch.setattr(socketserver.TCPServer, "request_queue_size", 256)
    with response_peer({}, _elastic_and_kibana) as (port, requests):
        targets = tmp_path / "targets"
        targets.write_text("".join(f"http://127.0.0.1:{port}/?case={i}\n" for i in range(32)))
        process = subprocess.run(
            _scan_command(str(targets), "elastic", ["--debug"]),
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=45,
        )
        assert process.returncode == 0, (process.stdout[-2000:], process.stderr[-2000:])
        assert "scan native detection enabled module=elastic" in process.stderr
        assert "Traceback (most recent call last)" not in process.stdout + process.stderr
        report = json.loads(process.stdout)
        assert report["complete"] is True
        assert report["checks"] == 32
        assert report["identified"] == 64 and report["unverified"] == 0
        primary = [row for row in report["results"] if row.get("check_kind") != "complementary"]
        complementary = [row for row in report["results"] if row.get("check_kind") == "complementary"]
        assert len(primary) == len(complementary) == 32
        assert {row["product"] for row in primary} == {"kibana"}
        assert {row["product"] for row in complementary} == {"elastic"}
        assert all(row["status"] == "identified" for row in primary + complementary)
        assert all(row["surface"] == "backend" for row in complementary)
        assert len({(row["target"], row["surface"]) for row in primary + complementary}) == 64
        assert "\x1b" not in process.stdout
        assert requests
