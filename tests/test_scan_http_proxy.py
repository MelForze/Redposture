"""ClickHouse HTTP scan transports use the selected proxy and retain TLS trust."""

from __future__ import annotations

import json
import shutil
import socket
import socketserver
import ssl
import threading
from contextlib import contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

import pytest

from tests.test_proxy_end_to_end import _relay, _running, _TunnelProxy
from tests.test_scan_accuracy import MODES, _run_cli, _scan_command


class _ForwardHandler(socketserver.BaseRequestHandler):
    """Both CONNECT and ordinary absolute-form HTTP proxy requests are valid."""

    def handle(self) -> None:
        upstream = None
        self.request.settimeout(3)
        try:
            request = bytearray()
            while b"\r\n\r\n" not in request:
                part = self.request.recv(4096)
                if not part:
                    return
                request.extend(part)
                if len(request) > 65536:
                    raise ValueError("oversized HTTP proxy header")
            first, _, tail = bytes(request).partition(b"\r\n")
            method, authority, version = first.decode("ascii").split(" ", 2)
            if method == "CONNECT":
                host, port_text = authority.rsplit(":", 1)
                host, port = host.strip("[]"), int(port_text)
            else:
                parsed = urlsplit(authority)
                assert parsed.scheme == "http" and parsed.hostname
                host, port = parsed.hostname, parsed.port or 80
            cast(_TunnelProxy, self.server).record(host, port)
            upstream = socket.create_connection(("127.0.0.1", port), timeout=3)
            if method == "CONNECT":
                self.request.sendall(b"HTTP/1.1 200 Connection Established\r\nContent-Length: 0\r\n\r\n")
            else:
                path = parsed.path or "/"
                if parsed.query:
                    path += "?" + parsed.query
                upstream.sendall(f"{method} {path} {version}\r\n".encode() + tail)
            _relay(self.request, upstream)
        except OSError:
            return
        finally:
            if upstream is not None:
                upstream.close()


class _ForwardProxy(_TunnelProxy):
    def __init__(self) -> None:
        super().__init__("http")
        self.RequestHandlerClass = _ForwardHandler


@contextmanager
def _command(tmp_path: Path, mode: str):
    if mode == "proxychains4" and shutil.which("proxychains4") is None:
        pytest.skip("proxychains4 is not installed")
    proxy = _ForwardProxy() if mode == "http" else _TunnelProxy("socks5h") if mode != "direct" else None
    with _running(proxy) if proxy is not None else nullcontext():
        extra, prefix = [], []
        host = "localhost" if proxy is None else "127.0.0.1" if mode == "socks5-ip" else "service.test"
        if proxy is not None:
            port = proxy.server_address[1]
            if mode == "proxychains4":
                config = tmp_path / "proxychains.conf"
                config.write_text(
                    "strict_chain\nproxy_dns\nquiet_mode\ntcp_read_time_out 3000\ntcp_connect_time_out 1000\n"
                    f"[ProxyList]\nsocks5 127.0.0.1 {port}\n"
                )
                prefix = [str(shutil.which("proxychains4")), "-q", "-f", str(config)]
            else:
                extra = ["--proxy", f"{mode.split('-')[0]}://127.0.0.1:{port}"]
        yield host, prefix, extra, proxy


@pytest.mark.parametrize(
    ("mode", "security"),
    [(mode, security) for mode in (*MODES, "socks5") for security in ("http", "https", "ca", "wrong-ca", "mtls")]
    + [("socks5-ip", "http"), ("socks5-ip", "https")],
)
def test_clickhouse_http_detects_through_proxy_with_exact_tls_policy(
    tmp_path: Path, mtls_material: dict[str, Path], mode: str, security: str
) -> None:
    requests: list[tuple[str, str, str | None]] = []
    payload = b"Code: 516. DB::Exception: default: Authentication failed: password is incorrect. (AUTHENTICATION_FAILED) (version 24.8.14.39)\n"

    class Handler(BaseHTTPRequestHandler):
        def respond(self) -> None:
            if self.headers.get("Content-Length"):
                self.rfile.read(int(self.headers["Content-Length"]))
            requests.append((self.command, self.path, self.headers.get("Host")))
            self.send_response(401)
            self.send_header("Content-Type", "text/plain")
            self.send_header("X-ClickHouse-Exception-Code", "516")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)

        do_GET = do_POST = respond

        def log_message(self, *_args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if security != "http":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(mtls_material["server_cert"], mtls_material["server_key"])
        if security == "mtls":
            context.load_verify_locations(mtls_material["ca_cert"])
            context.verify_mode = ssl.CERT_REQUIRED
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        with _command(tmp_path, mode) as (host, prefix, extra, proxy):
            config: dict[str, Any] = {}
            if security in {"ca", "wrong-ca", "mtls"}:
                config["tls_ca"] = str(mtls_material["wrong_ca_cert" if security == "wrong-ca" else "ca_cert"])
            if security == "mtls":
                config.update(tls_cert=str(mtls_material["client_cert"]), tls_key=str(mtls_material["client_key"]))
            if config:
                path = tmp_path / "module.json"
                path.write_text(json.dumps({"clickhouse": config}))
                extra += ["--module-config", str(path)]
            scheme = "http" if security == "http" else "https"
            report = _run_cli(
                prefix
                + _scan_command(f"{scheme}://{host}:{server.server_port}", "clickhouse", extra + ["--timeout", "2"])
            )
            expected = int(security != "wrong-ca")
            assert report["checks"] == 1 and report["identified"] == expected, json.dumps(report)
            if expected:
                assert report["results"][0]["auth_required"] is True
                # The SDK's explicit TLS server_host_name also overrides Host,
                # omitting the port. Preserve this existing behavior as well as SNI.
                expected_host = f"{host}:{server.server_port}" if security == "http" else host
                assert requests and all(request[2] == expected_host for request in requests)
            else:
                assert not requests
            if proxy is not None:
                assert proxy.requested_hosts
                assert all(address == (host, server.server_port) for address in proxy.requested_hosts)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        assert not thread.is_alive()


@pytest.mark.parametrize("interrupt", (False, True))
def test_http_sdk_proxy_hooks_restore_after_exit_and_interrupt(interrupt: bool) -> None:
    from clickhouse_connect.driver import httpclient
    from urllib3.util import connection

    from redposture_core.clients.scan_proxy import scan_driver_proxy_context
    from tests.test_scan_proxy import proxy

    previous = connection.create_connection, httpclient.get_pool_manager, httpclient.get_proxy_manager
    try:
        with scan_driver_proxy_context(("clickhouse",), proxy()):
            assert connection.create_connection is previous[0]
            assert httpclient.get_pool_manager is not previous[1]
            assert httpclient.get_proxy_manager is not previous[2]
            if interrupt:
                raise KeyboardInterrupt
    except KeyboardInterrupt:
        assert interrupt
    assert (connection.create_connection, httpclient.get_pool_manager, httpclient.get_proxy_manager) == previous


def test_plain_http_uses_one_bounded_pool_and_releases_sdk_registry() -> None:
    from clickhouse_connect.driver import httpclient, httputil
    from urllib3.poolmanager import ProxyManager

    from redposture_core.clients.scan_proxy import scan_driver_proxy_context
    from tests.test_scan_proxy import proxy

    previous = set(httputil.all_managers)
    with scan_driver_proxy_context(("clickhouse",), proxy()):
        pools = [httpclient.get_proxy_manager(f"host{i}.invalid", proxy().raw_url) for i in range(100)]
        assert all(pool is pools[0] for pool in pools)
        assert not isinstance(pools[0], ProxyManager)
        assert pools[0].pools._maxsize == 4
        assert pools[0].connection_pool_kw["maxsize"] == 4
        assert set(httputil.all_managers) - previous == {pools[0]}
    assert set(httputil.all_managers) == previous
    assert len(pools[0].pools) == 0


@pytest.mark.parametrize("verify", (False, True))
def test_http_sdk_pool_keeps_all_tls_parameters(tmp_path: Path, verify: bool) -> None:
    from clickhouse_connect.driver import httpclient, httputil
    from urllib3.poolmanager import ProxyManager

    from redposture_core.clients.scan_proxy import scan_driver_proxy_context
    from tests.test_scan_proxy import proxy

    previous = set(httputil.all_managers)
    with scan_driver_proxy_context(("clickhouse",), proxy()):
        options = dict(
            https_proxy=proxy().raw_url,
            ca_cert=str(tmp_path / "ca.pem"),
            verify=verify,
            client_cert=str(tmp_path / "cert.pem"),
            client_cert_key=str(tmp_path / "key.pem"),
            assert_hostname="sni.test",
            server_hostname="sni.test",
        )
        manager = httpclient.get_pool_manager(**options)
        try:
            assert not isinstance(manager, ProxyManager)
            actual = manager.connection_pool_kw
            assert actual["cert_reqs"] == ("CERT_REQUIRED" if verify else "CERT_NONE")
            assert actual["ca_certs"] == options["ca_cert"]
            assert actual["cert_file"] == options["client_cert"] and actual["key_file"] == options["client_cert_key"]
            assert actual["assert_hostname"] == actual["server_hostname"] == "sni.test"
        finally:
            closer = getattr(httputil, "_close_pool_manager", None)
            if callable(closer):
                closer(manager)
            else:
                try:
                    manager.clear()
                finally:
                    httputil.all_managers.pop(manager, None)
    assert set(httputil.all_managers) == previous


def test_http_sdk_tcp_factory_never_falls_back_to_direct(monkeypatch: pytest.MonkeyPatch) -> None:
    from clickhouse_connect.driver import httpclient
    from urllib3.exceptions import NewConnectionError
    from urllib3.util import connection

    from redposture_core.clients import scan_proxy
    from tests.test_scan_proxy import proxy

    def no_proxy(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("proxy unavailable")

    monkeypatch.setattr(scan_proxy, "open_connection_via_proxy", no_proxy)
    monkeypatch.setattr(connection, "create_connection", lambda *_a, **_k: pytest.fail("direct fallback"))
    with scan_proxy.scan_driver_proxy_context(("clickhouse",), proxy()):
        manager = httpclient.get_proxy_manager("service.test", proxy().raw_url)
        pool = manager.connection_from_host("service.test", port=8123, scheme="http")
        conn = pool.ConnectionCls("service.test", port=8123, timeout=0.1)
        with pytest.raises(NewConnectionError, match="proxy unavailable"):
            conn._new_conn()


def test_retained_http_connection_cannot_connect_directly_after_scope_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    from clickhouse_connect.driver import httpclient
    from urllib3.util import connection

    from redposture_core.clients import scan_proxy
    from tests.test_scan_proxy import Socket, proxy

    calls: list[str] = []
    monkeypatch.setattr(connection, "create_connection", lambda *_a, **_k: calls.append("DIRECT") or Socket())
    with scan_proxy.scan_driver_proxy_context(("clickhouse",), proxy()):
        manager = httpclient.get_proxy_manager("service.test", proxy().raw_url)
        pool = manager.connection_from_host("service.test", port=8123, scheme="http")
        retained = pool.ConnectionCls("service.test", port=8123, timeout=0.1)
    with pytest.raises(OSError, match="scope closed"):
        retained._new_conn()
    assert calls == []


def test_sdk_pool_supports_urllib3_without_name_resolution_error(monkeypatch):
    from clickhouse_connect.driver import httpclient
    from urllib3 import exceptions

    from redposture_core.clients import scan_proxy
    from tests.test_scan_proxy import proxy as proxy_config

    monkeypatch.delattr(exceptions, "NameResolutionError", raising=False)
    with scan_proxy.scan_driver_proxy_context(("clickhouse",), proxy_config()):
        manager = httpclient.get_proxy_manager("service.test", "http://127.0.0.1:3128")
        connection = manager.connection_from_url("http://service.test:8123")._new_conn()
        monkeypatch.setattr(
            scan_proxy,
            "open_connection_via_proxy",
            lambda *_a, **_k: (_ for _ in ()).throw(socket.gaierror("proxy DNS failure")),
        )
        with pytest.raises(exceptions.NewConnectionError):
            connection._new_conn()


def test_sdk_pool_cleanup_supports_missing_private_close_helper(monkeypatch):
    from clickhouse_connect.driver import httpclient, httputil

    from redposture_core.clients.scan_proxy import scan_driver_proxy_context
    from tests.test_scan_proxy import proxy as proxy_config

    original = set(httputil.all_managers)
    monkeypatch.delattr(httputil, "_close_pool_manager", raising=False)
    with scan_driver_proxy_context(("clickhouse",), proxy_config()):
        manager = httpclient.get_proxy_manager("service.test", "http://127.0.0.1:3128")
        assert manager in httputil.all_managers
    assert set(httputil.all_managers) == original
