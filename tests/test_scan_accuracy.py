"""Known-answer scan CLI checks over real loopback protocols and proxies."""

from __future__ import annotations

import json
import shutil
import socketserver
import ssl
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from scripts.detection_accuracy import _FIXTURES, PANEL_PRODUCTS, load_holdout, response_peer
from tests.test_network_fingerprint_matrix import HTTP_PRODUCTS, PRODUCTS, _product_server
from tests.test_proxy_end_to_end import _running, _TunnelProxy

ROOT = Path(__file__).resolve().parents[1]
MODES = ("direct", "http", "socks5h", "proxychains4")


def _scan_command(target: str, module: str, extra: list[str] | None = None, *, timeout: float = 0.5) -> list[str]:
    return [
        sys.executable,
        "redposture.py",
        "scan",
        "-t",
        target,
        "--module",
        module,
        "--timeout",
        str(timeout),
        "--workers",
        "4",
        "--retries",
        "0",
        "--format",
        "json",
        "--no-color",
        *(extra or []),
    ]


def _run_cli(command: list[str]) -> dict[str, Any]:
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=45)
    assert result.returncode == 0, (result.returncode, result.stdout[-3000:], result.stderr[-3000:])
    assert "Traceback (most recent call last)" not in result.stdout + result.stderr, result.stderr[-3000:]
    report = json.loads(result.stdout)
    assert report["complete"] is True
    assert "\x1b" not in result.stdout
    return report


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("module", PRODUCTS)
def test_scan_identifies_real_wire_reference_through_each_transport(tmp_path: Path, module: str, mode: str) -> None:
    if mode == "proxychains4" and shutil.which("proxychains4") is None:
        pytest.skip("proxychains4 is not installed")
    host = "127.0.0.1" if mode == "direct" else "service.test"
    proxy = _TunnelProxy("socks5h" if mode != "http" else "http") if mode != "direct" else None
    with (
        _product_server(module, origin_host=host) as (port, requests),
        _running(proxy) if proxy is not None else nullcontext(),
    ):
        target = f"http://{host}:{port}" if module in HTTP_PRODUCTS else f"{host}:{port}"
        extra: list[str] = []
        # Pin the fixture's advertised native transport, rather than silently
        # relying on a port-number heuristic for randomly allocated ports.
        settings = (
            {"protocol": "tcp", "service": "FREEPDB1"}
            if module == "oracle"
            else ({"plaintext": True} if module == "grpc" else None)
        )
        if settings is not None:
            config = tmp_path / "module.json"
            config.write_text(json.dumps({module: settings}))
            extra += ["--module-config", str(config)]
        command = _scan_command(target, module, extra)
        if proxy is not None:
            proxy_port = proxy.server_address[1]
            if mode == "proxychains4":
                config = tmp_path / "proxychains.conf"
                config.write_text(
                    "strict_chain\nproxy_dns\nquiet_mode\ntcp_read_time_out 3000\ntcp_connect_time_out 1000\n"
                    f"[ProxyList]\nsocks5 127.0.0.1 {proxy_port}\n"
                )
                command = [str(shutil.which("proxychains4")), "-q", "-f", str(config), *command]
            else:
                command += ["--proxy", f"{mode}://127.0.0.1:{proxy_port}"]
        report = _run_cli(command)
    assert report["checks"] == 1, (module, mode, report)
    assert report["identified"] == 1, (module, mode, report)
    roots = [row for row in report["results"] if row.get("check_kind") != "complementary"]
    supplements = [row for row in report["results"] if row.get("check_kind") == "complementary"]
    assert len(roots) == 1
    # These three native products have a separately supported HTTP panel.
    # The companion probe is required but this native fixture cannot confirm it.
    assert len(supplements) == int(module in {"postgres", "redis", "mongodb"})
    assert all(row["status"] != "identified" and row["surface"] == "ui" for row in supplements)
    row = roots[0]
    assert row["status"] == "identified" and row["module"] == module
    assert row["host"] == host and row["port"] == port
    assert requests, (module, mode)
    assert not any(b"\r\nauthorization:" in request.lower() for request in requests)
    if proxy is not None:
        assert proxy.requested_hosts
        assert all(address == (host, port) for address in proxy.requested_hosts), proxy.requested_hosts


@pytest.mark.parametrize("mode", ("direct", "http", "socks5h", "proxychains4"))
@pytest.mark.parametrize("trust", ("default", "ca", "wrong_ca", "secure", "ca_mismatch"))
def test_scan_api_detects_tls_on_explicit_nonstandard_port(
    tmp_path: Path, mtls_material: dict[str, Path], mode: str, trust: str
) -> None:
    """An IP:port must not discard an otherwise-identifiable HTTPS API."""
    if mode == "proxychains4" and shutil.which("proxychains4") is None:
        pytest.skip("proxychains4 is not installed")

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            request = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            response: dict[str, Any] = {"jsonrpc": "2.0", "id": request["id"]}
            if request["method"] == "apiinfo.version":
                response["result"] = "7.4.2"
            else:
                response["error"] = {"code": -32602, "message": "Not authorized"}
            body = json.dumps(response).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(mtls_material["server_cert"], mtls_material["server_key"])
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    proxy = _TunnelProxy("http" if mode == "http" else "socks5h") if mode != "direct" else None
    try:
        with _running(proxy) if proxy is not None else nullcontext():
            host = (
                ("127.0.0.1" if proxy is None else "wrong.service.test")
                if trust == "ca_mismatch"
                else ("localhost" if proxy is None else "service.test")
            )
            extra: list[str] = []
            if trust != "default":
                settings = (
                    {"secure": True}
                    if trust == "secure"
                    else {
                        "ca_file": str(mtls_material["ca_cert" if trust in {"ca", "ca_mismatch"} else "wrong_ca_cert"])
                    }
                )
                module_config = tmp_path / "zabbix.json"
                module_config.write_text(json.dumps({"zabbix": settings}))
                extra = ["--module-config", str(module_config)]
            commands = [
                _scan_command(f"{scheme}{host}:{server.server_port}", "zabbix", extra) for scheme in ("https://", "")
            ]
            if proxy is not None:
                port = proxy.server_address[1]
                if mode == "proxychains4":
                    config = tmp_path / "proxychains.conf"
                    config.write_text(f"strict_chain\nproxy_dns\nquiet_mode\n[ProxyList]\nsocks5 127.0.0.1 {port}\n")
                    commands = [[str(shutil.which("proxychains4")), "-q", "-f", str(config), *c] for c in commands]
                else:
                    commands = [c + ["--proxy", f"{mode}://127.0.0.1:{port}"] for c in commands]
            explicit, automatic = [_run_cli(command) for command in commands]
            expected = int(trust in {"default", "ca"})
            assert explicit["identified"] == expected, json.dumps(explicit)
            assert automatic["identified"] == expected, json.dumps(automatic)
            if proxy is not None:
                assert proxy.requested_hosts
                assert all(address == (host, server.server_port) for address in proxy.requested_hosts)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        assert not thread.is_alive()


@contextmanager
def _transport_command(tmp_path: Path, mode: str) -> Iterator[tuple[str, list[str], list[str], Any]]:
    if mode == "proxychains4" and shutil.which("proxychains4") is None:
        pytest.skip("proxychains4 is not installed")
    proxy = _TunnelProxy("http" if mode == "http" else "socks5h") if mode != "direct" else None
    with _running(proxy) if proxy is not None else nullcontext():
        host, prefix, extra = "127.0.0.1", [], []
        if proxy is not None:
            host = "service.test"
            port = proxy.server_address[1]
            if mode == "proxychains4":
                config = tmp_path / "proxychains.conf"
                config.write_text(
                    "strict_chain\nproxy_dns\nquiet_mode\ntcp_read_time_out 3000\ntcp_connect_time_out 1000\n"
                    f"[ProxyList]\nsocks5 127.0.0.1 {port}\n"
                )
                prefix = [str(shutil.which("proxychains4")), "-q", "-f", str(config)]
            else:
                extra = ["--proxy", f"{mode}://127.0.0.1:{port}"]
        yield host, prefix, extra, proxy


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("case", load_holdout()["cases"], ids=lambda case: case["id"])
def test_scan_all_modules_reject_independent_holdout(tmp_path: Path, mode: str, case: dict[str, Any]) -> None:
    routes = {"*": (case["status"], case["body"].encode(), {"Content-Type": case["content_type"], "Server": "nginx"})}
    with response_peer(routes) as (port, requests), _transport_command(tmp_path, mode) as (host, prefix, extra, proxy):
        report = _run_cli(prefix + _scan_command(f"http://{host}:{port}", "all", extra))
        assert report["checks"] == 42
        assert report["identified"] == 0, json.dumps(report)
        assert requests
        if proxy is not None:
            assert proxy.requested_hosts
            assert all(address == (host, port) for address in proxy.requested_hosts)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("module", ("postgres", "redis", "mongodb", "kafka", "grafana", "elastic", "minio"))
def test_scan_32_checks_keep_same_identity_and_proxy_route(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, module: str
) -> None:
    # The origin represents 32 logical targets; its default five-connection
    # backlog is not a valid reference server for a 32-way burst.
    monkeypatch.setattr(socketserver.TCPServer, "request_queue_size", 256)
    with (
        _transport_command(tmp_path, mode) as (host, prefix, extra, proxy),
        _product_server(module, origin_host=host) as (port, requests),
    ):
        source = tmp_path / "targets.txt"
        # Distinct URL queries force the real batch scheduler. Confirmed aliases
        # may coalesce only after every input check has actually completed.
        source.write_text("".join(f"http://{host}:{port}/?scan_case={i}\n" for i in range(32)))
        report = _run_cli(prefix + _scan_command(str(source), module, extra))
        assert report["checks"] == 32, json.dumps(report)
        assert report["identified"] >= 1, json.dumps(report)
        assert all(row["status"] == "identified" for row in report["results"]), json.dumps(report)
        assert requests
        if proxy is not None:
            assert proxy.requested_hosts
            assert all(address == (host, port) for address in proxy.requested_hosts)


@pytest.mark.parametrize("module", ("clickhouse", "mongodb"))
def test_scan_native_sdk_ip_connections_cannot_bypass_explicit_proxy(tmp_path: Path, module: str) -> None:
    proxy = _TunnelProxy("http")
    with _running(proxy), _product_server(module) as (port, requests):
        report = _run_cli(
            _scan_command(f"127.0.0.1:{port}", module, ["--proxy", f"http://127.0.0.1:{proxy.server_address[1]}"])
        )
        assert report["identified"] == 1, json.dumps(report)
        assert requests
        assert proxy.requested_hosts, "SDK sent directly to the origin instead of using the configured proxy"
        assert all(address == ("127.0.0.1", port) for address in proxy.requested_hosts)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "module", ("grafana", "jenkins", "qdrant", "elastic", "minio", "gitlab", "postgres", "redis", "mongodb", "kafka")
)
def test_scan_all_does_not_invent_other_products(tmp_path: Path, mode: str, module: str) -> None:
    with (
        _transport_command(tmp_path, mode) as (host, prefix, extra, proxy),
        _product_server(module, origin_host=host) as (port, requests),
    ):
        target = f"http://{host}:{port}" if module in HTTP_PRODUCTS else f"{host}:{port}"
        report = _run_cli(prefix + _scan_command(target, "all", extra))
        found = {row["module"] for row in report["results"] if row["status"] == "identified"}
        allowed = {module, "docker-registry"} if module == "gitlab" else {module}
        assert module in found and found <= allowed, json.dumps(report)
        assert report["checks"] == 42
        assert requests
        if proxy is not None:
            assert all(address == (host, port) for address in proxy.requested_hosts)


@pytest.mark.parametrize("mode", ("direct", "proxychains4"))
@pytest.mark.parametrize("module", HTTP_PRODUCTS)
def test_scan_mount_prefix_and_gzip_keep_positive_identity(tmp_path: Path, mode: str, module: str) -> None:
    with (
        _transport_command(tmp_path, mode) as (host, prefix, extra, proxy),
        _product_server(module, origin_host=host, prefix="/edge/app", proxy_headers=True, compressed=True) as (
            port,
            requests,
        ),
    ):
        report = _run_cli(prefix + _scan_command(f"http://{host}:{port}/edge/app", module, extra))
        assert report["checks"] == report["identified"] == 1, json.dumps(report)
        assert requests
        if proxy is not None:
            assert all(address == (host, port) for address in proxy.requested_hosts)


_MALFORMED_NATIVE = {
    "postgres": b"R\x00\x00\x00\x08\x00\x00",
    "redis": b"$4096\r\nshort\r\n",
    "mongodb": b"\x40\x00\x00\x00\x01\x00\x00\x00",
    "clickhouse": b"\x02\x84\x04\x00",
    "kafka": b"\x00\x00\x00\x10\x00\x00\x00\x00",
    "oracle": b"\x00\x10\x00\x00\x02\x00\x00\x00",
    "grpc": b"\x00\x00\x06\x04\x00\x00",
    "zookeeper": b"\x00\x00\x00\x2c\x00",
    "keeper": b"\x00\x00\x00\x2c\x00",
}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("module", tuple(_MALFORMED_NATIVE))
def test_scan_truncated_native_frames_never_establish_identity(tmp_path: Path, module: str, mode: str) -> None:
    payload = _MALFORMED_NATIVE[module]
    with (
        response_peer({}, lambda *_: payload) as (port, requests),
        _transport_command(tmp_path, mode) as (host, prefix, extra, proxy),
    ):
        if module in {"oracle", "grpc"}:
            config = tmp_path / "native.json"
            config.write_text(
                json.dumps(
                    {module: {"protocol": "tcp", "service": "FREEPDB1"} if module == "oracle" else {"plaintext": True}}
                )
            )
            extra += ["--module-config", str(config)]
        report = _run_cli(prefix + _scan_command(f"{host}:{port}", module, extra))
        assert report["checks"] == 1 and report["identified"] == 0, json.dumps(report)
        assert requests
        if proxy is not None:
            assert proxy.requested_hosts
            assert all(address == (host, port) for address in proxy.requested_hosts)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "payload",
    (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n{",
        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=Grafana\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: nonsense\r\nConnection: close\r\n\r\nGrafana Jenkins Redis MongoDB",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nffffffffffffffff\r\nshort",
    ),
)
def test_scan_all_rejects_broken_http_and_proxy_challenges(tmp_path: Path, mode: str, payload: bytes) -> None:
    with (
        response_peer({}, lambda *_: payload) as (port, requests),
        _transport_command(tmp_path, mode) as (host, prefix, extra, proxy),
    ):
        report = _run_cli(prefix + _scan_command(f"http://{host}:{port}", "all", extra))
        assert report["checks"] == 42 and report["identified"] == 0, json.dumps(report)
        assert requests
        if proxy is not None:
            assert all(address == (host, port) for address in proxy.requested_hosts)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    ("fixture", "response_delay"),
    [
        *(pytest.param(fixture, 0.0, id=fixture) for fixture in PANEL_PRODUCTS),
        pytest.param("redis", 0.65, id="redis-delayed-info"),
    ],
)
def test_scan_management_ui_identity_is_preserved(
    tmp_path: Path, mode: str, fixture: str, response_delay: float
) -> None:
    module = "elastic" if fixture.startswith("elastic_") else fixture.split("_")[0]
    routes = {path: (r.status, r.body, dict(r.headers)) for path, r in _FIXTURES[fixture].items()}
    delays = {"/api/info": response_delay} if response_delay else None
    with (
        response_peer(routes, response_delays=delays) as (port, requests),
        _transport_command(tmp_path, mode) as (host, prefix, extra, proxy),
    ):
        # This checks identity, not a subsecond scheduling deadline. Keep the
        # normal short budget for negative/timeout tests and allow CI jitter
        # in this positive real-socket path, including a delayed healthy API.
        report = _run_cli(prefix + _scan_command(f"http://{host}:{port}", module, extra, timeout=2.0))
        assert report["identified"] == 1, json.dumps(report)
        assert report["results"][0]["product"] == PANEL_PRODUCTS[fixture], json.dumps(report)
        assert requests
        if fixture == "redis":
            assert any(request.startswith(b"GET /api/info ") for request in requests)
        if proxy is not None:
            assert all(address == (host, port) for address in proxy.requested_hosts)


@pytest.mark.parametrize("mode", MODES)
def test_scan_delayed_redis_ui_still_requires_valid_api_info(tmp_path: Path, mode: str) -> None:
    routes = {path: (r.status, r.body, dict(r.headers)) for path, r in _FIXTURES["redis"].items()}
    routes["/api/info"] = (404, b"{}", {"Content-Type": "application/json"})
    with (
        response_peer(routes, response_delays={"/api/info": 0.65}) as (port, requests),
        _transport_command(tmp_path, mode) as (host, prefix, extra, proxy),
    ):
        report = _run_cli(prefix + _scan_command(f"http://{host}:{port}", "redis", extra, timeout=2.0))
        assert report["checks"] == 1 and report["identified"] == 0, json.dumps(report)
        assert any(request.startswith(b"GET /api/info ") for request in requests)
        if proxy is not None:
            assert proxy.requested_hosts
            assert all(address == (host, port) for address in proxy.requested_hosts)


def _api_reference(module: str, method: str, path: str, headers: dict[bytes, bytes], body: bytes) -> bytes:
    from urllib.parse import urlsplit

    from tests.test_inventory_awx import _ping, _root
    from tests.test_inventory_fleetdm import _version
    from tests.test_inventory_graylog import _cluster
    from tests.test_inventory_splunk import _splunk

    route = urlsplit(path).path
    status, payload, response_headers = 404, {}, {"Content-Type": "application/json"}
    if module == "zabbix" and route == "/api_jsonrpc.php":
        request = json.loads(body)
        status = 200
        payload = {"jsonrpc": "2.0", "id": request["id"]}
        if request["method"] == "apiinfo.version":
            payload["result"] = "7.4.2"
        else:
            payload["error"] = {"code": -32602, "message": "Not authorized"}
    elif module == "awx":
        docs = {
            "/api/": {"description": "AWX REST API", "available_versions": {"v2": "/api/v2/"}},
            "/api/v2/": _root(),
            "/api/v2/ping/": _ping(),
        }
        if route in docs:
            status, payload = 200, docs[route]
    elif module == "fleetdm" and route == "/api/v1/fleet/version":
        status, payload = 200, _version()
    elif module == "graylog" and route == "/api/cluster":
        status, payload = 200, _cluster()
    elif module == "splunk" and route == "/services/server/info":
        status, payload = 200, _splunk()
    elif module == "netbox":
        if route == "/api/":
            status, payload = 200, {"dcim": "/api/dcim/", "ipam": "/api/ipam/", "status": "/api/status/"}
            response_headers["API-Version"] = "4.5"
        elif route == "/api/status/":
            status, payload = 200, {"netbox-version": "4.5.3"}
    elif module == "veeam" and route == "/api/v1/serverInfo":
        status, payload = (
            200,
            {"vbrId": "b2838e12-c368-4023-8801-a61629788def", "platform": "Windows", "buildVersion": "13.1.2.57"},
        )
    elif module == "ksc" and route == "/api/v1.0/HostGroup.GetStaticInfo":
        status, payload = (
            200,
            {
                "PxgRetVal": {
                    "KLADMSRV_SERVER_VERSION_ID": 17,
                    "KLADMSRV_PRODUCT_NAME": "Kaspersky Security Center Linux",
                    "KLADMSRV_PRODUCT_FULL_VERSION": "17.0.0.3992",
                }
            },
        )
    elif module == "wazuh":
        if route == "/":
            status, payload = 200, {"title": "Wazuh API", "api_version": "4.14.2"}
        elif route == "/manager/info":
            status, payload = 200, {"data": {"affected_items": [{"version": "4.14.2"}]}}
    raw = json.dumps(payload).encode()
    if module == "vmware" and route == "/sdk":
        status = 200
        response_headers["Content-Type"] = "text/xml"
        about = "<name>VMware vCenter Server</name><fullName>VMware vCenter Server 8.0.3 build-24022515</fullName><vendor>VMware, Inc.</vendor><version>8.0.3</version><build>24022515</build><apiType>VirtualCenter</apiType><apiVersion>8.0.3.0</apiVersion><productLineId>vpx</productLineId>"
        raw = f'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><RetrieveServiceContentResponse xmlns="urn:vim25"><returnval><about>{about}</about></returnval></RetrieveServiceContentResponse></s:Body></s:Envelope>'.encode()
    head = f"HTTP/1.1 {status} Reference\r\nContent-Length: {len(raw)}\r\nConnection: close\r\n"
    head += "".join(f"{key}: {value}\r\n" for key, value in response_headers.items())
    return head.encode() + b"\r\n" + raw


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "module", ("zabbix", "veeam", "ksc", "awx", "splunk", "graylog", "netbox", "fleetdm", "vmware", "wazuh")
)
def test_scan_additional_api_wire_identities(tmp_path: Path, mode: str, module: str) -> None:
    with (
        response_peer({}, lambda *args: _api_reference(module, *args)) as (port, requests),
        _transport_command(tmp_path, mode) as (host, prefix, extra, proxy),
    ):
        report = _run_cli(prefix + _scan_command(f"http://{host}:{port}", module, extra))
        assert report["checks"] == report["identified"] == 1, json.dumps(report)
        assert requests
        assert not any(b"\r\nauthorization:" in request.lower() for request in requests)
        assert not any(b"user.login" in request or b"Authenticate" in request for request in requests)
        if proxy is not None:
            assert proxy.requested_hosts
            assert all(address == (host, port) for address in proxy.requested_hosts)
