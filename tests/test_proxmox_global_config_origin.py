"""Owned loopback transport models for the actual direct host audit helper.

No native PVE credential acceptance is implied; old reads are fixture responses,
new config HTTP streaming, redirects and owned/reused pool lifetime are actual.
"""

from __future__ import annotations

import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.proxmox import actions

AUTH = {"Authorization": "PVEAPIToken=reader@pve!own=fixture-secret"}
VALUE = "qa-full-stream-" + "Ab7q" * 80_000 + "-tail"


@pytest.mark.parametrize("reuse_pool", [False, True])
@pytest.mark.parametrize("redirect", [False, True])
def test_direct_host_uses_full_exact_origin_stream_and_closes_only_owned_pool(monkeypatch, reuse_pool, redirect):
    calls = []
    trap_calls = []
    pools = []
    raw_calls = []

    class Trap(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            trap_calls.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    trap = HTTPServer(("127.0.0.1", 0), Trap)
    trap_thread = threading.Thread(target=trap.serve_forever, daemon=True)
    trap_thread.start()

    class Source(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            calls.append((self.path, self.headers.get("Authorization")))
            assert self.headers.get("Authorization") == AUTH["Authorization"]
            if self.path == "/api2/json/storage" and redirect:
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{trap.server_port}/must-not-follow")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/api2/json/storage":
                data = [{"storage": "own", "type": "pbs", "password": VALUE}]
            elif self.path == "/api2/json/access/domains":
                data = []
            else:
                raise AssertionError("unapproved new API route " + self.path)
            body = json.dumps({"data": data}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            for offset in range(0, len(body), 16_384):
                self.wfile.write(body[offset : offset + 16_384])
                self.wfile.flush()

    server = HTTPServer(("127.0.0.1", 0), Source)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    def raw(_host, _port, path, *_args, **kwargs):
        assert path != "/storage" and not path.startswith("/access/domains")
        assert kwargs.get("auth_headers") == AUTH
        raw_calls.append(path)
        data = {"username": "reader@pve"} if path == "/access" else []
        return 200, json.dumps({"data": data}).encode(), {"Server": "pve-api-daemon"}, None

    def create_pool(**kwargs):
        assert kwargs == {"timeout": 1, "insecure": True, "proxy": None}
        pool = HttpSessionPool(**kwargs)
        pools.append(pool)
        return pool

    monkeypatch.setattr(actions, "_proxmox_request", raw)
    monkeypatch.setattr(actions, "HttpSessionPool", create_pool)
    monkeypatch.setattr(actions._THREAD_LOCAL_HTTP, "pool", None, raising=False)
    injected = HttpSessionPool(timeout=1, insecure=True) if reuse_pool else None
    try:
        result = actions._audit_proxmox_host(
            "original.invalid",
            8006,
            1,
            0,
            "",
            False,
            True,
            None,
            discover_creds=True,
            _discover_time=30,
            _resolved_auth=(dict(AUTH), "pveapitoken", "reader@pve", None, []),
            _transport_pool=injected,
            _origin_state=SimpleNamespace(scheme="http", host="127.0.0.1", port=server.server_port),
        )
        assert raw_calls and "/nodes" in raw_calls
        assert [path for path, _actor in calls] == ["/api2/json/storage", "/api2/json/access/domains"]
        assert all(actor == AUTH["Authorization"] for _path, actor in calls)
        assert not trap_calls
        source = next(row for row in result["discover_sources"] if row["id"] == "proxmox.global_storage_config")
        assert source["requested"] == 1 and source["read"] == int(not redirect)
        assert source["complete"] is (not redirect)
        if redirect:
            assert result["partial"] and not result["findings"]
        else:
            assert not result["partial"]
            found = next(row for row in result["findings"] if isinstance(row["sample"], DiskBackedText))
            assert found["sample"].digest == hashlib.sha256(VALUE.encode()).hexdigest()
            assert found["endpoint"] == "/storage" and found["path"] == "$[0].password"
        if injected is not None:
            assert not pools and injected._closed is False
        else:
            assert len(pools) == 1 and pools[0]._closed is True
    finally:
        if injected is not None:
            injected.close()
        for pool in pools:
            pool.close()
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)
        trap.shutdown()
        trap.server_close()
        trap_thread.join(timeout=2)
        assert not server_thread.is_alive() and not trap_thread.is_alive()
