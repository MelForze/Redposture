"""Run optional Nomad applicability reads through the actual scoped transport."""

from __future__ import annotations

import json
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.console import Console
from redposture_core.modules.nomad import stage
from redposture_core.stage_runtime import AuditCommandRunner


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize(
    "server_mode,acl,is_leader", [(True, False, True), (False, False, False), (True, True, True), (True, False, False)]
)
def test_nomad_optional_cve_read_uses_same_server_scope_without_active_probe(
    enabled: bool, server_mode: bool, acl: bool, is_leader: bool
) -> None:
    calls: list[tuple[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args: Any) -> None:
            pass

        def do_GET(self) -> None:
            calls.append((self.command, self.path))
            path = urlsplit(self.path).path
            body: dict[str, Any] | str | list[Any]
            if path == "/nomad/v1/agent/self":
                status, body = (
                    200,
                    {
                        "config": {"Version": "1.9.6", "Server": {"Enabled": server_mode}, "ACL": {"Enabled": acl}},
                        "stats": {
                            "nomad": {"server": str(server_mode).lower(), "leader": str(is_leader).lower()},
                            "raft": {"state": "Leader" if is_leader else "Follower"},
                        },
                    },
                )
            elif path == "/nomad/v1/status/leader":
                status, body = 200, "127.0.0.1:4647"
            elif path in {"/nomad/v1/jobs", "/nomad/v1/nodes"}:
                status, body = 200, []
            else:
                status, body = 404, {}
            raw = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        options = ["nomad", "-t", f"http://localhost:{httpd.server_port}/nomad", "--timeout", "1", "-r", "0"]
        if enabled:
            options.append("--enum-cve")
        args = parse_args(options)
        assert stage.policy.validate_args(args, Console(no_color=True)) is None
        # Existing execution detection is an independently active operation;
        # isolate this read-only CVE lifecycle and never invoke that probe.
        spec = replace(stage.build_nomad_spec(args), rce_probe=None)
        runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _line: None)
        try:
            result = runner.run_plan(stage.build_nomad_plan(args))
        finally:
            runner._close_all_lifecycle_states()
        assert result.detected_count == 1
        (record,) = result.records
        fact = record.get("cve_condition_observations", {}).get("nomad.acl_policy_lookup_in_use")
        if enabled and server_mode and not acl and is_leader:
            assert fact["value"] is False
            assert fact["host"] == "localhost" and fact["port"] == httpd.server_port
        else:
            assert fact is None
        assert calls.count(("GET", "/nomad/v1/agent/self")) == (2 if enabled else 1)
        assert all(method == "GET" and path.startswith("/nomad/v1/") for method, path in calls)
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3)
        assert not thread.is_alive()
