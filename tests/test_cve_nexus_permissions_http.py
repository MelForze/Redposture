"""Exercise the Nexus collector chain against a real read-only HTTP peer."""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.modules.registry.actions import RegistryLifecycleState
from redposture_core.modules.registry.stage import build_registry_spec
from redposture_core.targeting import ScanTargetSpec
from tests.test_cve_readonly_nexus_permissions import _vendor_spec


@pytest.mark.parametrize("allowed", [True, False])
def test_selected_nexus_permission_queries_keep_identity_prefix_and_do_not_invoke_target_routes(allowed: bool) -> None:
    calls: list[tuple[str, str, dict[str, str] | None]] = []
    prefix = "/nexus"
    auth = "Basic " + base64.b64encode(b"qa-user:").decode()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args: Any) -> None:
            pass

        def reply(self, status: int, value: Any) -> None:
            raw = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            calls.append((self.command, self.path, None))
            if self.headers.get("Authorization") != auth:
                self.reply(401, {})
            elif self.path == prefix + "/service/rest/swagger.json":
                self.reply(200, _vendor_spec())
            elif self.path in {
                prefix + "/service/rest/v1/security/realms/active",
                prefix + "/service/rest/v1/repositories",
            }:
                self.reply(200, [])
            else:
                self.reply(404, {})

        def do_POST(self) -> None:
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            query = json.loads(raw)
            calls.append((self.command, self.path, query))
            if self.headers.get("Authorization") != auth:
                self.reply(401, {})
            elif self.path == prefix + "/service/rest/internal/ui/security/access-check":
                permission = (
                    "nexus:licensing:create,read"
                    if query["endpoint"] == "/service/rest/v1/system/license"
                    else "nexus:script:*:run"
                )
                self.reply(200, {"hasAccess": allowed, "requiredPermission": permission})
            else:
                self.reply(405, {})

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    state = RegistryLifecycleState(
        http=HttpSessionPool(timeout=1), scheme="http", host="localhost", port=httpd.server_port, base_path=prefix
    )
    try:
        args = parse_args(
            ["nexus", "-t", f"http://localhost:{httpd.server_port}{prefix}", "--enum-cve", "--timeout", "1"]
        )
        ctx = SimpleNamespace(
            args=args,
            host="localhost",
            port=httpd.server_port,
            target=ScanTargetSpec(host="localhost", explicit_port=httpd.server_port, scheme="http", path=prefix),
            credential=SimpleNamespace(username="qa-user", password="", token=None),
            lifecycle_state=state,
        )
        record = AuditRecord.from_mapping(
            {
                "host": ctx.host,
                "port": ctx.port,
                "is_nexus": True,
                "is_registry": True,
                "_cve_credentials_verified": True,
            },
            module="nexus",
        )
        collector = build_registry_spec(args, product="nexus").cve_collect
        assert collector is not None
        result = collector(ctx, record)
        observations = result["cve_condition_observations"]
        for key in ("nexus.nx_licensing_create_permission", "nexus.script_run_permission"):
            assert observations[key]["value"] is allowed
            assert observations[key]["host"] == "localhost" and observations[key]["port"] == httpd.server_port
        posts = [(path, query) for method, path, query in calls if method == "POST"]
        assert len(posts) == 2
        assert all(path == prefix + "/service/rest/internal/ui/security/access-check" for path, _query in posts)
        assert all(set(query) == {"endpoint", "method"} and query["method"] == "POST" for _path, query in posts)
        assert all(path.startswith(prefix + "/service/rest/") for _method, path, _query in calls)
        assert "qa-user" not in json.dumps(result)
    finally:
        state.close()
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=3)
        assert not thread.is_alive()
