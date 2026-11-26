"""Real CLI lifecycle consumes exactly one requested body and preserves pair verdicts."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[1]


@contextmanager
def backend(secret="one-response-only-password"):
    calls = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            self.respond()

        def do_PUT(self):
            self.respond()

        def do_DELETE(self):
            self.respond()

        def do_POST(self):
            self.respond()

        def respond(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            path = urlsplit(self.path).path
            calls.append((self.command, self.path, self.headers.get("Authorization"), body))
            status = 200
            value: Any
            if path == "/":
                value = {
                    "name": "qa-node",
                    "cluster_name": "qa",
                    "version": {"number": "8.15.0", "build_flavor": "default"},
                    "tagline": "You Know, for Search",
                }
            elif path == "/_security/_authenticate":
                status = 401
                value = {
                    "error": {"type": "security_exception", "reason": "unable to authenticate user [wrong]"},
                    "status": 401,
                }
            elif path == "/only":
                value = {"password": secret}
            elif path.startswith("/_resolve/index/"):
                value = {"indices": [], "aliases": [], "data_streams": []}
            elif path.startswith("/_search"):
                value = {"hits": {"hits": []}}
            elif path == "/_cluster/health":
                value = {"cluster_name": "qa", "status": "green"}
            elif path.startswith("/_nodes"):
                value = {"nodes": {}}
            elif path == "/_security/user":
                value = {}
            elif path.startswith("/redposture-access-probe-"):
                if "/_doc/" in path:
                    value = {"result": "created" if self.command == "PUT" else "deleted"}
                else:
                    value = {"acknowledged": True}
            else:
                status = 404
                value = {"error": {"type": "resource_not_found_exception"}, "status": 404}
            raw = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Elastic-Product", "Elasticsearch")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *_args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield server.server_address[1], calls
    finally:
        server.shutdown()
        server.server_close()
        worker.join(2)


@pytest.mark.parametrize("output", ["json", "txt"])
@pytest.mark.parametrize("credentials", [False, True])
def test_real_cli_manual_dump_discover_uses_single_response_and_never_accepts_rejected_pair(
    tmp_path, output, credentials
):
    path = tmp_path / ("out." + output)
    with backend() as (port, calls):
        command = [
            sys.executable,
            str(ROOT / "redposture.py"),
            "elastic",
            "-t",
            f"http://127.0.0.1:{port}",
            "--endpoint",
            "/only?method=DELETE",
            "--dump",
            "--discover",
            "--no-color",
            "-f",
            output,
            "-o",
            str(path),
        ]
        if credentials:
            command += ["-u", "wrong", "-p", "wrong"]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, (result.stdout, result.stderr)
    saved = path.read_text()
    assert "\x1b" not in saved + result.stdout
    requests = [call for call in calls if urlsplit(call[1]).path == "/only"]
    assert len(requests) == 1 and requests[0][0] == "GET"
    assert not any(m in {"PUT", "DELETE"} for m, _p, _a, _b in calls)
    assert not any("/_settings" in p or "/_mapping" in p or "/_search" in p for _m, p, _a, _b in calls)
    if output == "json":
        records = json.loads(saved)
        record = records[0] if isinstance(records, list) else records
        assert record["endpoint_response"]["body"] == '{"password": "one-response-only-password"}'
        assert len(record["discover_findings"]) == 1
        assert record["endpoint_response"]["auth_context"] == ("provided_rejected" if credentials else "anonymous")
        if credentials:
            assert record["auth_valid"] is False
            assert record["effective_username"] is None
            assert not any(item.get("ok") is True for item in record["attempted_credentials"])
    else:
        assert "Response=" in saved and saved.index("API Response") < saved.index("Value=") < saved.index(
            "Discover Complete (status:"
        )
        assert "one-response-only-password" in saved
        if credentials:
            assert "[+] wrong:wrong" not in saved


def test_real_cli_anonymous_show_capabilities_is_explicit_and_owned(tmp_path):
    path = tmp_path / "caps.json"
    with backend() as (port, calls):
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "redposture.py"),
                "elastic",
                "-t",
                f"http://127.0.0.1:{port}",
                "--show-capabilities",
                "-f",
                "json",
                "-o",
                str(path),
                "--no-color",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
    assert result.returncode == 0, (result.stdout, result.stderr)
    value = json.loads(path.read_text())
    record = value[0] if isinstance(value, list) else value
    caps = record["request_capabilities"]
    assert caps["auth_context"] == "anonymous" and caps["backend_identity_verified"] is False
    assert caps["resources"]["indices"] == {"access": "allowed", "count": 0}
    assert caps["write"] == "allowed" and caps["delete"] == "allowed" and caps["cleanup"] == "complete"
    mutations = [(m, p) for m, p, _a, _b in calls if m in {"PUT", "DELETE"}]
    assert len(mutations) == 4 and all(p.startswith("/redposture-access-probe-") for _m, p in mutations)
    assert record.get("auth_valid") is not True and record.get("effective_username") is None


@pytest.mark.parametrize("output", ["json", "txt"])
def test_large_manual_secret_is_emitted_once_before_final_footer_with_full_value(tmp_path, output):
    secret = "A9b!long-secret-value-C7d!xyZ8" * 20_000
    path = tmp_path / ("large." + output)
    with backend(secret) as (port, calls):
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "redposture.py"),
                "elastic",
                "-t",
                f"http://127.0.0.1:{port}",
                "--endpoint",
                "/only",
                "--dump",
                "--discover",
                "--no-color",
                "-f",
                output,
                "-o",
                str(path),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
    assert result.returncode == 0, (result.stdout, result.stderr)
    saved = path.read_text()
    assert "\x1b" not in saved
    assert len([call for call in calls if call[1] == "/only"]) == 1
    if output == "json":
        value = json.loads(saved)
        record = value[0] if isinstance(value, list) else value
        assert len(record["discover_findings"]) == 1 and record["discover_findings"][0]["value"] == secret
        assert json.loads(record["endpoint_response"]["body"]) == {"password": secret}
    else:
        assert saved.count(" Value=") == 1
        finding = next(line for line in saved.splitlines() if " Value=" in line)
        decoder = json.JSONDecoder()
        actual, _end = decoder.raw_decode(finding.split(" Value=", 1)[1])
        assert actual == secret
        assert saved.index("Response=") < saved.index(" Value=") < saved.index("Discover Complete")
