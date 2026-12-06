"""HTTP contract tests for the read-only Wazuh surfaces."""

from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from redposture_core.cli_modules.wazuh import configure_wazuh_parser
from redposture_core.wazuh_live import run_wazuh


class _WazuhServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, handler):
        super().__init__(("127.0.0.1", 0), handler)
        self.requests = []


def _serve(handler):
    server = _WazuhServer(handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _response(handler, status, value, content_type="application/json"):
    body = value if isinstance(value, bytes) else json.dumps(value).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", content_type)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _args(target, surface, *extra):
    import argparse

    parser = argparse.ArgumentParser()
    configure_wazuh_parser(parser)
    return parser.parse_args(["--targets", target, "--surface", surface, *extra])


def _run(server, surface, *extra, capsys):
    args = _args(f"http://127.0.0.1:{server.server_port}", surface, "--format", "json", *extra)
    assert run_wazuh(args, None) == 0
    stdout = capsys.readouterr().out
    return json.loads(stdout)


@pytest.mark.parametrize("wrapped_root", [False, True])
def test_manager_requires_verified_principal_and_preserves_authenticated_session(capsys, wrapped_root):
    expected_basic = "Basic " + base64.b64encode(b"analyst:pw1").decode()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            self.server.requests.append((self.command, self.path, self.headers.get("Authorization")))
            assert self.path == "/security/user/authenticate?raw=false"
            assert self.headers.get("Authorization") == expected_basic
            _response(self, 200, {"data": {"token": "session-token"}})

        def do_GET(self):
            self.server.requests.append((self.command, self.path, self.headers.get("Authorization")))
            assert self.headers.get("Authorization") == "Bearer session-token"
            if self.path == "/security/users/me":
                value: dict[str, object] = {
                    "data": {"affected_items": [{"username": "analyst", "allow_run_as": False}]}
                }
            elif self.path == "/":
                value = (
                    {"data": {"title": "Wazuh API REST", "api_version": "4.14.11"}, "error": 0}
                    if wrapped_root
                    else {"title": "Wazuh API", "api_version": "4.14.0"}
                )
            elif self.path == "/manager/info":
                value = {"data": {"affected_items": [{"version": "4.14.0", "type": "master", "name": "wazuh-manager"}]}}
            elif self.path.startswith("/agents?"):
                value = {
                    "data": {
                        "affected_items": [
                            {
                                "id": "001",
                                "name": "endpoint-a",
                                "status": "active",
                                "ip": "192.0.2.10",
                                "version": "4.14.0",
                                "os": {"name": "Linux", "version": "6.8"},
                            }
                        ],
                        "total_affected_items": 1,
                    }
                }
            else:
                _response(self, 404, {"error": "not found"})
                return
            _response(self, 200, value)

    server, thread = _serve(Handler)
    try:
        report = _run(server, "manager", "--username", "analyst", "--password", "pw1", capsys=capsys)
        row = report["targets"][0]
        assert row["status"] == "identified"
        assert row["product"] == "wazuh.manager"
        assert row["auth"]["principal"] == "analyst"
        assert row["credential_attempts"][0]["password"] == "pw1"
        assert "session-token" not in json.dumps(row)
        assert row["auth"]["status"] == "accepted"
        assert [r[1] for r in server.requests] == [
            "/security/user/authenticate?raw=false",
            "/",
            "/manager/info",
            "/security/users/me",
            "/agents?limit=1&select=id",
        ]
        assert {r[2] for r in server.requests[1:]} == {"Bearer session-token"}
        assert all(r[0] in {"GET", "POST"} for r in server.requests)
        assert row["inventory"]["agent_catalog_access"] == "allowed"
        assert row["inventory"]["visible_agent_count"] == 1
        assert "endpoint-a" not in json.dumps(row)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_generic_opensearch_principal_is_not_mislabeled_as_wazuh(capsys):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            self.server.requests.append((self.path, self.headers.get("Authorization")))
            if self.path == "/_plugins/_security/authinfo":
                if self.headers.get("Authorization"):
                    _response(self, 200, {"user_name": "admin", "roles": ["inventory-reader"]})
                else:
                    _response(self, 401, {})
            elif self.path == "/":
                _response(
                    self,
                    200,
                    {
                        "name": "node-1",
                        "cluster_name": "opensearch-cluster",
                        "version": {"number": "2.19.0", "distribution": "opensearch"},
                        "tagline": "The OpenSearch Project: https://opensearch.org/",
                    },
                )
            else:
                _response(self, 401, {"message": "unauthorized"})

    server, thread = _serve(Handler)
    try:
        report = _run(server, "indexer", "--username", "admin", "--password", "secret", capsys=capsys)
        row = report["targets"][0]
        assert row["status"] == "identified"
        assert row["product"] == "opensearch"
        assert row["identity_basis"] == "user_selected_component"
        assert row["wazuh_distribution_confirmed"] is False
        assert row["auth"]["status"] == "accepted"  # principal checked independently of product identity
        assert row["opensearch_version"] == "2.19.0"
        assert row["inventory"]["cluster_health_access"] == "denied"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_indexer_principal_mismatch_does_not_confirm_supplied_credentials(capsys):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            self.server.requests.append((self.path, self.headers.get("Authorization")))
            if self.path == "/_plugins/_security/authinfo":
                _response(self, 200, {"user_name": "another-user", "roles": ["readall"]})
            elif self.path == "/":
                _response(
                    self,
                    200,
                    {
                        "name": "node-1",
                        "version": {"number": "2.19.0", "distribution": "opensearch"},
                        "tagline": "The OpenSearch Project",
                    },
                )
            else:
                _response(self, 404, {})

    server, thread = _serve(Handler)
    try:
        report = _run(server, "indexer", "--username", "expected-user", "--password", "secret", capsys=capsys)
        row = report["targets"][0]
        assert row["product"] == "opensearch"
        assert row["wazuh_distribution_confirmed"] is False
        assert row["auth"]["status"] == "unknown"
        assert row["credential_attempts"][0]["status"] == "unknown"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_manager_rejected_credentials_stay_rejected_in_report(capsys):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            self.server.requests.append((self.command, self.path))
            _response(self, 401, {"error": "bad credentials"})

        def do_GET(self):
            self.server.requests.append((self.command, self.path))
            if self.path == "/security/users/me":
                _response(self, 401, {"error": "authentication required"})
            elif self.path == "/":
                _response(self, 200, {"title": "Wazuh API"})
            elif self.path == "/manager/info":
                _response(self, 200, {"data": {"affected_items": [{"version": "4.14.0"}]}})
            else:
                _response(self, 404, {})

    server, thread = _serve(Handler)
    try:
        report = _run(server, "manager", "--username", "user", "--password", "wrong", capsys=capsys)
        row = report["targets"][0]
        assert row["credential_attempts"][0]["status"] == "rejected"
        assert row["status"] == "identified"
        assert row["auth"]["status"] == "rejected"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_manager_auth_challenge_without_wazuh_evidence_is_unverified(capsys):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            self.server.requests.append((self.command, self.path))
            _response(self, 401, {"error": "unauthorized"})

        def do_GET(self):
            self.server.requests.append((self.command, self.path))
            _response(self, 401, {"error": "unauthorized"})

    server, thread = _serve(Handler)
    try:
        report = _run(server, "manager", "--username", "analyst", "--password", "wrong", capsys=capsys)
        row = report["targets"][0]
        assert row["status"] == "unverified"
        assert "product" not in row
        assert row["credential_attempts"][0]["status"] == "unknown"
        assert row["auth"]["status"] == "unknown"
        assert [path for _method, path in server.requests] == ["/security/user/authenticate?raw=false", "/"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_foreign_authenticated_principal_does_not_confirm_supplied_pair(capsys):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            self.server.requests.append((self.command, self.path))
            _response(self, 200, {"data": {"token": "foreign-token"}})

        def do_GET(self):
            self.server.requests.append((self.path, self.headers.get("Authorization")))
            if self.path == "/security/users/me":
                value: dict[str, object] = {"data": {"affected_items": [{"username": "service-account"}]}}
            elif self.path == "/":
                value = {"title": "Wazuh API"}
            elif self.path == "/manager/info":
                value = {"data": {"affected_items": [{"version": "4.14.0"}]}}
            else:
                _response(self, 404, {})
                return
            _response(self, 200, value)

    server, thread = _serve(Handler)
    try:
        report = _run(server, "manager", "--username", "analyst", "--password", "provided-pair", capsys=capsys)
        row = report["targets"][0]
        assert row["status"] == "identified"
        assert "principal" not in row["auth"]
        assert not any(path.startswith("/agents") for path, _ in server.requests)
        assert row["auth"]["status"] == "unknown"
        assert row["credential_attempts"][0]["status"] == "unknown"
        assert all(auth == "Bearer foreign-token" for _path, auth in server.requests if _path != "POST")
    finally:
        server.shutdown()
        server.server_close()


def test_dashboard_identity_requires_wazuh_marker(capsys):
    class Handler(BaseHTTPRequestHandler):
        body = {
            "status": {"overall": {"state": "green"}, "version": {"number": "2.19.0", "distribution": "opensearch"}}
        }

        def log_message(self, *_args):
            pass

        def do_GET(self):
            assert self.path == "/api/status"
            self.server.requests.append(self.command)
            _response(self, 200, self.body)

    server, thread = _serve(Handler)
    try:
        report = _run(server, "dashboard", capsys=capsys)
        row = report["targets"][0]
        assert row["status"] == "unverified"
        assert "product" not in row
        assert server.requests == ["GET"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_no_color_saved_json_has_no_escape_sequences(tmp_path, capsys):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            self.server.requests.append((self.command, self.path))
            _response(self, 401, {"error": "denied"})

    server, thread = _serve(Handler)
    try:
        output = tmp_path / "report.json"
        args = _args(
            f"http://127.0.0.1:{server.server_port}",
            "dashboard",
            "--output",
            str(output),
            "--no-color",
            "--format",
            "json",
        )
        assert run_wazuh(args, None) == 0
        stdout = capsys.readouterr().out
        saved = output.read_text()
        assert stdout == ""
        assert "\x1b[" not in saved
        assert json.loads(saved)["module"] == "wazuh"
        assert output.stat().st_mode & 0o777 == 0o600
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_saved_txt_and_json_never_include_ansi_codes(tmp_path, capsys):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            _response(self, 401, {"error": "denied"})

    server, thread = _serve(Handler)
    try:
        for fmt in ("txt", "json"):
            output = tmp_path / f"report.{fmt}"
            args = _args(
                f"http://127.0.0.1:{server.server_port}", "dashboard", "--output", str(output), "--format", fmt
            )
            assert run_wazuh(args, None) == 0
            assert "\x1b[" not in output.read_text()
        capsys.readouterr()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_unknown_credential_result_keeps_full_pair_and_unknown_state(capsys, monkeypatch):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            _response(self, 401, {"error": "bad credentials"})

        def do_GET(self):
            if self.path == "/security/users/me":
                _response(self, 401, {"error": "authentication required"})
            else:
                _response(self, 404, {})

    server, thread = _serve(Handler)
    try:
        monkeypatch.setenv("FORCE_COLOR", "1")
        args = _args(
            f"http://127.0.0.1:{server.server_port}", "manager", "--username", "user", "--password", "example-password"
        )
        assert run_wazuh(args, None) == 0
        rendered = capsys.readouterr().out
        assert "user:example-password" in rendered
        assert "(unverified:identity not verified)" in rendered
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_accepted_credential_rendering_uses_green_marker(monkeypatch):
    from redposture_core.wazuh_live import _render

    monkeypatch.setenv("FORCE_COLOR", "1")
    report = {
        "module": "wazuh",
        "targets": [
            {
                "target": "manager.local",
                "host": "manager.local",
                "port": 55000,
                "surface": "manager",
                "status": "identified",
                "product": "wazuh.manager",
                "credential_attempts": [
                    {"username": "user", "status": "accepted"},
                ],
            }
        ],
    }
    rendered = _render(report, "txt", color=True)
    assert "\x1b[1;92m[+]\x1b[0m \x1b[1;38;5;196muser\x1b[0m" in rendered
    assert "(auth:" not in rendered
