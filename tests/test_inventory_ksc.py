"""KSC credentials and read-only configuration discovery contracts."""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import ssl
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.cli import main
from redposture_core.clients.http_api import HttpResponse
from redposture_core.inventory_adapters import ksc
from redposture_core.inventory_credentials import _DEFAULT_PAIRS

INFO = {
    "PxgRetVal": {
        "KLADMSRV_PRODUCT_NAME": "Kaspersky Security Center Linux",
        "KLADMSRV_PRODUCT_FULL_VERSION": "17.0.0.3992",
        "KLADMSRV_SERVER_VERSION_ID": 100,
    }
}


def response(status: int, document: Any) -> HttpResponse:
    return HttpResponse(status=status, headers={}, body=json.dumps(document).encode())


class LoginPool:
    def __init__(self, replies: list[HttpResponse]) -> None:
        self.replies = iter(replies)
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append((method, url, kwargs))
        return next(self.replies)


@pytest.mark.parametrize("account_type,domain", [("internal", None), ("windows", "ТЕСТ")])
def test_login_requires_session_validity_and_releases_owned_session(account_type: str, domain: str | None) -> None:
    pool = LoginPool(
        [
            response(200, {"PxgRetVal": "owned-session"}),
            response(401, {}),
            response(200, INFO),
            response(403, {}),
            response(200, {}),
            response(200, {}),
        ]
    )
    row = ksc.inspect(
        "https://ksc.invalid/prefix",
        pool,
        token=None,
        username="админ",
        password="p:🔑",
        account_type=account_type,
        domain=domain,
    )
    assert row["status"] == "identified"
    assert row["auth"] == {"status": "accepted", "session_cleanup": "requested"}
    assert row["auth_required"] is True
    assert [call[1].rsplit("/", 1)[-1] for call in pool.calls] == [
        "Session.StartSession",
        "HostGroup.GetStaticInfo",
        "HostGroup.GetStaticInfo",
        "Session.Ping",
        "Session.Ping",
        "Session.EndSession",
    ]
    authorization = pool.calls[0][2]["headers"]["Authorization"]
    assert base64.b64encode("админ".encode()).decode() in authorization
    assert base64.b64encode("p:🔑".encode()).decode() in authorization
    assert f'internal="{int(account_type == "internal")}"' in authorization
    if domain is None:
        assert "domain=" not in authorization
    else:
        assert base64.b64encode(domain.encode()).decode() in authorization
    assert all("Authorization" not in call[2]["headers"] for call in pool.calls[1:])
    assert "owned-session" not in repr(row)


@pytest.mark.parametrize("ping_status,ping_body", [(403, {}), (200, {"PxgError": {"code": 5}})])
def test_session_failure_keeps_pair_unknown_and_still_cleans_up(ping_status: int, ping_body: Any) -> None:
    pool = LoginPool(
        [
            response(200, {"PxgRetVal": "owned"}),
            response(401, {}),
            response(200, INFO),
            response(403, {}),
            response(ping_status, ping_body),
            response(200, {}),
        ]
    )
    row = ksc.inspect("https://ksc.invalid", pool, token=None, username="u", password="p")
    assert row["auth"] == {"status": "unknown", "session_cleanup": "requested"}
    assert pool.calls[-1][1].endswith("Session.EndSession")


def test_public_ping_cannot_verify_any_password() -> None:
    pool = LoginPool(
        [
            response(200, {"PxgRetVal": "owned"}),
            response(200, INFO),
            response(200, INFO),
            response(200, {}),
            response(200, {}),
            response(200, {}),
        ]
    )
    row = ksc.inspect("https://ksc.invalid", pool, token=None, username="u", password="p")
    assert row["auth"]["status"] == "unknown"
    assert row["auth_required"] is None


@pytest.mark.parametrize("body", [b'{"message":"denied"}', b'{"error":"MFA required"}', b'{"PxgRetVal":null}', b""])
def test_unexpected_void_cleanup_response_remains_unconfirmed(body: bytes) -> None:
    pool = LoginPool(
        [
            response(200, {"PxgRetVal": "owned"}),
            response(401, {}),
            response(200, INFO),
            response(403, {}),
            response(200, {}),
            HttpResponse(status=200, headers={}, body=body),
        ]
    )
    row = ksc.inspect("https://ksc.invalid", pool, token=None, username="u", password="p")
    assert row["auth"] == {"status": "accepted", "session_cleanup": "unconfirmed"}


@pytest.mark.parametrize("status", [401, 403, 429, 503])
def test_login_denial_never_identifies_generic_service(status: int) -> None:
    pool = LoginPool([response(status, {}), response(401, {})])
    row = ksc.inspect("https://ksc.invalid", pool, token=None, username="u", password="p")
    assert row["status"] == "unverified"
    assert row["auth"]["status"] == "unknown"


@pytest.mark.parametrize("status,state", [(401, "rejected"), (403, "unknown"), (429, "unknown"), (503, "unknown")])
def test_known_product_distinguishes_invalid_pair_and_unavailable_verification(status: int, state: str) -> None:
    pool = LoginPool([response(status, {}), response(200, INFO)])
    row = ksc.inspect("https://ksc.invalid", pool, token=None, username="u", password="p")
    assert row["status"] == "identified"
    assert row["auth"]["status"] == state


@pytest.mark.parametrize(
    "flags", [{"error": "read failed"}, {"truncated": True}, {"redirect_history": ("https://other.invalid",)}]
)
def test_damaged_or_redirected_login_401_never_rejects_pair(flags: dict[str, Any]) -> None:
    pool = LoginPool([replace(response(401, {}), **flags), response(200, INFO)])
    row = ksc.inspect("https://ksc.invalid", pool, token=None, username="u", password="p")
    assert row["auth"]["status"] == "unknown"


@pytest.mark.parametrize(
    "flags", [{"error": "read failed"}, {"truncated": True}, {"redirect_history": ("https://other.invalid",)}]
)
def test_damaged_or_redirected_anonymous_denial_never_accepts_preissued_session(flags: dict[str, Any]) -> None:
    pool = LoginPool([replace(response(401, {}), **flags), response(200, INFO)])
    row = ksc.inspect("https://ksc.invalid", pool, token="preissued-session")
    assert row["status"] == "identified"
    assert row["auth"]["status"] == "unknown"
    assert row["auth_required"] is None


@pytest.mark.parametrize(
    "flags", [{"error": "read failed"}, {"truncated": True}, {"redirect_history": ("https://other.invalid",)}]
)
def test_damaged_or_redirected_supplied_metadata_never_accepts_preissued_session(flags: dict[str, Any]) -> None:
    pool = LoginPool([response(401, {}), replace(response(200, INFO), **flags)])
    row = ksc.inspect("https://ksc.invalid", pool, token="preissued-session")
    assert row["status"] == "unverified"
    assert row["auth"]["status"] == "unknown"


def test_cli_checks_every_weak_ksc_pair_independently(monkeypatch: Any, capsys: Any) -> None:
    from redposture_core import inventory_live

    pairs: list[tuple[str, str]] = []
    monkeypatch.setattr(inventory_live, "HttpSessionPool", lambda **_kwargs: SimpleNamespace(close=lambda: None))

    def inspect(_base: str, _pool: Any, *, username: str, password: str, **kwargs: Any) -> dict[str, Any]:
        pairs.append((username, password))
        return {
            "status": "identified",
            "product": "ksc",
            "product_version": "17.0.0.3992",
            "auth": {"status": "rejected"},
            "sources": {},
            "inventory": {},
        }

    monkeypatch.setattr(ksc, "inspect", inspect)
    assert main(["ksc", "-t", "https://ksc.invalid", "--defcreds", "-f", "json"]) == 0
    assert pairs == list(_DEFAULT_PAIRS["ksc"])
    assert len(json.loads(capsys.readouterr().out)["targets"]) == len(pairs)


def test_internal_account_with_domain_fails_before_network(monkeypatch: Any, capsys: Any) -> None:
    monkeypatch.setattr(ksc, "inspect", lambda *_args, **_kwargs: pytest.fail("invalid domain reached network"))
    assert main(["ksc", "-t", "https://ksc.invalid", "-u", "u", "-p", "p", "--domain", "DOMAIN"]) == 2
    assert "--domain requires --account-type windows" in capsys.readouterr().err


class ContentPool:
    timeout = 5.0

    def __init__(self, *, denied: str | None = None, repeat_task: bool = False) -> None:
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self.tasks = 0
        self.denied, self.repeat_task = denied, repeat_task
        self.policy_secret = "ksc-policy-password-🔑-12345"
        self.task_secret = "ksc-task-password-abcdef-12345"
        self.task_id = "80dbbb48-6268-4007-9cce-b9f857a6ae0b"

    def answer(self, method: str, url: str, kwargs: dict[str, Any]) -> tuple[int, Any]:
        assert method == "POST"
        route = url.rsplit("/", 1)[-1]
        params = json.loads(kwargs["body"])
        self.calls.append((method, route, params))
        if route == self.denied:
            return 403, {}
        if route == "HostGroup.GetStaticInfo":
            return 200, INFO
        if route == "Policy.GetPoliciesForGroup":
            assert params == {"nGroupId": -1}
            return 200, {"PxgRetVal": [{"type": "params", "value": {"KLPOL_ID": 7, "KLPOL_DN": "Policy"}}]}
        if route == "Policy.GetPolicyContents":
            assert params["bUseApplyAsync"] is False
            return 200, {"PxgRetVal": "storage-handle"}
        if route == "SsContents.SS_GetNames":
            values = ["KES"] if params["wstrProduct"] == "" else ["12.0"] if params["wstrVersion"] == "" else ["config"]
            return 200, {"PxgRetVal": values}
        if route == "SsContents.Ss_Read":
            return 200, {"PxgRetVal": {"password": self.policy_secret}}
        if route == "Tasks.ResetTasksIterator":
            assert params["bGroupIdSignificant"] is False
            return 200, {"strTaskIteratorId": "task-handle"}
        if route == "Tasks.GetNextTask":
            self.tasks += 1
            return 200, {
                "pTaskData": {
                    "type": "params",
                    "value": {
                        "TASK_UNIQUE_ID": self.task_id,
                        "TASK_INFO_PARAMS": {"type": "params", "value": {"DisplayName": "Task"}},
                        "TASK_ADDITIONAL_PARAMS": {"type": "params", "value": {"password": self.task_secret}},
                    },
                }
                if self.tasks == 1 or self.repeat_task
                else None
            }
        assert route in {"Tasks.ReleaseTasksIterator", "SsContents.Ss_Release"}
        return 200, {}

    def request_once(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        status, doc = self.answer(method, url, kwargs)
        return response(status, doc)

    def request_stream(self, method: str, url: str, **kwargs: Any) -> Any:
        status, doc = self.answer(method, url, kwargs)
        kwargs["on_response"](status, {"content-type": "application/json"})
        raw = json.dumps(doc, ensure_ascii=False).encode()
        for offset in range(0, len(raw), 17):
            kwargs["on_chunk"](raw[offset : offset + 17])
        return SimpleNamespace(status=status, error=None, truncated=False)


def test_policy_sections_and_task_settings_are_scanned_with_stable_places_and_owned_cleanup() -> None:
    pool = ContentPool()
    row = ksc.inspect("https://ksc.invalid", pool, token=None, discover=True, show_inventory=True)
    findings = row["content_discovery"]["findings"]
    assert row["content_discovery"]["status"] == "complete"
    found = {item["value"]: item["object_path"] for item in findings}
    assert {hashlib.sha256(value.encode()).hexdigest() for value in found} == {
        hashlib.sha256(pool.policy_secret.encode()).hexdigest(),
        hashlib.sha256(pool.task_secret.encode()).hexdigest(),
    }
    assert "policy=7" in found[pool.policy_secret] and "section=config" in found[pool.policy_secret]
    assert "task=" + pool.task_id in found[pool.task_secret]
    assert row["inventory"]["policy_count"] == row["inventory"]["task_count"] == 1
    assert row["auth_required"] is False
    assert [item["id"] for item in row["objects"]["policies"]] == [7]
    assert [item["id"] for item in row["objects"]["tasks"]] == [pool.task_id]
    methods = [route for _, route, _ in pool.calls]
    assert methods.count("SsContents.Ss_Release") == methods.count("Tasks.ReleaseTasksIterator") == 1
    assert "Tasks.GetTaskData" not in methods
    assert not any(word in route for route in methods for word in ("Add", "Update", "Apply", "Run", "Delete"))


@pytest.mark.parametrize("denied", ["SsContents.Ss_Read", "Tasks.GetNextTask"])
def test_denial_preserves_finished_secrets_and_releases_cursors(denied: str) -> None:
    pool = ContentPool(denied=denied)
    row = ksc.inspect("https://ksc.invalid", pool, token=None, discover=True)
    summary = row["content_discovery"]
    assert summary["status"] == "partial"
    assert row["auth_required"] is True
    assert any(item["denied"] for item in summary["sources"])
    if denied != "SsContents.Ss_Read":
        assert any(item["value"] == pool.policy_secret for item in summary["findings"])
    assert [route for _, route, _ in pool.calls].count("Tasks.ReleaseTasksIterator") == 1


def test_repeated_task_stops_as_partial_without_duplicate_findings() -> None:
    pool = ContentPool(repeat_task=True)
    row = ksc.inspect("https://ksc.invalid", pool, token=None, discover=True)
    assert row["content_discovery"]["status"] == "partial"
    assert pool.tasks == 2
    assert any("repeated_object" in reason for reason in row["content_discovery"]["partial_reasons"])
    assert [route for _, route, _ in pool.calls].count("Tasks.GetNextTask") == 2


def test_large_policy_password_keeps_its_full_value_on_disk(monkeypatch: Any) -> None:
    from redposture_core.discovery_values import DiskBackedText, iter_json_chunks

    def materialized(_self: Any) -> str:
        raise AssertionError("large policy value was materialized")

    monkeypatch.setattr(DiskBackedText, "__str__", materialized)

    pool = ContentPool()
    pool.policy_secret = "ksc-large-policy-password-" + "xyz123ABC" * 140000
    row = ksc.inspect("https://ksc.invalid", pool, token=None, discover=True)
    summary = row["content_discovery"]
    assert summary["status"] == "complete"
    findings = summary["findings"]
    encoded = "".join(iter_json_chunks(findings))
    assert any(item["value"] == pool.policy_secret for item in json.loads(encoded))
    assert [route for _, route, _ in pool.calls].count("SsContents.Ss_Release") == 1


def test_disk_failure_keeps_finished_policy_secret_and_releases_task_iterator(monkeypatch: Any) -> None:
    from redposture_core.inventory_adapters import ksc_content

    original = ksc_content._Reader.unique

    def broken(reader: Any, scope: str, value: str) -> bool:
        if scope == "task":
            raise sqlite3.OperationalError("private disk error")
        return original(reader, scope, value)

    monkeypatch.setattr(ksc_content._Reader, "unique", broken)
    pool = ContentPool()
    row = ksc.inspect("https://ksc.invalid", pool, token=None, discover=True)
    summary = row["content_discovery"]
    assert summary["status"] == "partial"
    assert any(finding["value"] == pool.policy_secret for finding in summary["findings"])
    assert any("source_storage_failure" in reason for reason in summary["partial_reasons"])
    assert "private disk error" not in repr(summary["partial_reasons"])
    manifest = {item["id"]: item for item in summary["sources"]}
    assert manifest["ksc.policy_sections"]["complete"] is True
    assert manifest["ksc.tasks"]["complete"] is False
    assert [route for _, route, _ in pool.calls].count("Tasks.ReleaseTasksIterator") == 1


@contextmanager
def tls_ksc(material: dict[str, Path]) -> Iterator[tuple[str, ContentPool, set[str]]]:
    content = ContentPool()
    sessions: set[str] = set()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            route = self.path.rsplit("/", 1)[-1]
            authorized = self.headers.get("X-KSC-Session") in sessions
            if route == "Session.StartSession":
                header = self.headers.get("Authorization", "")
                if (
                    f'user="{base64.b64encode(b"reader").decode()}"' in header
                    and f'pass="{base64.b64encode(b"read-password").decode()}"' in header
                ):
                    sessions.add("wire-session")
                    status, payload = 200, {"PxgRetVal": "wire-session"}
                else:
                    status, payload = 401, {}
            elif not authorized:
                status, payload = 401, {}
            elif route == "Session.EndSession":
                sessions.discard("wire-session")
                status, payload = 200, {}
            elif route == "Session.Ping":
                status, payload = 200, {}
            else:
                status, payload = content.answer("POST", self.path, {"body": body})
            raw = json.dumps(payload, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, _format: str, *args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(material["server_cert"]), str(material["server_key"]))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://localhost:{server.server_port}", content, sessions
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        assert not thread.is_alive()


def test_real_cli_tls_and_output_contract(
    mtls_material: dict[str, Path], tmp_path: Path, capsys: Any, monkeypatch: Any
) -> None:
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("FORCE_COLOR", "1")
    with tls_ksc(mtls_material) as (base, _content, sessions):
        args = ["ksc", "-t", base, "--tls-ca", str(mtls_material["ca_cert"]), "-u", "reader", "-p", "read-password"]
        assert main(args + ["--discover", "--show-inventory"]) == 0
        color = capsys.readouterr().out
        assert "\x1b[1;94mKSC\x1b[0m" in color
        assert "\x1b[1;92m[+]\x1b[0m" in color
        assert "\x1b[1;38;5;196mreader:read-password\x1b[0m" in color
        assert "\x1b[1;92mauth required:True\x1b[0m" in color
        assert "\x1b[1;38;5;196mPolicies:1\x1b[0m" in color
        assert "\x1b[1;38;5;208mId:" in color
        assert "Discover Secrets" in color and "ksc-policy-password" in color
        assert not sessions
        assert main(args + ["--no-color"]) == 0
        assert "\x1b" not in capsys.readouterr().out
        assert main(args + ["--enum-cve", "-f", "json"]) == 0
        assessed = json.loads(capsys.readouterr().out)["targets"][0]["cve_enumeration"]
        assert assessed["status"] == "coverage_incomplete"
        assert not assessed["findings"]
        assert any(
            row["product"] == "ksc_web_console" and row["detected_version"] is None for row in assessed["assessments"]
        )
        assert not sessions
        for fmt in ("txt", "json"):
            destination = tmp_path / ("ksc." + fmt)
            assert main(args + ["-f", fmt, "-o", str(destination)]) == 0
            assert "\x1b" not in destination.read_text()
            if fmt == "json":
                row = json.loads(destination.read_text())["targets"][0]
                assert row["auth"]["status"] == "accepted"
                assert row["auth_required"] is True
            assert not sessions
