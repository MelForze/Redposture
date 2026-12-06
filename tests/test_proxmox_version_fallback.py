"""A hidden access route requires version identity without an auth-policy guess."""

from __future__ import annotations

import asyncio
import json
import threading
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.async_http_detect import AsyncHttpFallback
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.clients.tls_cache import shared_client_ssl_context
from redposture_core.modules.proxmox import actions, stage

VERSION = {"version": "9.2.26", "release": "9.2", "repoid": "6d77b29a987c3a01"}


def _detect(monkeypatch: pytest.MonkeyPatch, *, native: bool, replies: dict[str, tuple]) -> tuple[dict, list]:
    calls: list[tuple[str, dict]] = []
    monkeypatch.setattr(actions, "_THREAD_LOCAL_HTTP", threading.local())

    def respond(url: str, headers: dict | None = None) -> HttpResponse:
        path = urlsplit(url).path.removeprefix("/api2/json")
        calls.append((path, dict(headers or {})))
        status, body, extra, error = replies[path]
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        return HttpResponse(status, raw, extra, error=error, request_url=url, final_url=url)

    monkeypatch.setattr(HttpSessionPool, "request", lambda self, method, url, **kw: respond(url, kw.get("headers")))
    args = SimpleNamespace(timeout=0.5, retries=0, https=False)
    spec = stage.build_proxmox_spec(args)
    ctx = SimpleNamespace(host="127.0.0.1", port=8006, args=args, target=None, debug_emit=None)
    assert spec.lifecycle_state_factory is not None
    ctx.lifecycle_state = spec.lifecycle_state_factory(ctx)

    class Native:
        timeout = 0.5
        retries = 0
        max_bytes = 262144
        ssl_context = shared_client_ssl_context(insecure=True)

        async def get(self, url: str, *, headers=None, **kwargs: Any) -> HttpResponse:
            return respond(url, headers)

    try:
        if native:
            assert spec.detect_async is not None
            record = asyncio.run(spec.detect_async(ctx, Native()))
        else:
            assert spec.detect is not None
            record = spec.detect(ctx)
        return record.to_dict(), calls
    finally:
        ctx.lifecycle_state.close()


@pytest.mark.parametrize("native", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize("server", ["pve-api-daemon/3.0", "nginx"])
def test_hidden_access_reads_version_and_preserves_unknown_auth(monkeypatch, native, server):
    record, calls = _detect(
        monkeypatch,
        native=native,
        replies={
            "/access": (404, {"error": "route hidden by QA proxy"}, {}, None),
            "/version": (200, {"data": VERSION}, {"Server": server}, None),
        },
    )
    assert record["is_proxmox"] is True
    assert record["auth_required"] is None
    assert record["status"] == "auth_unknown"
    assert record["error"] is None
    assert record["checked_endpoints"] == 2 and record["successful_endpoints"] == 1
    assert [path for path, _ in calls] == ["/access", "/version"]
    assert all(not ({k.lower() for k in headers} & {"authorization", "cookie"}) for _, headers in calls)
    assert record["auth_attempts"] == []
    assert not any(record.get(field) is True for field in ("cap_read", "cap_modify", "provided_credentials_ok"))


@pytest.mark.parametrize("native", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize(
    "status,body,headers,error",
    [
        (200, {"version": "9.2.26"}, {}, None),
        (200, {"data": {"version": "9.2.26"}}, {}, None),
        (200, {"data": {**VERSION, "repoid": "not-a-repo"}}, {}, None),
        (200, {"data": {**VERSION, "release": None}}, {}, None),
        (200, {"data": {**VERSION, "version": 9}}, {}, None),
        (200, {"data": {**VERSION, "version": "v9.2"}}, {}, None),
        (200, b"<html>PVE API</html>", {"Server": "pve-api-daemon"}, None),
        (200, {"data": None}, {"Server": "pve-api-daemon"}, None),
        (200, {"data": VERSION}, {"x-redposture-truncated": "true"}, None),
        (401, {"data": VERSION}, {"Server": "pve-api-daemon"}, None),
        (403, {"data": VERSION}, {"Server": "pve-api-daemon"}, None),
        (404, {"data": VERSION}, {"Server": "pve-api-daemon"}, None),
        (429, {"data": VERSION}, {}, None),
        (503, {"data": VERSION}, {}, None),
        (0, b"", {}, "read interrupted"),
    ],
)
def test_hidden_access_needs_complete_version_identity(monkeypatch, native, status, body, headers, error):
    record, calls = _detect(
        monkeypatch,
        native=native,
        replies={"/access": (404, {}, {}, None), "/version": (status, body, headers, error)},
    )
    assert record["is_proxmox"] is False
    # Existing HTTP/HTTPS fallback also applies to a failed version read.
    assert [path for path, _ in calls] == ["/access", "/version"] + (["/version"] if error else [])
    assert record["auth_required"] is not False
    assert record["status"] == "fail"


@pytest.mark.parametrize("native", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize("status", [200, 401, 403, 429, 500, 503])
def test_new_fallback_does_not_add_get_to_other_responses(monkeypatch, native, status):
    headers = {"Server": "pve-api-daemon"} if status in {200, 401, 403} else {}
    record, calls = _detect(monkeypatch, native=native, replies={"/access": (status, {"data": []}, headers, None)})
    assert [path for path, _ in calls] == ["/access"]
    assert record["is_proxmox"] is (status in {200, 401, 403})


def test_partial_native_version_response_requests_original_client(monkeypatch):
    with pytest.raises(AsyncHttpFallback, match="original client"):
        _detect(
            monkeypatch,
            native=True,
            replies={
                "/access": (404, {}, {}, None),
                "/version": (200, {"data": VERSION}, {}, "incomplete read"),
            },
        )


@pytest.mark.parametrize("native", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize("status", [401, 403])
@pytest.mark.parametrize("version", [VERSION, {"version": "11.0.0"}, None])
def test_generic_auth_wall_needs_independent_proxmox_version(monkeypatch, native, status, version):
    record, calls = _detect(
        monkeypatch,
        native=native,
        replies={
            "/access": (status, {"message": "Unauthorized"}, {"Server": "nginx"}, None),
            "/version": (200, {"data": version}, {"Server": "nginx"}, None),
        },
    )
    assert [path for path, _ in calls] == ["/access", "/version"]
    assert record["is_proxmox"] is (version == VERSION)
    assert record["auth_required"] is (True if version == VERSION else None)
    assert record["auth_attempts"] == []


def test_unknown_auth_banner_is_honest_and_ansi_free():
    record = {"host": "127.0.0.1", "port": 8006, "is_proxmox": True, "status": "auth_unknown", "auth_required": None}
    line = actions._format_detect_record(record, "txt")
    assert "(auth required:unknown)" in line
    assert actions._format_record(record, "txt") == ""
    assert "\x1b" not in line + actions._format_record(record, "json")
