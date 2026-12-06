"""Independent public discovery documents can establish identity, never RBAC."""

from __future__ import annotations

import copy
import json
import threading
from contextlib import contextmanager, nullcontext
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.test_proxy_end_to_end import _running
from tests.test_scan_accuracy import _run_cli, _scan_command
from tests.test_scan_identity_diagnostics_wire import OneTunnelProxy


def documents():
    groups = {"kind": "APIGroupList", "apiVersion": "v1", "groups": []}
    for name in ("apps", "authentication.k8s.io"):
        version = {"groupVersion": name + "/v1", "version": "v1"}
        groups["groups"].append({"name": name, "versions": [version], "preferredVersion": version})
    resources = {
        "kind": "APIResourceList",
        "apiVersion": "v1",
        "groupVersion": "v1",
        "resources": [
            {"name": "namespaces", "kind": "Namespace", "namespaced": False, "verbs": ["get", "list"]},
            {"name": "pods", "kind": "Pod", "namespaced": True, "verbs": ["get", "list"]},
        ],
    }
    return groups, resources


@contextmanager
def discovery_peer(case):
    groups, resources = copy.deepcopy(documents())
    if case == "wrong_group":
        groups["groups"][0]["versions"][0]["groupVersion"] = "foreign/v1"
    if case == "wrong_scope":
        resources["resources"][0]["namespaced"] = 0
    if case == "wrong_verbs":
        resources["resources"][1]["verbs"] = "get,list"
    if case == "missing_core":
        resources["resources"] = resources["resources"][:1]
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_GET(self):
            seen.append(self.path)
            path = self.path.removeprefix("/mounted").split("?")[0]
            status, data = 401, {"error": "access denied"}
            if path in {"/version", "/api"} and case == "hidden":
                status = 404
            if path == "/apis" and case != "opaque":
                status, data = 200, groups
            if path == "/api/v1" and case != "opaque":
                status, data = 200, resources
            body = (
                b"<html><title>Login required</title></html>"
                if case == "html" and status == 401
                else json.dumps(data).encode()
            )
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield server.server_address[1], seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


@pytest.mark.parametrize("proxied", [False, True])
@pytest.mark.parametrize(
    "case", ["public", "hidden", "html", "wrong_group", "wrong_scope", "wrong_verbs", "missing_core", "opaque"]
)
def test_hidden_version_requires_two_coherent_documents_and_independent_access(case, proxied):
    proxy = OneTunnelProxy() if proxied else None
    with discovery_peer(case) as (port, seen), _running(proxy) if proxy else nullcontext():
        extra = ["--proxy", f"socks5://127.0.0.1:{proxy.server_address[1]}"] if proxy else []
        result = _run_cli(_scan_command(f"http://127.0.0.1:{port}/mounted", "kubeapi", extra))
        row = result["results"][0]
        if case in {"public", "hidden", "html"}:
            assert row["status"] == "identified", result
            assert row["version"] is None
            assert row["auth_required"] is True
            assert any("/api/v1/namespaces" in p for p in seen), seen
        else:
            assert row["status"] == "unverified", result
            assert result["identified"] == 0
        assert all(p.startswith("/mounted/") for p in seen)
        assert "/mounted/apis" in seen
        if proxy:
            assert proxy.rejected == 0


@pytest.mark.parametrize("value", [None, [], "v1", {"name": []}, {"name": {}}])
def test_unhashable_or_untyped_discovery_fields_never_raise_or_confirm(value):
    from redposture_core.modules.kubeapi import actions

    groups, resources = documents()
    groups["groups"] = [value]
    resources["resources"] = [value]
    assert not actions._looks_like_kube_discovery_groups(groups)
    assert not actions._looks_like_kube_core_resources(resources)


def test_public_discovery_uses_identical_sync_and_native_decision_tree(monkeypatch):
    import asyncio
    from urllib.parse import urlsplit

    from redposture_core.clients.http_api import HttpResponse
    from redposture_core.modules.kubeapi import actions, stage
    from redposture_core.modules.kubeapi.http_session import KubeApiHttpSession
    from tests.test_async_kubeapi_detection import Native, _context
    from tests.test_stage_kubeapi import _kube_args

    groups, resources = documents()
    calls = []

    def respond(url, headers):
        calls.append(urlsplit(url).path)
        status, data = 401, {"error": "access denied"}
        if calls[-1] == "/apis":
            status, data = 200, groups
        if calls[-1] == "/api/v1":
            status, data = 200, resources
        return HttpResponse(status, json.dumps(data).encode(), {})

    monkeypatch.setattr(actions, "utc_now_iso", lambda: "fixed")
    monkeypatch.setattr(actions, "_elapsed_ms", lambda _: 0)
    monkeypatch.setattr(KubeApiHttpSession, "request", lambda self, method, url, **kw: respond(url, kw.get("headers")))
    args = _kube_args(https=False)
    spec = stage.build_kubeapi_spec(args)
    assert spec.detect is not None and spec.detect_async is not None
    expected = spec.detect(_context(args)).to_dict()
    expected_calls = list(calls)
    calls.clear()
    monkeypatch.setattr(KubeApiHttpSession, "request", lambda *_a, **_kw: pytest.fail("sync request on event loop"))
    actual = asyncio.run(spec.detect_async(_context(args), Native(respond))).to_dict()
    assert actual == expected and calls == expected_calls
    assert actual["is_kubeapi"] and actual["auth_required"] is True
