"""Local HTTP controls; no vendor server/remote issuer/native claim."""

from __future__ import annotations

import gzip
import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.modules.nexus.discover import discover_repository_configuration, read_repository_json
from redposture_core.modules.registry import actions
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.storage_discovery import DiscoveryCollector

API = "/service/rest/v1/repositories/raw/proxy/qa"
CATALOGUE = "/service/rest/v1/repositories"
ITEM = {"name": "qa", "format": "raw", "type": "proxy"}


@contextmanager
def controlled_api(
    scenario: str, *, catalogue: bool = False, gzip_mode: str = "none"
) -> Iterator[tuple[Any, actions.RegistryLifecycleState, list[dict[str, str]]]]:
    calls: list[dict[str, str]] = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self) -> None:
            assert self.path.startswith("/prefix/service/rest/v1/repositories")
            auth = self.headers.get("Authorization", "")
            accept = self.headers.get("Accept", "")
            calls.append(
                {
                    "path": self.path,
                    "authorization": auth,
                    "accept": accept,
                    "user_agent": self.headers.get("User-Agent", ""),
                }
            )
            status, headers = 200, {}
            if scenario == "same_path_realm" and accept == "application/json":
                actor = "bob" if auth == actions._auth_headers("bob", "dummy-bob", None)["Authorization"] else "alice"
                payload: Any = {"token": "qa-issued-" + actor, "expires_in": 60}
            elif scenario == "same_path_realm" and not auth.startswith("Bearer qa-issued-"):
                status = 401
                headers["WWW-Authenticate"] = (
                    'Bearer realm="http://127.0.0.1:' + str(cast(Any, self.server).server_port) + self.path + '"'
                )
                payload = {"error": "QA challenge"}
            elif scenario == "unrelated_redirect":
                status = 302
                headers["Location"] = "http://localhost:" + str(cast(Any, self.server).server_port) + self.path
                payload = {**ITEM, "password": "qa-redirect-body-not-config!42"}
            else:
                actor = "bob" if auth.endswith("bob") else "alice"
                payload = [ITEM] if catalogue else {**ITEM, "password": "qa-returned-" + actor + "!42"}
            body = json.dumps(payload).encode()
            if gzip_mode != "none":
                body = gzip.compress(body)
                headers["Content-Encoding"] = "gzip"
                if gzip_mode == "missing_trailer":
                    body = body[:-8]
                elif gzip_mode == "bad_crc":
                    body = body[:-8] + bytes([body[-8] ^ 1]) + body[-7:]
                elif gzip_mode == "trailing_bytes":
                    body += b"unexpected"
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()

        def log_message(self, *_args: Any) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    pool = HttpSessionPool(timeout=1)
    state = actions.RegistryLifecycleState(
        http=pool, scheme="http", host="127.0.0.1", port=server.server_port, base_path="/prefix"
    )
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    actions._activate_registry_transport(state)
    ctx = SimpleNamespace(
        host="127.0.0.1",
        port=server.server_port,
        args=SimpleNamespace(discover_time=30, timeout=1),
        lifecycle_state=state,
    )
    try:
        yield ctx, state, calls
    finally:
        state.close()
        actions._THREAD_LOCAL_HTTP.state = previous
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
        assert not thread.is_alive()


def assert_parent_open(state: actions.RegistryLifecycleState) -> None:
    assert not state.closed
    assert state.http is not None and not state.http._closed


def owning_getter(ctx: Any, state: Any, headers: dict[str, str], observations: list[Any]) -> Any:
    def get(path: str, cap: int) -> Any:
        active = actions._current_registry_transport()
        observations.append(active)
        assert active is not None and active is not state and active.http is not state.http
        assert active.bearer_tokens is state.bearer_tokens and active.bearer_lock is state.bearer_lock
        return actions._http_request(ctx.host, ctx.port, "GET", path, 1, headers=headers, response_size_cap=cap)

    return get


@pytest.mark.parametrize("catalogue", [False, True])
def test_real_pool_keeps_existing_getter_and_restores_parent_state_without_closing_it(catalogue: bool) -> None:
    with controlled_api("simple", catalogue=catalogue) as (ctx, state, calls):
        headers = actions._auth_headers("alice", "dummy-alice", None)
        observations: list[Any] = []
        collector = DiscoveryCollector("nexus", ctx, {"status": "valid_credentials"})
        response = read_repository_json(
            collector,
            owning_getter(ctx, state, headers, observations),
            ctx,
            CATALOGUE if catalogue else API,
            "nexus/qa",
            headers=headers,
            catalogue=catalogue,
        )
        assert response.complete and observations
        assert actions._current_registry_transport() is state
        assert_parent_open(state)
        assert calls and all(row["user_agent"] == "RedPosture/1.0" for row in calls)
        assert state.base_path == "/prefix" and all(row["path"].startswith("/prefix/service/") for row in calls)


def test_real_existing_exchange_same_path_realm_is_control_not_config_and_does_not_cross_actors() -> None:
    with controlled_api("same_path_realm") as (ctx, state, calls):
        for actor in ("alice", "bob"):
            headers = actions._auth_headers(actor, "dummy-" + actor, None)
            observations: list[Any] = []
            collector = DiscoveryCollector("nexus", ctx, {"status": "valid_credentials"})
            response = read_repository_json(
                collector, owning_getter(ctx, state, headers, observations), ctx, API, "nexus/qa", headers=headers
            )
            assert response.complete and response.value["name"] == "qa"
            assert response.value["password"] == "qa-returned-" + actor + "!42"
            assert observations and actions._current_registry_transport() is state
        assert len(calls) == 6
        assert sum(row["accept"] == "application/json" for row in calls) == 2
        assert len(state.bearer_tokens) == 2
        assert_parent_open(state)


@pytest.mark.parametrize("gzip_mode", ["complete", "missing_trailer", "bad_crc", "trailing_bytes"])
def test_real_http_gzip_must_be_complete_and_single_valid_member_before_full_read(gzip_mode: str) -> None:
    with controlled_api("simple", gzip_mode=gzip_mode) as (ctx, state, _calls):
        headers = actions._auth_headers("alice", "dummy-alice", None)
        collector = DiscoveryCollector("nexus", ctx, {"status": "valid_credentials"})
        response = read_repository_json(
            collector, owning_getter(ctx, state, headers, []), ctx, API, "nexus/qa", headers=headers
        )
        assert response.complete is (gzip_mode == "complete")
        assert actions._current_registry_transport() is state
        assert_parent_open(state)


def test_real_detail_redirect_to_unrelated_origin_cannot_publish_secret_shaped_body() -> None:
    with controlled_api("unrelated_redirect") as (ctx, state, calls):
        headers = actions._auth_headers("alice", "dummy-alice", None)
        collector = DiscoveryCollector("nexus", ctx, {"status": "valid_credentials"})
        assert discover_repository_configuration(
            collector, owning_getter(ctx, state, headers, []), ctx, ITEM, headers=headers
        )
        report = collector.result()
        assert not report["findings"] and len(calls) == 1
        row = next(r for r in report["sources"] if r["id"] == "nexus.repository_configuration")
        assert row["read"] == 0 and not row["complete"]
        assert actions._current_registry_transport() is state


def test_cancelled_existing_getter_restores_original_threadlocal_and_does_not_close_pool() -> None:
    with controlled_api("simple") as (ctx, state, calls):
        observations: list[Any] = []

        def cancelled_getter(*_args: Any) -> Any:
            active = actions._current_registry_transport()
            observations.append(active)
            assert active is not state
            raise NestedSchedulerCancelled("QA stop inside added phase")

        collector = DiscoveryCollector("nexus", ctx, {"status": "valid_credentials"})
        assert not discover_repository_configuration(collector, cancelled_getter, ctx, ITEM)
        assert observations and not calls and actions._current_registry_transport() is state
        assert_parent_open(state)
