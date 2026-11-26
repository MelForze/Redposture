"""Nexus can conceal repository-admin permission failures behind HTTP 404."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.nexus.discover import discover_repository_configuration
from redposture_core.modules.registry import actions
from redposture_core.storage_discovery import DiscoveryCollector


@pytest.mark.parametrize("transport", ["getter", "facade"])
@pytest.mark.parametrize("status", [404, 405, 501])
def test_hidden_or_missing_detail_is_not_proof_of_unsupported_api(transport: str, status: int) -> None:
    path = "/service/rest/v1/repositories/raw/proxy/qa"
    body = json.dumps({"message": "Repository not found", "password": "qa-error-body-never-a-finding!42"}).encode()
    headers = actions._auth_headers("qa-reader", "dummy-password", None)
    calls: list[str] = []

    class Pool:
        default_retries = 0

        def request_stream(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            assert method == "GET" and url.endswith(path)
            calls.append(url)
            kwargs["on_response"](status, {})
            kwargs["on_chunk"](body)
            return HttpResponse(status, b"", {}, request_url=url, final_url=url)

        def close(self) -> None:
            pass

    state = (
        actions.RegistryLifecycleState(http=cast(Any, Pool()), host="qa.invalid", port=8081, scheme="http")
        if transport == "facade"
        else SimpleNamespace(closed=False)
    )
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8081,
        lifecycle_state=state,
        args=SimpleNamespace(discover_time=30, timeout=1, asset=None, image=None, tag=None),
    )
    collector = DiscoveryCollector("nexus", ctx, {"status": "valid_credentials", "is_nexus": True})
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    if transport == "facade":
        actions._activate_registry_transport(cast(actions.RegistryLifecycleState, state))

    def get(request_path: str, cap: int) -> Any:
        assert request_path == path and cap > 0
        if transport == "facade":
            return actions._http_request("qa.invalid", 8081, "GET", path, 1, headers=headers, response_size_cap=cap)
        calls.append(request_path)
        return status, body, {}, None

    try:
        assert discover_repository_configuration(
            collector, get, ctx, {"name": "qa", "format": "raw", "type": "proxy"}, headers=headers
        )
        report = collector.result()
        source = next(row for row in report["sources"] if row["id"] == "nexus.repository_configuration")
        assert source["requested"] == 1 and source["read"] == 0 and source["denied"] == 0
        assert source["complete"] is False
        # A missing route, hidden permission and concurrently removed repo can
        # all produce 404. Only explicit method-not-supported codes prove this.
        assert source["unsupported"] is (status in {405, 501})
        assert not report["findings"] and len(calls) == 1
    finally:
        if isinstance(state, actions.RegistryLifecycleState):
            state.close()
        actions._THREAD_LOCAL_HTTP.state = previous
