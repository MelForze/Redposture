"""Invalid UTF8 cannot erase earlier closed JSON fields in the same read."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.nexus.discover import discover_repository_configuration
from redposture_core.modules.registry import actions
from redposture_core.storage_discovery import DiscoveryCollector
from tests.test_nexus_repository_configuration import PRIOR, detail, repository, source

CARRIER = "https://qa:qa-before-bad-utf8!42@upstream.invalid/repository"
OPEN = "qa-unfinished-utf8-password!42"


@pytest.mark.parametrize("mode", ["same_chunk", "pending_boundary", "open_candidate"])
@pytest.mark.parametrize("transport", ["stream", "capped"])
def test_closed_uri_survives_strict_utf8_failure_without_repairing_candidate(mode: str, transport: str) -> None:
    value = detail()
    value["proxy"]["remoteUrl"] = CARRIER
    head = json.dumps(value).encode()[:-1]
    if mode == "pending_boundary":
        chunks = [head + b',"note":"\xe2', b'X"}']
    else:
        tail = b',"password":"' + OPEN.encode() + b'\xff"}' if mode == "open_candidate" else b',"note":"\xff"}'
        chunks = [head + tail]

    class Pool:
        def request_stream(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            kwargs["on_response"](200, {})
            error = None
            try:
                for chunk in chunks:
                    kwargs["on_chunk"](chunk)
            except (ValueError, UnicodeError) as exc:
                error = str(exc)
            return HttpResponse(200, b"", {}, error=error, request_url=url, final_url=url)

    state = actions.RegistryLifecycleState(http=cast(Any, Pool()), host="qa.invalid", port=8081, scheme="http")
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8081,
        args=SimpleNamespace(discover_time=30, timeout=1),
        lifecycle_state=state if transport == "stream" else None,
    )

    def get(path: str, cap: int) -> Any:
        if transport == "capped":
            return 200, b"".join(chunks), {}, None
        return actions._http_request(ctx.host, ctx.port, "GET", path, 1, response_size_cap=cap)

    collector = DiscoveryCollector("nexus", ctx, PRIOR)
    collector.add("nexus/repository/qa/asset/legacy.env", {"password": "qa-old-before-utf8!42"})
    assert discover_repository_configuration(collector, get, ctx, repository())
    report = collector.result()
    values = {item["value"] for item in report["findings"]}
    assert {CARRIER, "qa-old-before-utf8!42"} <= values and OPEN not in values
    assert source(report)["read"] == 0 and not source(report)["complete"]
    assert report["status"] == "partial"
