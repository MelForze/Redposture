"""A completed JSON carrier precedes a failing gzip trailer in one callback."""

from __future__ import annotations

import gzip
import json
from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.nexus.discover import discover_repository_configuration
from redposture_core.modules.registry import actions
from redposture_core.storage_discovery import DiscoveryCollector
from tests.test_nexus_repository_configuration import PRIOR, detail, repository, source

CARRIER = "https://qa:qa-complete-gzip-prefix!42@upstream.invalid/repository"


@pytest.mark.parametrize("tail", ["crc", "eof"])
def test_one_compressed_callback_keeps_closed_uri_before_crc_or_eof_failure(tail: str) -> None:
    value = detail()
    value["proxy"]["remoteUrl"] = CARRIER
    body = gzip.compress(json.dumps(value).encode())
    body = body[:-8] + bytes([body[-8] ^ 1]) + body[-7:] if tail == "crc" else body[:-8]
    received: list[int] = []

    class Pool:
        def request_stream(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            assert method == "GET" and kwargs["chunk_size"] == 65536
            headers = {"Content-Encoding": "gzip"}
            kwargs["on_response"](200, headers)
            error = None
            try:
                received.append(len(body))
                kwargs["on_chunk"](body)
            except Exception as exc:  # real pool normalizes callback failures
                error = str(exc)
            return HttpResponse(200, b"", headers, error=error, request_url=url, final_url=url)

    state = actions.RegistryLifecycleState(http=cast(Any, Pool()), host="qa.invalid", port=8081, scheme="http")
    headers = actions._auth_headers("qa_reader", "dummy-password", None)
    ctx = SimpleNamespace(
        host="qa.invalid", port=8081, args=SimpleNamespace(discover_time=30, timeout=1), lifecycle_state=state
    )

    def get(path: str, cap: int) -> Any:
        return actions._http_request(ctx.host, ctx.port, "GET", path, 1, headers=headers, response_size_cap=cap)

    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    collector = DiscoveryCollector("nexus", ctx, PRIOR)
    assert discover_repository_configuration(collector, get, ctx, repository(), headers=headers)
    assert getattr(actions._THREAD_LOCAL_HTTP, "state", None) is previous
    report = collector.result()
    assert any(item["value"] == CARRIER for item in report["findings"])
    assert report["status"] == "partial" and source(report)["read"] == 0 and not source(report)["complete"]
    assert received and all(size == len(body) for size in received)
