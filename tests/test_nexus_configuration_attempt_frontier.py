"""Parser failures cannot become retries; stop and prior attempt prefixes survive."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.nexus.discover import discover_repository_configuration
from redposture_core.modules.registry import actions
from redposture_core.storage_discovery import DiscoveryCollector
from tests.test_nexus_repository_configuration import PRIOR, detail, repository, source

URI = "https://qa:qa-earlier-response-prefix!42@upstream.invalid/repository"
OLD = "qa-completed-old-object!42"


def run(mode: str) -> tuple[bool, dict[str, Any], list[str]]:
    value = detail()
    value["proxy"]["remoteUrl"] = URI
    prefix = json.dumps(value).encode()[:-1]
    calls: list[str] = []
    stopped = False

    class Pool:
        def request_stream(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            nonlocal stopped
            assert method == "GET"
            calls.append(url)
            if mode in {"cancel", "deadline"}:
                assert len(calls) == 1, "No alternate-scheme request after a stop"
            kwargs["on_response"](200 if len(calls) == 1 else 0, {})
            error = None
            body = prefix if len(calls) == 1 else b""
            if mode == "malformed":
                body += b',"tail":!}'
            elif mode == "utf8":
                body += b',"tail":"\xff"}'
            try:
                kwargs["on_chunk"](body)
            except (ValueError, UnicodeError) as exc:
                error = str(exc)
            if mode in {"transport", "cancel", "deadline"}:
                error = "first reset" if len(calls) == 1 else "later reset without body"
            if mode == "cancel":
                stopped = True
            elif mode == "deadline":
                collector.deadline = time.monotonic() - 1
            return HttpResponse(200 if len(calls) == 1 else 0, b"", {}, error=error, request_url=url, final_url=url)

    state = actions.RegistryLifecycleState(http=cast(Any, Pool()), host="qa.invalid", port=8081, scheme="http")
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8081,
        args=SimpleNamespace(discover_time=30, timeout=1),
        lifecycle_state=state,
        cancelled=lambda: stopped,
    )
    collector = DiscoveryCollector("nexus", ctx, PRIOR)
    collector.add("nexus/repository/qa/asset/completed.env", {"password": OLD})

    def get(path: str, cap: int) -> Any:
        return actions._http_request(ctx.host, ctx.port, "GET", path, 1, response_size_cap=cap)

    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    result = discover_repository_configuration(collector, get, ctx, repository())
    assert getattr(actions._THREAD_LOCAL_HTTP, "state", None) is previous
    return result, collector.result(), calls


@pytest.mark.parametrize("mode", ["malformed", "utf8"])
def test_complete_http_parser_error_does_not_add_scheme_fallback(mode: str) -> None:
    result, report, calls = run(mode)
    assert result and len(calls) == 1
    assert {OLD, URI} <= {item["value"] for item in report["findings"]}
    assert report["status"] == "partial" and source(report)["read"] == 0 and not source(report)["complete"]


@pytest.mark.parametrize("mode", ["cancel", "deadline"])
def test_stop_observed_before_legacy_generator_can_issue_another_get(mode: str) -> None:
    result, report, calls = run(mode)
    assert not result and len(calls) == 1
    assert any(item["value"] == OLD for item in report["findings"])
    assert report["status"] == "partial" and not source(report)["complete"]


def test_closed_matching_prefix_from_prior_response_survives_later_empty_transport_failure() -> None:
    result, report, calls = run("transport")
    assert result and len(calls) == 2
    assert {OLD, URI} <= {item["value"] for item in report["findings"]}
    assert source(report)["read"] == 0 and not source(report)["complete"]
    assert any("earlier_response_prefix" in reason for reason in report["partial_reasons"])
