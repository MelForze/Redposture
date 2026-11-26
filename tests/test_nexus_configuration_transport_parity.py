"""Caller comparison; scripted pool only, no sockets or issuer I/O."""

from __future__ import annotations

import gzip
import json
from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.clients.http_api import HttpResponse, decode_http_content, http_target_context
from redposture_core.http_headers import custom_http_headers, merge_custom_http_headers
from redposture_core.modules.nexus.discover import read_repository_json
from redposture_core.modules.registry import actions
from redposture_core.storage_discovery import DiscoveryCollector

PATH = "/service/rest/v1/repositories"
BODY = b'[{"name":"qa","format":"raw","type":"proxy"}]'
BASIC = actions._auth_headers("qa_reader", "dummy-password", None)


@pytest.fixture(autouse=True)
def restore_transport():
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    yield
    actions._THREAD_LOCAL_HTTP.state = previous


def comparison(monkeypatch: pytest.MonkeyPatch, scenario: str, auth_kind: str = "basic") -> list[dict[str, Any]]:
    supplied = (
        BASIC if auth_kind == "basic" else {"Authorization": "Bearer qa-supplied"} if auth_kind == "bearer" else {}
    )

    def one(mode: str) -> dict[str, Any]:
        trace = []
        exchanges = []

        def exchange(challenge: str, timeout: float, *, request_headers: dict[str, str]) -> Any:
            assert scenario == "challenge" and request_headers["Authorization"] == BASIC["Authorization"]
            exchanges.append(challenge)
            # No external realm or network: only the existing exchange caller
            # boundary is controlled. Token issuance itself is not proven here.
            return "qa-issued", None

        monkeypatch.setattr(actions, "_fetch_registry_bearer_token", exchange)

        class Pool:
            def reply(self, method: str, url: str, headers: dict[str, str]) -> HttpResponse:
                assert method == "GET"
                actual = merge_custom_http_headers(headers)
                trace.append({"url": url, "headers": actual})
                if scenario == "scheme_error" and url.startswith("http:"):
                    return HttpResponse(0, b"", {}, error="wrong version number")
                if scenario in {
                    "https_required",
                    "bound_http_confirmed_https",
                    "https_required_gzip",
                } and url.startswith("http:"):
                    return (
                        HttpResponse(
                            400,
                            gzip.compress(b"The plain HTTP request was sent to HTTPS port"),
                            {"Content-Encoding": "gzip"},
                        )
                        if scenario == "https_required_gzip"
                        else HttpResponse(400, b"The plain HTTP request was sent to HTTPS port", {})
                    )
                if scenario == "challenge" and actual.get("Authorization") != "Bearer qa-issued":
                    return HttpResponse(401, b"", {"WWW-Authenticate": 'Bearer realm="https://issuer.invalid/token"'})
                if scenario == "redirected_prefix":
                    return HttpResponse(
                        200, BODY, {}, final_url="https://qa.invalid:8081/moved" + PATH, redirect_history=(url,)
                    )
                return HttpResponse(200, BODY, {}, final_url=url)

            def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
                return decode_http_content(
                    self.reply(method, url, kwargs["headers"]),
                    max_bytes=kwargs.get("response_size_cap", 10 * 1024 * 1024),
                )

            def request_stream(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
                response = self.reply(method, url, {"Accept-Encoding": "identity", **kwargs["headers"]})
                kwargs["on_response"](response.status, response.headers)
                if response.status == 200 or kwargs.get("stream_response_body"):
                    kwargs["on_chunk"](response.body)
                return response

        pool = Pool()
        state = actions.RegistryLifecycleState(
            http=cast(Any, pool),
            scheme="https" if scenario == "bound_http_confirmed_https" else "http",
            host="qa.invalid",
            port=8081,
            base_path="/prefix",
        )
        actions._activate_registry_transport(state)
        ctx = SimpleNamespace(
            host="qa.invalid", port=8081, args=SimpleNamespace(discover_time=30, timeout=1), lifecycle_state=state
        )
        collector = DiscoveryCollector("nexus", ctx, {"status": "valid_credentials"})

        def get(path: str, cap: int) -> Any:
            return actions._http_request("qa.invalid", 8081, "GET", path, 1, headers=supplied, response_size_cap=cap)

        with (
            custom_http_headers([("Cookie", "qa-session=dummy")] if auth_kind == "header_only" else None),
            http_target_context(SimpleNamespace(scheme="http", path="/prefix")),
        ):
            if mode == "old_getter":
                body = collector.read(get, PATH, "nexus/repositories")
                value = json.loads(body) if body is not None else None
                complete = value is not None
            else:
                response = read_repository_json(
                    collector, get, ctx, PATH, "nexus/repositories", headers=supplied, catalogue=True
                )
                value, complete = response.value, response.complete
        return {
            "mode": mode,
            "value": value,
            "complete": complete,
            "trace": trace,
            "exchanges": exchanges,
            "scheme": state.scheme,
            "base_path": state.base_path,
            "origin_resolved": state.origin_resolved,
        }

    return [one("old_getter"), one("prepared_reader")]


@pytest.mark.parametrize("auth_kind", ["basic", "bearer", "header_only"])
def test_existing_catalogue_headers_auth_context_and_user_agent_remain_supported(monkeypatch, auth_kind):
    old, new = comparison(monkeypatch, "simple", auth_kind)
    assert old["complete"] and new["complete"]
    assert list(old["value"]) == list(new["value"])
    assert new["trace"][0]["headers"] == {"Accept-Encoding": "identity", **old["trace"][0]["headers"]}


@pytest.mark.parametrize(
    "scenario",
    [
        "scheme_error",
        "https_required",
        "redirected_prefix",
        "challenge",
        "bound_http_confirmed_https",
        "https_required_gzip",
    ],
)
def test_prepared_catalogue_reader_preserves_existing_successful_route_and_auth_semantics(monkeypatch, scenario):
    old, new = comparison(monkeypatch, scenario)
    assert old["complete"] and new["complete"]
    assert list(old["value"]) == list(new["value"])
    assert new["scheme"] == old["scheme"] and new["base_path"] == old["base_path"]
    assert new["origin_resolved"] == old["origin_resolved"]
    assert new["exchanges"] == old["exchanges"]
