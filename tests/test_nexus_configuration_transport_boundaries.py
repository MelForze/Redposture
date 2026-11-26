"""Local transport ownership, diagnostics and fixed error-buffer boundaries."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.nexus.discover import read_repository_json
from redposture_core.modules.nexus.discover_transport import _RepositoryPoolFacade
from redposture_core.modules.registry import actions
from redposture_core.storage_discovery import DiscoveryCollector, discover_registry_sources
from tests.test_nexus_configuration_closed_prefix import run_partial
from tests.test_nexus_repository_configuration import model


def test_stream_truncation_keeps_its_actual_cause_instead_of_http_200() -> None:
    report, _ = run_partial("truncated")
    assert any("response_truncated" in cause for cause in report["partial_reasons"])


def test_closed_lifecycle_does_not_call_getter_or_open_a_standalone_replacement() -> None:
    state = actions.RegistryLifecycleState(host="qa.invalid", port=8081, scheme="http")
    state.close()
    ctx = SimpleNamespace(host="qa.invalid", port=8081, args=SimpleNamespace(discover_time=30), lifecycle_state=state)
    collector = DiscoveryCollector("nexus", ctx, {"status": "valid_credentials"})
    response = read_repository_json(
        collector,
        lambda *_a: pytest.fail("closed actor was reused"),
        ctx,
        "/service/rest/v1/repositories",
        "nexus/repositories",
        catalogue=True,
    )
    assert not response.complete and response.value is None
    assert any("lifecycle_closed" in cause for cause in collector.result()["partial_reasons"])


def test_existing_getter_oserror_remains_partial_not_an_escaping_data_exception() -> None:
    ctx = SimpleNamespace(host="qa.invalid", port=8081, args=SimpleNamespace(discover_time=30))
    collector = DiscoveryCollector("nexus", ctx, {"status": "valid_credentials"})

    def get(*_a: Any) -> Any:
        raise OSError("QA getter interrupted")

    response = read_repository_json(
        collector, get, ctx, "/service/rest/v1/repositories", "nexus/repositories", catalogue=True
    )
    assert not response.complete
    assert any("QA getter interrupted" in cause for cause in collector.result()["partial_reasons"])


@pytest.mark.parametrize("retries", [0, 3])
def test_real_cli_retry_count_does_not_create_a_custom_retrying_lifecycle_pool(retries: int) -> None:
    args = parse_args(["nexus", "-t", "qa.invalid:8081", "--retries", str(retries)])
    state = actions.registry_lifecycle_state_factory(
        SimpleNamespace(args=args, host="qa.invalid", port=8081, target=None)
    )
    try:
        assert args.retries == retries and state.http is not None
        assert state.http.default_retries == 0
    finally:
        state.close()


def test_error_body_capture_is_fixed_to_ten_mib_even_for_an_oversized_internal_cap() -> None:
    class Pool:
        def request_stream(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            kwargs["on_response"](503, {})
            error = None
            try:
                for _ in range(176):
                    kwargs["on_chunk"](b"x" * 65536)
            except Exception as exc:
                error = str(exc)
            return HttpResponse(503, b"", {}, error=error, request_url=url, final_url=url)

    state = actions.RegistryLifecycleState(http=cast(Any, Pool()), host="qa.invalid", port=8081, scheme="http")
    ctx = SimpleNamespace(host="qa.invalid", port=8081, args=SimpleNamespace(discover_time=30))
    collector = DiscoveryCollector("nexus", ctx, {"status": "valid_credentials"})
    facade = _RepositoryPoolFacade(state.http, state, collector, "/service/rest/v1/repositories", {}, True)
    response = facade.request(
        "GET",
        "http://qa.invalid:8081/service/rest/v1/repositories",
        headers={"User-Agent": "RedPosture/1.0"},
        response_size_cap=100 * 1024 * 1024,
    )
    assert len(response.body) == 10 * 1024 * 1024 and response.truncated
    assert response.error is None and response.status == 503


@pytest.mark.parametrize("status", [401, 403])
def test_pure_detail_denial_does_not_invent_a_response_identity_mismatch(
    monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    report, _ = model(monkeypatch, status=status)
    assert not any("identity_mismatch" in reason for reason in report["partial_reasons"])


def test_actual_discovery_caller_stops_after_lifecycle_closes_before_new_phase(monkeypatch: pytest.MonkeyPatch) -> None:
    import json

    state = actions.RegistryLifecycleState(host="qa.invalid", port=8081, scheme="http")
    calls: list[str] = []

    def request(_host: str, _port: int, method: str, path: str, _timeout: float, **_kwargs: Any) -> Any:
        assert not state.closed, "No OCI/detail request after the actor lifecycle closed"
        calls.append(path)
        if path == "/service/rest/v1/repositories":
            payload: Any = [{"name": "qa", "format": "raw", "type": "proxy"}]
        else:
            assert path == "/service/rest/v1/components?repository=qa"
            payload = {"items": [], "continuationToken": None}
            state.close()
        return 200, json.dumps(payload).encode(), {}, None

    monkeypatch.setattr(actions, "_http_request", request)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8081,
        args=SimpleNamespace(discover_time=30, timeout=1, repository="qa", asset=None, image=None, tag=None),
        lifecycle_state=state,
        credential=SimpleNamespace(username=None, password=None, token=None),
    )
    record = {"status": "open_no_auth", "is_nexus": True, "is_registry": True, "probe_status": 200}
    collector = DiscoveryCollector("nexus", ctx, record)
    collector.add("completed-prior-object", {"password": "qa-before-closed-lifecycle!42"})
    discover_registry_sources(ctx, record, collector, "nexus")
    report = collector.result()
    assert len(calls) == 2 and report["status"] == "partial"
    assert any(item["value"] == "qa-before-closed-lifecycle!42" for item in report["findings"])
