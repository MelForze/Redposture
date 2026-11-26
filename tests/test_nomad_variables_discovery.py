"""Variables are a separate, namespace-qualified read-only Nomad source."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.nomad import actions
from redposture_core.scheduler import NestedSchedulerCancelled

SECRET = "nomad-variable-secret!42"


def response(value: Any, status: int = 200, **kwargs: Any) -> HttpResponse:
    return HttpResponse(status, json.dumps(value).encode(), {"Content-Type": "application/json"}, **kwargs)


class Pool:
    def __init__(self, pages: list[HttpResponse], details: dict[tuple[str, str], HttpResponse]) -> None:
        self.pages = pages
        self.details = details
        self.calls: list[tuple[str, dict[str, list[str]], dict[str, str]]] = []
        self.page = 0
        self.cancelled = False

    def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        assert method == "GET"
        parsed = urlsplit(url)
        query = parse_qs(parsed.query)
        self.calls.append((unquote(parsed.path), query, dict(kwargs.get("headers") or {})))
        if parsed.path == "/v1/jobs":
            return response([])
        if parsed.path == "/v1/vars":
            value = self.pages[min(self.page, len(self.pages) - 1)]
            self.page += 1
            assert self.page <= 5, "pagination must stop on repeated cursors"
            return value
        key = (query["namespace"][0], unquote(parsed.path.removeprefix("/v1/var/")))
        return self.details[key]


def run(pool: Pool, **options: Any) -> dict[str, Any]:
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=4646,
        args=SimpleNamespace(**{"discover": True, "discover_time": 30, "namespace": "default", **options}),
        credential=SimpleNamespace(token="own-token"),
        lifecycle_state=SimpleNamespace(http=pool),
        cancelled=lambda: pool.cancelled,
    )
    return actions.data_record(
        ctx, {"api_endpoint": "http://qa.invalid", "status": "valid_credentials", "token_valid": True}
    )


def rows(result: dict[str, Any]) -> dict[str, Any]:
    return {row["id"]: row for row in result["content_discovery"]["sources"]}


def variable(path: str = "app/config", namespace: str = "default", **changes: Any) -> dict[str, Any]:
    return {"Namespace": namespace, "Path": path, "Items": {"password": SECRET}, **changes}


def test_variable_items_are_scanned_with_exact_identity_and_same_actor() -> None:
    pool = Pool(
        [response([{"Namespace": "default", "Path": "app/config", "password": "metadata-only-not-content!42"}])],
        {("default", "app/config"): response(variable())},
    )
    result = run(pool)
    sources = rows(result)
    assert sources["nomad.variable_catalog_pages"]["read"] == 1
    assert sources["nomad.variable_items"]["read"] == 1
    assert sources["nomad.variable_items"]["complete"] is True
    assert result["token_valid"] is True and result["status"] == "valid_credentials"
    finding = next(item for item in result["content_discovery"]["findings"] if item["value"] == SECRET)
    assert "app/config" in finding["object_path"]
    assert all(item["value"] != "metadata-only-not-content!42" for item in result["content_discovery"]["findings"])
    assert all(headers.get("X-Nomad-Token") == "own-token" for _, _, headers in pool.calls)


def test_empty_catalogue_does_not_invent_variable_read_permission() -> None:
    result = run(Pool([response([])], {}))
    sources = rows(result)
    assert sources["nomad.variable_catalog_pages"]["read"] == 1
    assert sources["nomad.variable_catalog_pages"]["complete"] is True
    assert sources["nomad.variable_items"]["requested"] == 0
    assert sources["nomad.variable_items"]["read"] == 0
    assert sources["nomad.variable_items"]["complete"] is False
    assert result["content_discovery"]["status"] == "complete"


@pytest.mark.parametrize("items", [{}, {"password": SECRET}])
def test_empty_and_populated_items_are_valid_reads(items: dict[str, str]) -> None:
    result = run(
        Pool(
            [response([{"Namespace": "default", "Path": "app"}])],
            {("default", "app"): response(variable("app", Items=items))},
        )
    )
    assert rows(result)["nomad.variable_items"]["read"] == 1
    assert rows(result)["nomad.variable_items"]["complete"] is True


@pytest.mark.parametrize(
    "bad", [{"Items": False}, {"Items": []}, {"Items": {"password": 42}}, {"Path": "foreign"}, {"Namespace": "other"}]
)
def test_malformed_or_foreign_detail_is_not_read_or_scanned(bad: dict[str, Any]) -> None:
    result = run(
        Pool(
            [response([{"Namespace": "default", "Path": "app"}])],
            {("default", "app"): response(variable("app", **bad))},
        )
    )
    source = rows(result)["nomad.variable_items"]
    assert source["read"] == 0 and source["complete"] is False
    assert not result["content_discovery"]["findings"]
    assert result["content_discovery"]["status"] == "partial"


@pytest.mark.parametrize("status", [401, 403, 404, 405, 429, 503])
def test_detail_failures_keep_auth_history_and_exact_source_evidence(status: int) -> None:
    result = run(
        Pool(
            [response([{"Namespace": "default", "Path": "app"}])],
            {("default", "app"): response({"error": "unavailable"}, status)},
        )
    )
    source = rows(result)["nomad.variable_items"]
    assert source["read"] == 0 and source["complete"] is False
    assert source["denied"] == int(status in {401, 403})
    assert source["unsupported"] is (status in {404, 405})
    assert result["token_valid"] is True and result["status"] == "valid_credentials"


@pytest.mark.parametrize("incomplete", ["error", "truncated"])
def test_incomplete_detail_never_scans_even_closed_secret(incomplete: str) -> None:
    kwargs = {"error": "reset after body"} if incomplete == "error" else {"truncated": True}
    result = run(
        Pool(
            [response([{"Namespace": "default", "Path": "app"}])],
            {("default", "app"): response(variable("app"), **kwargs)},
        )
    )
    assert rows(result)["nomad.variable_items"]["read"] == 0
    assert not result["content_discovery"]["findings"]


def test_pagination_is_disk_deduplicated_and_completed_prefix_survives_failure() -> None:
    first = response([{"Namespace": "default", "Path": "app"}])
    first.headers["X-Nomad-NextToken"] = "cursor"
    pool = Pool([first, response({"error": "late denied"}, 403)], {("default", "app"): response(variable("app"))})
    result = run(pool)
    sources = rows(result)
    assert sources["nomad.variable_catalog_pages"]["read"] == 1
    assert sources["nomad.variable_catalog_pages"]["denied"] == 1
    assert sources["nomad.variable_catalog_pages"]["complete"] is False
    assert sources["nomad.variable_items"]["read"] == 1
    assert sources["nomad.variable_items"]["complete"] is False
    assert any(item["value"] == SECRET for item in result["content_discovery"]["findings"])
    assert result["job_discovery_partial"] is False


def test_repeated_cursor_and_duplicate_metadata_never_repeat_detail() -> None:
    page = response([{"Namespace": "default", "Path": "app"}] * 2)
    page.headers["X-Nomad-NextToken"] = "cursor"
    pool = Pool([page, page], {("default", "app"): response(variable("app"))})
    result = run(pool)
    assert sum(path.startswith("/v1/var/") for path, _, _ in pool.calls) == 1
    assert pool.page == 2
    assert result["content_discovery"]["status"] == "partial"


def test_later_valid_page_cannot_hide_an_earlier_invalid_catalogue_row() -> None:
    first = response([False])
    first.headers["X-Nomad-NextToken"] = "next"
    result = run(Pool([first, response([])], {}))
    assert rows(result)["nomad.variable_catalog_pages"]["complete"] is False
    assert result["content_discovery"]["status"] == "partial"


def test_legacy_internal_job_does_not_expand_to_namespace_wide_variables() -> None:
    pool = Pool([response([])], {})
    result = run(pool, job="selected")
    assert not any(path == "/v1/vars" for path, _, _ in pool.calls)
    assert rows(result)["nomad.variable_catalog_pages"]["requested"] == 0
    assert rows(result)["nomad.variable_items"]["requested"] == 0
    assert result["content_discovery"]["status"] == "complete"
    assert result["content_discovery"]["partial_reasons"] == []


@pytest.mark.parametrize(
    "bad_row",
    [{"Namespace": "foreign", "Path": "app"}, {"Namespace": "default", "Path": "../app"}, {"Path": "app"}, False],
)
def test_invalid_catalogue_rows_never_widen_scope_and_preserve_valid_rows(bad_row: Any) -> None:
    pool = Pool(
        [response([{"Namespace": "default", "Path": "app"}, bad_row])], {("default", "app"): response(variable("app"))}
    )
    result = run(pool)
    assert rows(result)["nomad.variable_items"]["read"] == 1
    assert sum(path.startswith("/v1/var/") for path, _, _ in pool.calls) == 1
    assert result["content_discovery"]["status"] == "partial"


def test_explicit_all_namespaces_reads_each_exact_row_identity() -> None:
    pool = Pool(
        [response([{"Namespace": ns, "Path": "app"} for ns in ("default", "team")])],
        {(ns, "app"): response(variable("app", namespace=ns)) for ns in ("default", "team")},
    )
    result = run(pool, namespace="*")
    assert rows(result)["nomad.variable_items"]["read"] == 2
    assert [query["namespace"][0] for path, query, _ in pool.calls if path.startswith("/v1/var/")] == [
        "default",
        "team",
    ]


@pytest.mark.parametrize("status", [401, 403, 404, 429, 503])
def test_catalogue_error_is_not_an_empty_success(status: int) -> None:
    pool = Pool([response([], status)], {})
    result = run(pool)
    source = rows(result)["nomad.variable_catalog_pages"]
    assert source["read"] == 0 and source["complete"] is False
    assert source["denied"] == int(status in {401, 403})
    assert rows(result)["nomad.variable_items"]["requested"] == 0
    assert result["content_discovery"]["status"] == "partial"


class StreamPool(Pool):
    def request_stream(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        item = self.request(method, url, headers=kwargs["headers"])
        assert kwargs["allow_cross_origin_redirects"] is False
        kwargs["on_response"](item.status, item.headers)
        for offset in range(0, len(item.body), 16_384):
            kwargs["on_chunk"](item.body[offset : offset + 16_384])
        return HttpResponse(item.status, b"", item.headers, error=item.error, truncated=item.truncated)


def test_streamed_catalogue_larger_than_buffered_http_portion_is_fully_traversed() -> None:
    metadata = {"Namespace": "default", "Path": "app", "unrelated_metadata": "x" * (5 * 1024 * 1024)}
    pool = StreamPool([response([metadata])], {("default", "app"): response(variable("app"))})
    result = run(pool)
    assert rows(result)["nomad.variable_catalog_pages"]["complete"] is True
    assert rows(result)["nomad.variable_items"]["read"] == 1
    assert [item["value"] for item in result["content_discovery"]["findings"]] == [SECRET]


@pytest.mark.parametrize("incomplete", ["error", "truncated"])
def test_streamed_detail_still_requires_terminal_response_completion(incomplete: str) -> None:
    kwargs = {"error": "reset after complete JSON"} if incomplete == "error" else {"truncated": True}
    pool = StreamPool(
        [response([{"Namespace": "default", "Path": "app"}])], {("default", "app"): response(variable("app"), **kwargs)}
    )
    result = run(pool)
    assert rows(result)["nomad.variable_items"]["read"] == 0
    assert not result["content_discovery"]["findings"]


def test_non_discover_has_no_variable_requests_or_source_changes() -> None:
    pool = Pool([response([])], {})
    result = run(pool, discover=False)
    assert pool.calls == []
    assert "content_discovery" not in result


@pytest.mark.parametrize("streamed", [False, True])
def test_incomplete_denial_is_not_counted_as_proven_acl_denial(streamed: bool) -> None:
    pool_type = StreamPool if streamed else Pool
    pool = pool_type(
        [response([{"Namespace": "default", "Path": "app"}])],
        {("default", "app"): response({}, 403, error="reset during rejection")},
    )
    result = run(pool)
    assert rows(result)["nomad.variable_items"]["denied"] == 0
    assert rows(result)["nomad.variable_items"]["read"] == 0


def test_cancellation_preserves_completed_read_and_closes_frontier(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[Any] = []
    frontiers: list[Any] = []

    class Collector(actions.DiscoveryCollector):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            captured.append(self)

        def add(self, path: Any, value: Any, **kwargs: Any) -> bool:
            success = super().add(path, value, **kwargs)
            if str(path).startswith("variables."):
                pool.cancelled = True
            return success

    class Frontier(actions.DiscoveryFrontier):
        def __init__(self) -> None:
            super().__init__()
            frontiers.append(self)

    monkeypatch.setattr(actions, "DiscoveryCollector", Collector)
    monkeypatch.setattr(actions, "DiscoveryFrontier", Frontier)
    pool = Pool(
        [response([{"Namespace": "default", "Path": "app"}, {"Namespace": "default", "Path": "later"}])],
        {("default", "app"): response(variable("app"))},
    )
    with pytest.raises(NestedSchedulerCancelled):
        run(pool)
    result = captured[0].result()
    sources = {row["id"]: row for row in result["sources"]}
    assert sources["nomad.variable_items"]["read"] == 1
    assert sources["nomad.variable_catalog_pages"]["complete"] is False
    assert sources["nomad.variable_items"]["complete"] is False
    assert [item["value"] for item in result["findings"]] == [SECRET]
    assert all(frontier._closed for frontier in frontiers)
    assert not any(path.endswith("/later") for path, _, _ in pool.calls)
