"""Core service configuration reads share discovery evidence and deadlines."""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from hashlib import sha256
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.elastic import actions
from redposture_core.modules.elastic.discover import (
    DiscoverEngine,
    DiscoverOptions,
    DiscoverRequest,
    DiscoverResponse,
)
from redposture_core.scheduler import NestedSchedulerCancelled


def response(payload: Any, *, status: int = 200, error: str | None = None, truncated: bool = False) -> DiscoverResponse:
    return DiscoverResponse(status, json.dumps(payload).encode(), error=error, truncated=truncated)


def configuration_request(paths: list[str]) -> Any:
    def request(item: DiscoverRequest) -> DiscoverResponse:
        paths.append(item.path)
        if item.path.startswith("/_resolve/index/"):
            return response(
                {
                    "indices": [
                        {"name": "selected", "attributes": ["open"]},
                        {"name": "closed", "attributes": ["closed"]},
                    ],
                    "aliases": [],
                    "data_streams": [],
                }
            )
        if item.path.startswith("/selected/_mapping"):
            return response({"selected": {"mappings": {"properties": {}}}})
        if item.path.startswith("/selected/_settings"):
            return response({"selected": {"settings": {}}})
        if item.path.startswith("/selected/_alias"):
            return response(
                {"selected": {"aliases": {"restricted": {"filter": {"term": {"password": "qa-alias-secret-19"}}}}}}
            )
        if item.path.startswith("/_cluster/settings"):
            return response({"persistent": {}, "transient": {}})
        if item.path.startswith("/_nodes/settings"):
            return response({"_nodes": {"total": 1, "successful": 1, "failed": 0}, "nodes": {"node": {"settings": {}}}})
        if item.path == "/_index_template":
            return response({"index_templates": []})
        if item.path == "/_component_template":
            return response({"component_templates": []})
        if item.path in {"/_template", "/_ingest/pipeline"}:
            return response({})
        if item.path == "/_snapshot":
            return response({"repository": {"type": "url", "settings": {"password": "qa-repository-secret-19"}}})
        if item.path == "/_ilm/policy":
            return response({"lifecycle": {"policy": {"phases": {}, "_meta": {"password": "qa-lifecycle-secret-19"}}}})
        if item.path == "/_slm/policy":
            return response(
                {"snapshot-policy": {"policy": {"config": {"metadata": {"password": "qa-snapshot-policy-secret-19"}}}}}
            )
        if item.path == "/_cluster/state/metadata?filter_path=metadata.stored_scripts":
            return response(
                {
                    "metadata": {
                        "stored_scripts": {
                            "stored-script": {"lang": "mustache", "source": 'password="qa-stored-script-secret-19"'}
                        }
                    }
                }
            )
        if item.path in {"/_security/user", "/_plugins/_security/api/internalusers"}:
            return response({"qa-user": {"roles": [], "metadata": {"password": "qa-user-metadata-secret-19"}}})
        if item.path in {"/_security/role", "/_plugins/_security/api/roles"}:
            return response({"qa-role": {"cluster": [], "metadata": {"password": "qa-role-metadata-secret-19"}}})
        if item.path in {"/_security/role_mapping", "/_plugins/_security/api/rolesmapping"}:
            return response({"qa-mapping": {"roles": [], "metadata": {"password": "qa-mapping-metadata-secret-19"}}})
        if "_search" in item.path:
            return response(
                {
                    "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []},
                    "_shards": {"total": 1, "successful": 1, "failed": 0},
                }
            )
        if "_pit" in item.path:
            return response({"error": {"type": "no_handler_found", "reason": "fixture has no PIT"}}, status=404)
        raise AssertionError(f"unplanned config request {item.method} {item.path}")

    return request


@pytest.mark.parametrize("vendor", ["elasticsearch", "opensearch", "compatible"])
def test_run_reads_named_core_configurations_and_index_scoped_aliases(vendor: str) -> None:
    paths: list[str] = []
    report = DiscoverEngine(configuration_request(paths), vendor=vendor).run()
    expected = {
        "index_aliases": ("qa-alias-secret-19", "selected/_alias", "/aliases/restricted/filter/term/password"),
        "snapshot_repositories": ("qa-repository-secret-19", "repository", "/settings/password"),
        "stored_scripts": ("qa-stored-script-secret-19", "stored-script", "/source"),
        "security_users": ("qa-user-metadata-secret-19", "qa-user", "/metadata/password"),
        "security_roles": ("qa-role-metadata-secret-19", "qa-role", "/metadata/password"),
        "security_role_mappings": ("qa-mapping-metadata-secret-19", "qa-mapping", "/metadata/password"),
    }
    if vendor != "opensearch":
        expected.update(
            lifecycle_policies=("qa-lifecycle-secret-19", "lifecycle", "/policy/_meta/password"),
            snapshot_lifecycle_policies=(
                "qa-snapshot-policy-secret-19",
                "snapshot-policy",
                "/policy/config/metadata/password",
            ),
        )
    findings = list(report.findings)
    assert {f.value for f in findings} == {value for value, _, _ in expected.values()}
    for source, (value, obj, pointer) in expected.items():
        finding = next(f for f in findings if f.value == value)
        assert any(
            location.source_kind == source and location.object == obj and location.path == pointer
            for location in finding.locations
        )
        ledger = next(row for row in report.coverage.sources if row["id"] == "elastic." + source)
        assert ledger["implemented"] is True and ledger["requested"] == 1
        assert ledger["read"] == 1 and ledger["complete"] is True
    assert "/selected/_alias?expand_wildcards=open,hidden" in paths
    assert not any("closed/" in path or path.startswith("/_alias") for path in paths)
    assert all("_snapshot/" not in path for path in paths)  # Repository definitions, no snapshot contents.
    if vendor == "opensearch":
        assert "/_ilm/policy" not in paths and "/_slm/policy" not in paths
        for name in ("lifecycle_policies", "snapshot_lifecycle_policies"):
            ledger = next(row for row in report.coverage.sources if row["id"] == "elastic." + name)
            assert ledger["implemented"] is False and ledger["requested"] == 0 and ledger["read"] == 0


@pytest.mark.parametrize(
    "source,path",
    [
        ("snapshot_repositories", "/_snapshot"),
        ("lifecycle_policies", "/_ilm/policy"),
        ("snapshot_lifecycle_policies", "/_slm/policy"),
    ],
)
@pytest.mark.parametrize(
    "status,state",
    [(401, "denied"), (403, "denied"), (404, "unsupported"), (405, "unsupported"), (429, "error"), (503, "error")],
)
def test_configuration_failure_keeps_access_separate_from_unsupported(
    source: str, path: str, status: int, state: str
) -> None:
    reason = "full configuration response reason " * 40
    engine = DiscoverEngine(
        lambda _item: response({"error": {"type": "fixture_error", "reason": reason}}, status=status)
    )
    engine._scan_remote_surface(source, path)
    surface = engine.coverage.surfaces[source]
    ledger = next(row for row in engine.source_manifest.result() if row["id"] == "elastic." + source)
    assert surface.status == state and surface.error == reason
    assert ledger["complete"] is False and ledger["read"] == 0
    assert ledger["denied"] == int(status in {401, 403})
    assert ledger["unsupported"] is (status in {404, 405})
    assert not engine.accumulator.findings()


@pytest.mark.parametrize("error,truncated", [("connection reset after complete object", False), (None, True)])
def test_partial_config_keeps_completed_finding_but_not_complete_source(error: str | None, truncated: bool) -> None:
    engine = DiscoverEngine(
        lambda _item: response(
            {"repository": {"settings": {"password": "qa-completed-config-secret-19"}}},
            error=error,
            truncated=truncated,
        )
    )
    engine._scan_remote_surface("snapshot_repositories", "/_snapshot")
    assert [finding.value for finding in engine.accumulator.findings()] == ["qa-completed-config-secret-19"]
    surface = engine.coverage.surfaces["snapshot_repositories"]
    ledger = next(row for row in engine.source_manifest.result() if row["id"] == "elastic.snapshot_repositories")
    assert surface.status != "complete" and ledger["complete"] is False
    assert ledger["denied"] == 0 and ledger["unsupported"] is False
    if error:
        assert surface.error == error


def test_node_settings_partial_node_failure_retains_read_nodes_and_full_reason() -> None:
    failure = {"type": "failed_node_exception", "reason": "missing settings node " * 60}
    engine = DiscoverEngine(
        lambda _item: response(
            {
                "_nodes": {"total": 2, "successful": 1, "failed": 1, "failures": [failure]},
                "nodes": {"completed-node": {"settings": {"password": "qa-read-node-secret-19"}}},
            }
        )
    )
    engine._scan_remote_surface("node_settings", "/_nodes/settings?flat_settings=false")
    assert [f.value for f in engine.accumulator.findings()] == ["qa-read-node-secret-19"]
    surface = engine.coverage.surfaces["node_settings"]
    ledger = next(row for row in engine.source_manifest.result() if row["id"] == "elastic.node_settings")
    assert surface.status == "partial" and ledger["complete"] is False
    assert surface.error_detail is not None and surface.error_detail["failures"] == [failure]


def test_named_repository_reader_emits_before_fetching_later_mapping_objects() -> None:
    emitted: list[Any] = []

    class Repositories(Mapping[str, Any]):
        def __iter__(self) -> Iterator[str]:
            return iter(("first", "later"))

        def __len__(self) -> int:
            return 2

        def __getitem__(self, key: str) -> Any:
            if key == "later":
                assert emitted, "repository catalogue materialized before first completed finding"
            return {"type": "url", "settings": {"password": "qa-" + key + "-repository-secret-19"}}

    engine = DiscoverEngine(
        lambda _item: DiscoverResponse(200, b"", parsed_payload=Repositories()), on_finding=emitted.append
    )
    engine._scan_remote_surface("snapshot_repositories", "/_snapshot")
    assert len(emitted) == 2
    assert {location.object for finding in engine.accumulator.findings() for location in finding.locations} == {
        "first",
        "later",
    }


def test_config_cancel_marks_requested_source_incomplete_without_replay() -> None:
    calls: list[str] = []

    def cancelled(item: DiscoverRequest) -> DiscoverResponse:
        calls.append(item.path)
        raise NestedSchedulerCancelled("fixture cancellation")

    engine = DiscoverEngine(cancelled)
    with pytest.raises(NestedSchedulerCancelled):
        engine._scan_remote_surface("snapshot_repositories", "/_snapshot")
    assert calls == ["/_snapshot"]
    ledger = next(row for row in engine.source_manifest.result() if row["id"] == "elastic.snapshot_repositories")
    assert ledger["requested"] == 1 and ledger["read"] == 0 and ledger["complete"] is False


def test_new_config_requests_stop_at_shared_deadline() -> None:
    paths: list[str] = []
    clock = [0.0]
    original = configuration_request(paths)

    def request(item: DiscoverRequest) -> DiscoverResponse:
        result = original(item)
        if item.path == "/_snapshot":
            clock[0] = 901.0
        return result

    engine = DiscoverEngine(request, options=DiscoverOptions(max_seconds=900), monotonic=lambda: clock[0])
    engine.run()
    assert "/_snapshot" in paths
    assert "/_ilm/policy" not in paths and "/_slm/policy" not in paths
    assert engine.coverage.timed_out is True


@pytest.mark.parametrize("status", [401, 403, 429, 503])
def test_security_discovery_never_falls_back_after_denial_or_server_failure(status: int) -> None:
    paths: list[str] = []
    original = configuration_request(paths)

    def request(item: DiscoverRequest) -> DiscoverResponse:
        if item.path == "/_security/user":
            paths.append(item.path)
            return response({"error": {"reason": "current actor cannot read native users"}}, status=status)
        return original(item)

    engine = DiscoverEngine(request, vendor="compatible")
    report = engine.run()
    assert "/_security/user" in paths
    assert "/_plugins/_security/api/internalusers" not in paths
    assert "qa-user-metadata-secret-19" not in {finding.value for finding in report.findings}
    surface = report.coverage.surfaces["security_users"]
    assert surface.status == ("denied" if status in {401, 403} else "error")


def test_compatible_security_fallback_occurs_only_for_unsupported_api() -> None:
    paths: list[str] = []
    original = configuration_request(paths)

    def request(item: DiscoverRequest) -> DiscoverResponse:
        if item.path.startswith("/_security/"):
            paths.append(item.path)
            return response({"error": "unsupported route"}, status=404)
        return original(item)

    report = DiscoverEngine(request, vendor="compatible").run()
    for source, first, fallback in [
        ("security_users", "/_security/user", "/_plugins/_security/api/internalusers"),
        ("security_roles", "/_security/role", "/_plugins/_security/api/roles"),
        ("security_role_mappings", "/_security/role_mapping", "/_plugins/_security/api/rolesmapping"),
    ]:
        assert paths.index(first) < paths.index(fallback)
        row = next(r for r in report.coverage.sources if r["id"] == "elastic." + source)
        assert row["requested"] == 1 and row["read"] == 1 and row["complete"] is True


def test_stored_script_filter_never_scans_unrequested_cluster_metadata() -> None:
    payload = {
        "metadata": {
            "stored_scripts": {"script": {"lang": "mustache", "source": 'password="qa-stored-script-secret-19"'}},
            "unrequested": {"password": "do-not-scan-unfiltered-state"},
        }
    }
    engine = DiscoverEngine(lambda _item: response(payload))
    engine._scan_remote_surface("stored_scripts", "/_cluster/state/metadata?filter_path=metadata.stored_scripts")
    assert [finding.value for finding in engine.accumulator.findings()] == ["qa-stored-script-secret-19"]
    assert engine.accumulator.findings()[0].locations[0].object == "script"


def test_repository_larger_than_http_portion_preserves_full_value_and_object_path() -> None:
    from urllib.parse import urlsplit

    secret = "Qa0Z1x2T3q4V5u6" * 900_000 + "-config-secret-tail"
    payload = json.dumps({"large-repository": {"type": "url", "settings": {"password": secret}}}).encode()
    assert len(payload) > 10 * 1024 * 1024
    streamed: list[str] = []

    class Pool:
        def request(self, _method: str, url: str, **kwargs: Any) -> Any:
            path = urlsplit(url).path
            value = (
                payload if path == "/_snapshot" else b'{"indices":[]}' if path.startswith("/_resolve/index") else b"{}"
            )
            cap = int(kwargs["response_size_cap"])
            return SimpleNamespace(status=200, body=value[:cap], headers={}, error=None, truncated=len(value) > cap)

        def request_stream(self, method: str, url: str, **kwargs: Any) -> Any:
            assert method == "GET" and urlsplit(url).path == "/_snapshot"
            streamed.append(url)
            for offset in range(0, len(payload), 65_536):
                kwargs["on_chunk"](payload[offset : offset + 65_536])
            return SimpleNamespace(status=200, headers={}, error=None, truncated=False)

    report = actions._collect_discover_report(
        "127.0.0.1",
        9200,
        1.0,
        scheme="http",
        insecure=False,
        ca_file=None,
        auth_headers={},
        vendor="elasticsearch",
        http_pool=Pool(),
    )
    assert len(streamed) == 1
    findings = list(report.findings)
    assert len(findings) == 1 and isinstance(findings[0].value, DiskBackedText)
    assert findings[0].value.digest == sha256(secret.encode()).hexdigest()
    assert findings[0].locations[0].object == "large-repository"
    assert findings[0].locations[0].path == "/settings/password"
    assert report.coverage.surfaces["snapshot_repositories"].status == "complete"


def test_alias_read_error_keeps_completed_value_without_complete_source() -> None:
    paths: list[str] = []
    original = configuration_request(paths)

    def request(item: DiscoverRequest) -> DiscoverResponse:
        result = original(item)
        if "/_alias" in item.path:
            return DiscoverResponse(result.status, result.payload, error="alias connection reset after complete value")
        return result

    report = DiscoverEngine(request).run()
    assert "qa-alias-secret-19" in {finding.value for finding in report.findings}
    row = next(item for item in report.coverage.sources if item["id"] == "elastic.index_aliases")
    assert row["complete"] is False
    assert report.coverage.surfaces["index_aliases"].error == "alias connection reset after complete value"


def test_cancel_after_first_repository_retains_completed_finding_and_read_count() -> None:
    class CancelledRepositories(Mapping[str, Any]):
        def __len__(self) -> int:
            return 2

        def __iter__(self) -> Iterator[str]:
            return iter(("first", "cancelled"))

        def __getitem__(self, key: str) -> Any:
            if key == "cancelled":
                raise NestedSchedulerCancelled("cancelled after completed repository")
            return {"type": "url", "settings": {"password": "qa-completed-repository-secret-19"}}

    engine = DiscoverEngine(lambda _item: DiscoverResponse(200, b"", parsed_payload=CancelledRepositories()))
    with pytest.raises(NestedSchedulerCancelled):
        engine._scan_remote_surface("snapshot_repositories", "/_snapshot")
    assert [finding.value for finding in engine.accumulator.findings()] == ["qa-completed-repository-secret-19"]
    row = next(item for item in engine.source_manifest.result() if item["id"] == "elastic.snapshot_repositories")
    assert row["read"] == 1 and row["complete"] is False


@pytest.mark.parametrize(
    "source,path", [("security_users", "/_security/user"), ("snapshot_repositories", "/_snapshot")]
)
def test_named_configuration_array_is_not_a_proven_collection(source: str, path: str) -> None:
    engine = DiscoverEngine(lambda _item: response([{"password": "malformed-config-secret"}]))
    engine._scan_remote_surface(source, path)
    row = next(item for item in engine.source_manifest.result() if item["id"] == "elastic." + source)
    assert row["read"] == 0 and row["complete"] is False
    assert engine.coverage.surfaces[source].status != "complete"
    assert not engine.accumulator.findings()


def typed_configuration_rows(source: str, rows: dict[str, Any]) -> dict[str, Any]:
    if source == "stored_scripts":
        return {"metadata": {"stored_scripts": rows}}
    if source == "node_settings":
        return {"_nodes": {"total": len(rows), "successful": len(rows), "failed": 0}, "nodes": rows}
    return rows


def typed_configuration_object(source: str) -> dict[str, Any]:
    value = "qa-valid-prefix-config-secret-19"
    if source == "stored_scripts":
        return {"lang": "mustache", "source": json.dumps({"password": value})}
    return {"settings" if source == "node_settings" else "metadata": {"password": value}}


@pytest.mark.parametrize("source", ["security_users", "stored_scripts", "node_settings"])
@pytest.mark.parametrize("invalid", [False, None, ["malformed"], "malformed"])
def test_mixed_config_row_types_keep_valid_prefix_but_never_complete_source(source: str, invalid: Any) -> None:
    payload = typed_configuration_rows(source, {"valid": typed_configuration_object(source), "broken": invalid})
    engine = DiscoverEngine(lambda _item: response(payload))
    engine._scan_remote_surface(source, "/fixture/config")
    assert [finding.value for finding in engine.accumulator.findings()] == ["qa-valid-prefix-config-secret-19"]
    row = next(item for item in engine.source_manifest.result() if item["id"] == "elastic." + source)
    assert row["read"] == 1 and row["complete"] is False
    assert row["denied"] == 0 and row["unsupported"] is False
    surface = engine.coverage.surfaces[source]
    assert surface.objects_attempted == 2 and surface.objects_scanned == 1
    assert surface.status == "partial" and surface.error is not None and "broken" in surface.error


@pytest.mark.parametrize("failed", [True, False, -1, "0", 0.0, None])
def test_invalid_present_node_failure_count_is_not_zero_or_complete(failed: Any) -> None:
    payload = typed_configuration_rows("node_settings", {"valid": typed_configuration_object("node_settings")})
    payload["_nodes"]["failed"] = failed
    engine = DiscoverEngine(lambda _item: response(payload))
    engine._scan_remote_surface("node_settings", "/_nodes/settings")
    assert [finding.value for finding in engine.accumulator.findings()] == ["qa-valid-prefix-config-secret-19"]
    row = next(item for item in engine.source_manifest.result() if item["id"] == "elastic.node_settings")
    assert row["read"] == 1 and row["complete"] is False
    assert engine.coverage.surfaces["node_settings"].status == "partial"


@pytest.mark.parametrize("source", ["security_users", "stored_scripts", "node_settings"])
def test_empty_configuration_object_stays_valid_completed_response(source: str) -> None:
    engine = DiscoverEngine(lambda _item: response({}))
    engine._scan_remote_surface(source, "/fixture/config")
    row = next(item for item in engine.source_manifest.result() if item["id"] == "elastic." + source)
    assert row["read"] == 1 and row["complete"] is True
    assert not engine.accumulator.findings()


@pytest.mark.parametrize("source", ["security_users", "stored_scripts", "node_settings"])
def test_all_invalid_config_rows_do_not_fall_back_to_completed_container(source: str) -> None:
    engine = DiscoverEngine(lambda _item: response(typed_configuration_rows(source, {"broken": False})))
    engine._scan_remote_surface(source, "/fixture/config")
    row = next(item for item in engine.source_manifest.result() if item["id"] == "elastic." + source)
    assert row["read"] == 0 and row["complete"] is False
    assert engine.coverage.surfaces[source].objects_attempted == 1
    assert not engine.accumulator.findings()


@pytest.mark.parametrize("source", ["security_users", "node_settings"])
def test_config_shape_or_node_failure_never_overwrites_full_transport_cause(source: str) -> None:
    payload = typed_configuration_rows(source, {"valid": typed_configuration_object(source)})
    if source == "node_settings":
        failure = {"type": "failed_node_exception", "reason": "full native failure " * 40}
        payload["_nodes"].update(failed=1, failures=[failure])
    else:
        payload["broken"] = False
    reason = "connection reset with complete first configuration " * 60
    engine = DiscoverEngine(lambda _item: response(payload, error=reason))
    engine._scan_remote_surface(source, "/fixture/config")
    surface = engine.coverage.surfaces[source]
    assert surface.status == "error" and surface.error is not None and reason in surface.error
    assert surface.error_detail is not None and surface.error_detail["reason"] == reason
    if source == "node_settings":
        assert surface.error_detail["failures"] == [failure]
    row = next(item for item in engine.source_manifest.result() if item["id"] == "elastic." + source)
    assert row["read"] == 1 and row["complete"] is False


@pytest.mark.parametrize("source", ["index_templates", "component_templates"])
def test_mixed_template_rows_do_not_silently_skip_invalid_items(source: str) -> None:
    item = {"name": "valid", "template": {"settings": {"password": "qa-template-prefix-secret-19"}}}
    engine = DiscoverEngine(lambda _item: response({source: [item, False]}))
    engine._scan_remote_surface(source, "/fixture/templates")
    assert [finding.value for finding in engine.accumulator.findings()] == ["qa-template-prefix-secret-19"]
    row = next(item for item in engine.source_manifest.result() if item["id"] == "elastic." + source)
    assert row["read"] == 1 and row["complete"] is False
    assert engine.coverage.surfaces[source].objects_attempted == 2


@pytest.mark.parametrize("field", ["_nodes", "nodes"])
@pytest.mark.parametrize("invalid", [False, []])
def test_malformed_node_collection_or_header_preserves_only_valid_node_prefix(field: str, invalid: Any) -> None:
    payload = typed_configuration_rows("node_settings", {"valid": typed_configuration_object("node_settings")})
    payload[field] = invalid
    engine = DiscoverEngine(lambda _item: response(payload))
    engine._scan_remote_surface("node_settings", "/_nodes/settings")
    row = next(item for item in engine.source_manifest.result() if item["id"] == "elastic.node_settings")
    assert row["read"] == (1 if field == "_nodes" else 0)
    assert row["complete"] is False
    findings = list(engine.accumulator.findings())
    assert len(findings) == int(field == "_nodes")


@pytest.mark.parametrize("source", ["node_settings", "cluster_settings"])
def test_known_configuration_response_requires_object_without_restricting_manual_api_arrays(source: str) -> None:
    engine = DiscoverEngine(lambda _item: response([]))
    engine._scan_remote_surface(source, "/fixture/settings")
    row = next(item for item in engine.source_manifest.result() if item["id"] == "elastic." + source)
    assert row["read"] == 0 and row["complete"] is False
    manual = DiscoverEngine(lambda _item: response([]))
    manual._scan_remote_surface("api_endpoint", "/fixture/selected-array")
    assert manual.coverage.surfaces["api_endpoint"].status == "complete"


def index_configuration_value(source: str, value: str) -> dict[str, Any]:
    if source == "mappings":
        return {"mappings": {"_meta": {"password": value}, "properties": {}}}
    if source == "index_aliases":
        return {"aliases": {"qa-alias": {"filter": {"term": {"password": value}}}}}
    return {"settings": {"index": {"password": value}}}


def scan_index_configuration(engine: DiscoverEngine, source: str, payload: dict[str, Any]) -> None:
    if source == "mappings":
        from redposture_core.modules.elastic.discover import _extract_mapping_configuration

        engine._scan_configuration(
            "mapping_configuration",
            _extract_mapping_configuration(payload),
            object_name="_mapping",
            source_kind="mapping_configuration",
        )
    else:
        for index, value in payload.items():
            engine._scan_configuration(
                source, value, object_name=index, source_kind=source, index=index, count_object=False
            )


@pytest.mark.parametrize(
    "source,suffix", [("mappings", "_mapping"), ("index_settings", "_settings"), ("index_aliases", "_alias")]
)
@pytest.mark.parametrize("invalid", [False, []])
def test_mixed_index_resource_rows_keep_valid_value_and_partial_read_count(
    source: str, suffix: str, invalid: Any
) -> None:
    requests: list[str] = []
    value = "qa-valid-index-config-secret-19"

    def request(item: DiscoverRequest) -> DiscoverResponse:
        requests.append(item.path)
        return response({"valid": index_configuration_value(source, value), "broken": invalid})

    engine = DiscoverEngine(request)
    payload = engine._fetch_index_resource(["valid", "broken"], suffix=suffix, surface_name=source)
    scan_index_configuration(engine, source, payload)
    assert [finding.value for finding in engine.accumulator.findings()] == [value]
    row = next(item for item in engine.source_manifest.result() if item["id"] == "elastic." + source)
    assert row["read"] == 1 and row["complete"] is False
    assert row["denied"] == 0 and row["unsupported"] is False
    assert set(payload) == {"valid"}
    assert len(requests) == 1  # Malformed known rows are not replayed as omitted indices.


@pytest.mark.parametrize(
    "source,suffix", [("mappings", "_mapping"), ("index_settings", "_settings"), ("index_aliases", "_alias")]
)
def test_index_resource_never_merges_or_scans_foreign_unrequested_index(source: str, suffix: str) -> None:
    good, foreign = "qa-selected-index-config-secret-19", "qa-foreign-unrequested-config-secret-19"
    engine = DiscoverEngine(
        lambda _item: response(
            {"selected": index_configuration_value(source, good), "foreign": index_configuration_value(source, foreign)}
        )
    )
    payload = engine._fetch_index_resource(["selected"], suffix=suffix, surface_name=source)
    assert set(payload) == {"selected"}
    scan_index_configuration(engine, source, payload)
    assert [finding.value for finding in engine.accumulator.findings()] == [good]
    row = next(item for item in engine.source_manifest.result() if item["id"] == "elastic." + source)
    assert row["read"] == 1 and row["complete"] is True
