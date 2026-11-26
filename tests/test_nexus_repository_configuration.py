"""STATIC draft: not run; real Nexus discovery caller, controlled HTTP only."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from urllib.parse import quote

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.data_discovery import prepare_discovery_request
from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.nexus.discover import discover_repository_configuration
from redposture_core.modules.registry import actions, stage
from redposture_core.stage_runtime import AuditCommandPlan, AuditCommandRunner, AuditCredentialRun
from redposture_core.storage_discovery import DiscoveryCollector, discover_registry_sources

PRIOR = {"status": "valid_credentials", "is_nexus": True, "is_registry": True, "probe_status": 404}
DETAIL = "/service/rest/v1/repositories/raw/proxy/qa"
SECRET = "qa-detail-before-cancel!42"


def repository(name: str = "qa", format: str = "raw", type: str = "proxy") -> dict[str, Any]:
    return {"name": name, "format": format, "type": type, "url": "http://unfollowed.invalid/repository/qa"}


def detail(name: str = "qa", format: str = "raw", type: str = "proxy") -> dict[str, Any]:
    return {"name": name, "format": format, "type": type, "proxy": {"remoteUrl": "https://upstream.invalid"}}


def model(
    monkeypatch: pytest.MonkeyPatch,
    *,
    payload: Any = None,
    status: int = 200,
    error: str | None = None,
    headers: dict[str, str] | None = None,
    selector: dict[str, Any] | None = None,
    repo: dict[str, Any] | None = None,
    empty_catalogue: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    selected = repository() if repo is None else repo
    result = detail() if payload is None else payload
    calls: list[str] = []
    expected = "/service/rest/v1/repositories/" + ("maven" if selected["format"] == "maven2" else selected["format"])
    expected += "/" + selected["type"] + "/" + quote(selected["name"], safe="")

    def http(host: str, port: int, method: str, path: str, timeout: float, **kwargs: Any) -> Any:
        assert host == "qa.invalid" and port == 8081 and method == "GET"
        assert kwargs["headers"] == actions._auth_headers("qa_reader", "dummy-password", None)
        calls.append(path)
        if path == "/service/rest/v1/repositories":
            return 200, json.dumps([] if empty_catalogue else [selected, repository("other")]).encode(), {}, None
        if path.startswith("/service/rest/v1/components?"):
            return 200, b'{"items":[],"continuationToken":null}', {}, None
        assert path == expected, "No global export, alternate actor or speculative route allowed"
        body = result if isinstance(result, bytes) else json.dumps(result).encode()
        return status, body, headers or {}, error

    monkeypatch.setattr(actions, "_http_request", http)
    args = SimpleNamespace(discover_time=30, timeout=1, repository=selected["name"], asset=None, image=None, tag=None)
    for key, value in (selector or {}).items():
        setattr(args, key, value)
    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8081,
        args=args,
        credential=AuditCredentialRun(username="qa_reader", password="dummy-password", source="provided"),
    )
    collector = DiscoveryCollector("nexus", ctx, PRIOR)
    discover_registry_sources(ctx, PRIOR, collector, "nexus")
    return collector.result(), calls


def source(report: dict[str, Any]) -> dict[str, Any]:
    return next(item for item in report["sources"] if item["id"] == "nexus.repository_configuration")


def test_selected_repository_detail_is_new_source_same_actor_exact_full_value(monkeypatch: pytest.MonkeyPatch) -> None:
    value = detail()
    carrier = "https://qa:qa-detail-password@upstream.invalid/repo"
    value["proxy"]["remoteUrl"] = carrier
    report, calls = model(monkeypatch, payload=value)
    assert calls.count(DETAIL) == 1 and all("other" not in path for path in calls[1:])
    finding = next(item for item in report["findings"] if item["value"] == carrier)
    assert finding["object_path"].startswith("$.nexus/repository/qa/configuration")
    assert source(report)["read"] == 1 and source(report)["complete"] is True


@pytest.mark.parametrize("selector", [{"asset": "qa.env"}, {"image": "qa:tag"}, {"tag": "tag"}])
def test_narrow_content_selector_does_not_expand_to_repository_configuration(
    monkeypatch: pytest.MonkeyPatch, selector: dict[str, str]
) -> None:
    report, calls = model(monkeypatch, selector=selector)
    assert not any("/repositories/raw/" in path for path in calls)
    assert source(report)["requested"] == source(report)["read"] == 0
    assert source(report)["complete"] is False


def test_maven2_format_uses_pinned_maven_route_but_keeps_response_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    report, calls = model(monkeypatch, repo=repository(format="maven2"), payload=detail(format="maven2"))
    assert "/service/rest/v1/repositories/maven/proxy/qa" in calls
    assert source(report)["read"] == 1 and source(report)["complete"]


@pytest.mark.parametrize("status", [401, 403, 404, 429, 500])
def test_unread_detail_cannot_prove_read_or_recover_denial_body_secret(
    monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    report, _ = model(monkeypatch, status=status, payload={**detail(), "password": "qa-denied-body!42"})
    row = source(report)
    assert row["requested"] == 1 and row["read"] == 0 and not row["complete"]
    assert row["denied"] == (1 if status in {401, 403} else 0)
    assert all(item["value"] != "qa-denied-body!42" for item in report["findings"])


@pytest.mark.parametrize("field,value", [("name", "other"), ("format", "maven2"), ("type", "hosted")])
def test_foreign_identity_never_scanned_or_counted(monkeypatch: pytest.MonkeyPatch, field: str, value: str) -> None:
    payload = {**detail(), field: value, "password": "qa-wrong-object!42"}
    report, _ = model(monkeypatch, payload=payload)
    assert source(report)["read"] == 0 and not source(report)["complete"]
    assert all(item["value"] != "qa-wrong-object!42" for item in report["findings"])


def test_masked_or_absent_password_is_not_claimed_recovered_or_permission_denied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report, _ = model(
        monkeypatch, payload={**detail(), "httpClient": {"authentication": {"username": "qa", "password": "***"}}}
    )
    assert source(report)["read"] == 1 and source(report)["complete"]
    assert source(report)["denied"] == 0
    assert all(item["value"] != "***" for item in report["findings"])


@pytest.mark.parametrize("payload", [b"{}", b"[]", b"false", b'{"name":"qa","format":"raw","type":"proxy"'])
def test_incomplete_or_invalid_identity_envelope_is_not_complete_read(
    monkeypatch: pytest.MonkeyPatch, payload: bytes
) -> None:
    report, _ = model(monkeypatch, payload=payload)
    assert source(report)["read"] == 0 and not source(report)["complete"]


def test_transport_truncated_even_valid_json_cannot_be_complete(monkeypatch: pytest.MonkeyPatch) -> None:
    report, _ = model(monkeypatch, headers={"x-redposture-truncated": "true"})
    assert not source(report)["complete"]


def test_valid_config_empty_object_is_one_read_not_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    report, _ = model(monkeypatch, payload={"name": "qa", "format": "raw", "type": "proxy"})
    assert source(report)["read"] == 1 and source(report)["complete"]


def test_empty_catalogue_does_not_invent_detail_request_or_partial(monkeypatch: pytest.MonkeyPatch) -> None:
    report, calls = model(monkeypatch, empty_catalogue=True)
    assert calls == ["/service/rest/v1/repositories"] and report["status"] == "complete"
    assert source(report)["requested"] == source(report)["read"] == 0
    assert source(report)["complete"] is False


@pytest.mark.parametrize("name", ["qa name", "qa#part?x=1", "qa%2Fliteral"])
def test_repository_name_is_one_encoded_segment_never_advertised_host(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    report, calls = model(monkeypatch, repo=repository(name), payload=detail(name))
    assert "/service/rest/v1/repositories/raw/proxy/" + quote(name, safe="") in calls
    assert source(report)["read"] == 1


@pytest.mark.parametrize("name", [".", "..", "../escape", "qa\\escape", "qa\nheader"])
def test_malformed_catalogue_name_does_not_become_an_arbitrary_detail_route(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    report, calls = model(monkeypatch, repo=repository(name), payload=detail(name))
    assert not any("/repositories/raw/" in path for path in calls)
    assert source(report)["requested"] == source(report)["read"] == 0
    assert source(report)["unsupported"] and not source(report)["complete"]


def test_streamed_large_detail_uses_current_actor_origin_disk_carrier_and_deadline() -> None:
    carrier = "https://qa:" + "qA1bC2dE3fG4hI5j" * 80000 + "@upstream.invalid/repository"
    payload = json.dumps({**detail(), "proxy": {"remoteUrl": carrier}}).encode()
    calls: list[str] = []
    headers = actions._auth_headers("qa_reader", "dummy-password", None)

    class Pool:
        def request_stream(self, method: str, url: str, **kwargs: Any) -> Any:
            calls.append(url)
            assert method == "GET" and url == "https://qa.invalid:9443/nexus" + DETAIL
            assert kwargs["headers"] == {"User-Agent": "RedPosture/1.0", **headers} and kwargs["chunk_size"] == 65536
            assert kwargs["allow_cross_origin_redirects"] is False
            assert kwargs["preserve_authorization_on_cross_origin"] is False
            assert kwargs["deadline"] is not None
            kwargs["on_response"](200, {})
            for offset in range(0, len(payload), 32768):
                kwargs["on_chunk"](payload[offset : offset + 32768])
            return SimpleNamespace(error=None, truncated=False)

    ctx = SimpleNamespace(
        host="qa.invalid",
        port=8081,
        args=SimpleNamespace(discover_time=30, timeout=1),
        lifecycle_state=actions.RegistryLifecycleState(
            http=cast(Any, Pool()), host="qa.invalid", port=9443, scheme="https", base_path="/nexus"
        ),
    )
    collector = DiscoveryCollector("nexus", ctx, PRIOR)
    assert discover_repository_configuration(
        collector,
        lambda path, cap: actions._http_request(
            ctx.host, ctx.port, "GET", path, 1, headers=headers, response_size_cap=cap
        ),
        ctx,
        repository(),
        headers=headers,
    )
    report = collector.result()
    finding = next(item for item in report["findings"] if isinstance(item["value"], DiskBackedText))
    assert finding["value"].digest == hashlib.sha256(carrier.encode()).hexdigest()
    assert finding["object_path"] == "$.nexus/repository/qa/configuration.proxy.remoteUrl"
    assert source(report)["read"] == 1 and source(report)["complete"]
    assert len(calls) == 1


@pytest.mark.parametrize("output_format", ["json", "txt"])
def test_actual_data_hook_saved_output_keeps_completed_detail_before_new_phase_cancel(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, output_format: str
) -> None:
    args = parse_args(
        ["nexus", "-t", "qa.invalid:8081", "-u", "qa_reader", "-p", "dummy-password", "--discover", "--no-color"]
    )
    prepare_discovery_request(args)
    args._disable_async_detection = True
    stopped = False
    calls: list[str] = []
    original_add = DiscoveryCollector.add

    def add_then_stop(self: DiscoveryCollector, path: Any, value: Any, **kwargs: Any) -> bool:
        nonlocal stopped
        accepted = original_add(self, path, value, **kwargs)
        if str(path).endswith("/configuration"):
            stopped = True
        return accepted

    def http(_host: str, _port: int, method: str, path: str, _timeout: float, **_kwargs: Any) -> Any:
        assert method == "GET" and not stopped, "No RPC may follow the added-phase cancellation"
        calls.append(path)
        if path == "/service/rest/v1/repositories":
            payload: Any = [repository(), repository("later")]
        elif path.startswith("/service/rest/v1/components?"):
            payload = {"items": [], "continuationToken": None}
        elif path == DETAIL:
            payload = {**detail(), "password": SECRET}
        else:
            raise AssertionError(path)
        return 200, json.dumps(payload).encode(), {}, None

    monkeypatch.setattr(actions, "_http_request", http)
    monkeypatch.setattr(actions, "collect_registry_data", lambda _ctx, record, _opts: record.to_dict())
    monkeypatch.setattr(DiscoveryCollector, "add", add_then_stop)
    original = stage.build_registry_spec(args, product="nexus")
    assert original.data is not None
    data = original.data

    def actual_data(ctx: Any, record: AuditRecord) -> AuditRecord:
        return data(replace(ctx, cancelled=lambda: stopped), record)

    def detect(ctx: Any) -> AuditRecord:
        return AuditRecord.from_mapping({**PRIOR, "host": ctx.host, "port": ctx.port}, module="nexus")

    spec = replace(
        original,
        detect=detect,
        detect_async=None,
        async_detect_sync_hook=None,
        auth=lambda _ctx, record: record,
        data=actual_data,
        rce_probe=None,
    )
    out = tmp_path / ("saved." + output_format)
    result = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _line: None).run_plan(
        AuditCommandPlan(
            targets_by_port={8081: ("qa.invalid",)},
            workers=1,
            output_path=str(out),
            output_format=output_format,
            credential_runs=(AuditCredentialRun(username="qa_reader", password="dummy-password", source="provided"),),
        )
    )
    report = result.records[0]["content_discovery"]
    assert report["status"] == "partial" and any(item["value"] == SECRET for item in report["findings"])
    assert source(report)["read"] == 1
    assert SECRET in out.read_text() and "\x1b" not in out.read_text()
    assert not any("later" in path for path in calls)
