"""Cached daemon metadata uses existing access evidence and respects selectors."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.modules.docker import discover as module
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.storage_discovery import DiscoveryCollector


@pytest.fixture
def context(monkeypatch: pytest.MonkeyPatch) -> Any:
    # Existing container/image traversal is outside this source's tests. Its
    # reads still execute, with explicit empty catalogues and no network I/O.
    calls: list[str] = []

    def read(_collector: Any, _pool: Any, url: str, *_args: Any, **_kwargs: Any) -> list[Any] | None:
        if not _collector.allowed():
            return None
        calls.append(url)
        return []

    monkeypatch.setattr(module, "read_json", read)
    return SimpleNamespace(
        host="qa.invalid",
        port=2375,
        args=SimpleNamespace(timeout=1, discover_time=30, container=None, system=True),
        calls=calls,
    )


def record() -> dict[str, Any]:
    return {
        "status": "open_no_auth",
        "transport_mode": "plaintext",
        "capabilities": {"can_read_system_info": True},
        "system": {"info": {"ID": "fixture-daemon", "Labels": ["password=retained-daemon!42"]}},
    }


def source(report: dict[str, Any]) -> dict[str, Any]:
    return next(row for row in report["sources"] if row["id"] == "docker.cached_system_info")


def test_retained_info_is_scanned_without_another_get_and_keeps_its_place(context: Any) -> None:
    payload = record()
    before = copy.deepcopy(payload)
    report = module.discover(context, payload)
    assert payload == before
    assert {finding["value"] for finding in report["findings"]} == {"retained-daemon!42"}
    (finding,) = report["findings"]
    assert finding["object_path"] == "$.system.info.Labels[0]"
    assert finding["source"] == "anonymous"
    assert finding["locations"][0]["object"] == "/info"
    assert finding["locations"][0]["source_kind"] == "daemon_configuration"
    assert source(report)["requested"] == source(report)["read"] == 1
    assert source(report)["complete"] is True
    assert context.calls == [
        "http://qa.invalid:2375/containers/json?all=1",
        "http://qa.invalid:2375/images/json?all=1",
        "http://qa.invalid:2375/configs",
    ]


@pytest.mark.parametrize("state", ["valid_credentials", "open_no_auth"])
def test_existing_actor_verdict_is_retained(context: Any, state: str) -> None:
    payload = record()
    payload["status"] = state
    report = module.discover(context, payload)
    assert {finding["source"] for finding in report["findings"]} == {
        "authenticated" if state == "valid_credentials" else "anonymous"
    }


def test_container_selection_never_widens_to_daemon_metadata(context: Any) -> None:
    context.args.container = "selected-container"
    report = module.discover(context, record())
    assert not report["findings"]
    assert source(report)["requested"] == source(report)["read"] == 0
    assert source(report)["complete"] is False
    assert context.calls == ["http://qa.invalid:2375/containers/selected-container/json"]


def test_verified_inactive_swarm_skips_config_request(context: Any) -> None:
    payload = record()
    payload["system"]["info"]["Swarm"] = {"LocalNodeState": "inactive"}
    report = module.discover(context, payload)
    assert all(not url.endswith("/configs") for url in context.calls)
    catalog = next(row for row in report["sources"] if row["id"] == "docker.swarm_config_catalog")
    assert catalog["requested"] == 1 and catalog["unsupported"] is True


@pytest.mark.parametrize("system", [None, {}, {"df": {"password": "unrelated-disk-usage!42"}}])
def test_absent_retained_info_is_not_refetched_or_declared_complete(context: Any, system: Any) -> None:
    payload = record()
    payload["system"] = system
    report = module.discover(context, payload)
    assert not report["findings"]
    assert source(report)["requested"] == source(report)["read"] == 0
    assert source(report)["complete"] is False
    assert all(not url.endswith("/info") for url in context.calls)


@pytest.mark.parametrize("capability", [False, None, "True", 1])
def test_unproven_cached_access_never_yields_secret_or_positive_source(context: Any, capability: Any) -> None:
    payload = record()
    payload["capabilities"]["can_read_system_info"] = capability
    report = module.discover(context, payload)
    assert not report["findings"]
    assert source(report)["read"] == 0 and source(report)["complete"] is False
    assert any("cached_info_access_unverified" in reason for reason in report["partial_reasons"])


@pytest.mark.parametrize("info", [[], None, {}, {"password": "unrelated-json!42"}])
def test_invalid_cached_info_is_not_a_configuration_source(context: Any, info: Any) -> None:
    payload = record()
    payload["system"]["info"] = info
    report = module.discover(context, payload)
    assert not report["findings"]
    assert source(report)["read"] == 0 and source(report)["complete"] is False
    assert any("invalid_cached_info" in reason for reason in report["partial_reasons"])


@pytest.mark.parametrize("state", ["detected", "auth_required", "fail"])
def test_unverified_target_does_not_scan_even_an_injected_cache(context: Any, state: str) -> None:
    payload = record()
    payload["status"] = state
    report = module.discover(context, payload)
    assert not report["findings"] and not context.calls
    assert source(report)["requested"] == source(report)["read"] == 0


def test_expired_deadline_does_not_report_completed_cached_walk(context: Any) -> None:
    context.discovery_started_at = 0
    report = module.discover(context, record())
    assert not report["findings"] and not context.calls
    assert source(report)["read"] == 0 and source(report)["complete"] is False
    assert "discover_time" in report["partial_reasons"]


def test_completed_finding_survives_cancel_without_claiming_completed_source(context: Any) -> None:
    stopped = False
    emitted: list[str] = []

    def emit(lines: list[str]) -> None:
        nonlocal stopped
        emitted.extend(lines)
        stopped = True

    context.cancelled = lambda: stopped
    context.live_emit = emit
    collector = DiscoveryCollector("docker", context, record())
    with pytest.raises(NestedSchedulerCancelled):
        module._scan_cached_info(collector, record())
    report = collector.result()
    assert {finding["value"] for finding in report["findings"]} == {"retained-daemon!42"}
    assert source(report)["complete"] is False
    assert len(emitted) == 1 and "retained-daemon!42" in emitted[0]
    assert any("cancelled" in reason for reason in report["partial_reasons"])


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_full_cached_finding_reaches_saved_output_without_ansi(context: Any, tmp_path: Path, fmt: str) -> None:
    from redposture_core.data_discovery import render_discovery
    from redposture_core.discovery_values import iter_json_chunks
    from redposture_core.stage_runtime import LineOutputSink

    payload = record()
    payload.update(host=context.host, port=context.port)
    payload["content_discovery"] = module.discover(context, payload)
    output = tmp_path / ("cached." + fmt)
    sink = LineOutputSink(str(output), lambda _line: None)
    sink.prepare()
    try:
        if fmt == "json":
            sink.emit_json_chunks(iter_json_chunks(payload))
        else:
            sink.emit_many(render_discovery("docker", payload))
    finally:
        sink.close()
    text = output.read_text()
    assert "\x1b" not in text and "DiskBackedText(" not in text
    if fmt == "json":
        (finding,) = json.loads(text)["content_discovery"]["findings"]
        assert finding["value"] == "retained-daemon!42"
        assert finding["object_path"] == "$.system.info.Labels[0]"
    else:
        assert 'Value="retained-daemon!42"' in text
        assert 'Place="$.system.info.Labels[0]"' in text


def test_finding_uses_existing_airflow_palette(context: Any) -> None:
    from redposture_core.data_discovery import render_discovery
    from redposture_core.modules.docker.actions import _render_colored_docker_line

    payload = record()
    payload.update(host=context.host, port=context.port)
    payload["content_discovery"] = module.discover(context, payload)
    calls: list[tuple[str, str]] = []
    console = SimpleNamespace(
        _paint=lambda text, color, _stream: calls.append((text, color)) or text,
        plain=lambda _text, color=None: None,
    )
    line = next(line for line in render_discovery("docker", payload) if "Value=" in line)
    assert _render_colored_docker_line(console, line)
    assert any("[!]" in text and color == "true_red" for text, color in calls)
    assert any('Value="retained-daemon!42"' in text and color == "orange" for text, color in calls)


def test_verified_cache_without_secrets_is_one_completed_read(context: Any) -> None:
    payload = record()
    payload["system"]["info"] = {"ID": "fixture-daemon", "Labels": []}
    report = module.discover(context, payload)
    assert not report["findings"]
    assert source(report)["requested"] == source(report)["read"] == 1
    assert source(report)["complete"] is True


def test_cancel_before_cached_scan_never_requests_network(context: Any) -> None:
    context.cancelled = lambda: True
    with pytest.raises(NestedSchedulerCancelled):
        module.discover(context, record())
    assert not context.calls


@pytest.mark.parametrize("fmt", ["txt", "json"])
@pytest.mark.parametrize("has_secret", [False, True])
def test_data_hook_keeps_completed_cache_after_catalog_cancel(
    context: Any, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fmt: str, has_secret: bool
) -> None:
    from redposture_core.audit_models import AuditRecord
    from redposture_core.cli_args import parse_args
    from redposture_core.data_discovery import render_discovery
    from redposture_core.discovery_values import iter_json_chunks
    from redposture_core.modules.docker import stage
    from redposture_core.stage_runtime import LineOutputSink

    payload = record()
    payload.update(host=context.host, port=context.port, is_docker=True)
    if not has_secret:
        payload["system"]["info"]["Labels"] = []
    prior = AuditRecord.from_mapping(payload, module="docker")
    monkeypatch.setattr(stage, "_invoke_host_stage", lambda *_args, **_kwargs: prior)

    def cancel(*_args: Any, **_kwargs: Any) -> None:
        raise NestedSchedulerCancelled("owned-docker-catalog-cancel")

    monkeypatch.setattr(module, "read_json", cancel)
    args = parse_args(["docker", "-t", "127.0.0.1:2375", "--discover", "--system", "--no-color"])
    spec = stage.build_docker_spec(args)
    assert spec.data is not None
    result = spec.data(context, prior).to_dict()
    assert result["cancelled"] is True and result["partial"] is True
    assert result["error"] == "owned-docker-catalog-cancel"
    report = result["content_discovery"]
    assert report["status"] == "partial"
    assert source(report)["complete"] is True and source(report)["read"] == 1
    assert {f["value"] for f in report["findings"]} == ({"retained-daemon!42"} if has_secret else set())
    path = tmp_path / ("cancelled." + fmt)
    sink = LineOutputSink(str(path), lambda _line: None)
    sink.prepare()
    try:
        if fmt == "json":
            sink.emit_json_chunks(iter_json_chunks(result))
        else:
            sink.emit_many(render_discovery("docker", result))
    finally:
        sink.close()
    saved = path.read_text()
    assert "\x1b" not in saved
    assert ("retained-daemon!42" in saved) is has_secret
    if fmt == "json":
        assert json.loads(saved)["cancelled"] is True


def test_data_hook_early_no_content_cancel_still_propagates(context: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    from redposture_core.audit_models import AuditRecord
    from redposture_core.cli_args import parse_args
    from redposture_core.modules.docker import stage

    payload = record()
    payload["system"] = {}
    prior = AuditRecord.from_mapping(payload, module="docker")
    monkeypatch.setattr(stage, "_invoke_host_stage", lambda *_args, **_kwargs: prior)
    context.cancelled = lambda: True
    spec = stage.build_docker_spec(parse_args(["docker", "-t", "127.0.0.1:2375", "--discover"]))
    assert spec.data is not None
    with pytest.raises(NestedSchedulerCancelled):
        spec.data(context, prior)
    assert not context.calls
