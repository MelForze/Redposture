"""Docker discovery reads existing objects, with bounded shared readers."""

from __future__ import annotations

import base64
import json
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.modules.docker import discover as module
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.storage_discovery import DiscoveryCollector


@pytest.mark.parametrize("interruption", [NestedSchedulerCancelled, KeyboardInterrupt])
@pytest.mark.parametrize("completed_prefix", [False, True])
def test_swarm_config_scan_cancellation_invalidates_completion_and_retains_prefix(
    context, monkeypatch, interruption, completed_prefix
):
    identifiers = ["first", "pending"] if completed_prefix else ["pending"]
    Pool.routes["/configs"] = (200, [{"ID": identifier} for identifier in identifiers])
    for identifier in identifiers:
        Pool.routes["/configs/" + identifier] = (
            200,
            {"ID": identifier, "Spec": {"Name": identifier, "Data": base64.b64encode(b"password=owned!42").decode()}},
        )
    # Keep the test focused on Config contents, without the older container/image findings.
    Pool.routes["/containers/json"] = Pool.routes["/images/json"] = (200, [])
    record = {"status": "open_no_auth", "transport_mode": "plaintext"}
    collector = DiscoveryCollector("docker", context, record)
    original = collector._scan_retained_payload

    def interrupted(source, *args, **kwargs):
        if str(source).endswith(".pending.data"):
            if interruption is KeyboardInterrupt:
                raise KeyboardInterrupt()
            context.cancelled = lambda: True
        return original(source, *args, **kwargs)

    monkeypatch.setattr(collector, "_scan_retained_payload", interrupted)
    with pytest.raises(interruption):
        module.discover(context, record, collector=collector)
    result = collector.result()
    source = next(row for row in result["sources"] if row["id"] == "docker.swarm_config_contents")
    assert source["requested"] == source["read"] == len(identifiers)
    assert not source["complete"] and result["status"] == "partial"
    assert {str(row["value"]) for row in result["findings"]} == ({"owned!42"} if completed_prefix else set())


class Pool:
    routes: dict[str, tuple[int, object]] = {}
    calls: list[str] = []

    def __init__(self, **_kwargs):
        pass

    def close(self):
        pass

    def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
        assert method == "GET"
        assert kwargs["deadline"] and kwargs["allow_cross_origin_redirects"] is False
        path = urlsplit(url).path
        self.calls.append(path)
        status, value = self.routes[path]
        raw = value if isinstance(value, bytes) else json.dumps(value).encode()
        headers = {"content-type": "application/json"}
        try:
            on_response(status, headers)
            for offset in range(0, len(raw), 17):
                on_chunk(raw[offset : offset + 17])
        except Exception as exc:
            return HttpResponse(status, b"", headers, error=str(exc))
        return HttpResponse(status, b"", headers)


@pytest.fixture
def context(monkeypatch):
    monkeypatch.setattr(module, "HttpSessionPool", Pool)
    Pool.calls = []
    Pool.routes = {
        "/containers/json": (200, [{"Id": "c1"}, {"Id": "c1"}]),
        "/containers/c1/json": (200, {"Id": "c1", "Image": "im1", "Config": {"Env": ["PASSWORD=inactive-env!42"]}}),
        "/images/json": (200, [{"Id": "im1"}, {"Id": "im1"}]),
        "/images/im1/json": (200, {"Id": "im1", "Config": {"Labels": {"application.password": "inactive-label!42"}}}),
        "/configs": (200, []),
    }
    return SimpleNamespace(
        host="qa.invalid", port=2375, args=SimpleNamespace(timeout=1, discover_time=30, container=None)
    )


def run(ctx):
    return module.discover(ctx, {"status": "open_no_auth", "transport_mode": "plaintext"})


def test_catalogs_and_configs_exact_secrets_and_no_duplicate_requests(context):
    report = run(context)
    assert report["status"] == "complete"
    assert sorted(str(f["value"]) for f in report["findings"]) == ["inactive-env!42", "inactive-label!42"]
    assert Pool.calls == ["/containers/json", "/containers/c1/json", "/images/json", "/images/im1/json", "/configs"]
    original_sources = [
        s for s in report["sources"] if s["id"] not in {"docker.cached_system_info", "docker.swarm_config_contents"}
    ]
    assert len(original_sources) == 5
    assert all(s["requested"] and s["complete"] for s in original_sources)
    cached = next(s for s in report["sources"] if s["id"] == "docker.cached_system_info")
    assert cached["requested"] == cached["read"] == 0 and cached["complete"] is False


def test_container_selector_reads_only_selected_container_and_its_image(context):
    context.args.container = "c1"
    report = run(context)
    assert report["status"] == "complete"
    assert Pool.calls == ["/containers/c1/json", "/images/im1/json"]
    assert not next(s for s in report["sources"] if s["id"] == "docker.container_catalog")["requested"]


def test_swarm_config_decodes_listed_payload_and_preserves_origin(context):
    payload = base64.b64encode(b"API_TOKEN=glpat-swarmed-fixture-123456").decode()
    Pool.routes["/configs"] = (200, [{"ID": "cfg1"}, {"ID": "cfg1"}])
    Pool.routes["/configs/cfg1"] = (200, {"ID": "cfg1", "Spec": {"Name": "settings", "Data": payload}})
    report = run(context)
    assert "/configs/cfg1" in Pool.calls and Pool.calls.count("/configs/cfg1") == 1
    finding = next(row for row in report["findings"] if str(row["value"]) == "glpat-swarmed-fixture-123456")
    assert finding["locations"][0]["source_kind"] == "swarm_config"
    assert finding["locations"][0]["object"] == "settings"
    assert next(row for row in report["sources"] if row["id"] == "docker.swarm_config_contents")["complete"]


def test_swarm_config_mismatched_identity_or_invalid_data_is_not_scanned(context):
    Pool.routes["/configs"] = (200, [{"ID": "cfg1"}])
    Pool.routes["/configs/cfg1"] = (
        200,
        {"ID": "other", "Spec": {"Data": base64.b64encode(b"password=not-owned!42").decode()}},
    )
    report = run(context)
    assert "not-owned!42" not in {str(row["value"]) for row in report["findings"]}
    assert any("config_identity_mismatch" in reason for reason in report["partial_reasons"])
    assert not next(row for row in report["sources"] if row["id"] == "docker.swarm_config_contents")["complete"]
    Pool.routes["/configs/cfg1"] = (200, {"ID": "cfg1", "Spec": {"Data": "not-base64!"}})
    report = run(context)
    assert any("invalid_base64" in reason for reason in report["partial_reasons"])
    assert not next(row for row in report["sources"] if row["id"] == "docker.swarm_config_contents")["complete"]


def test_denied_catalog_body_never_becomes_a_secret(context):
    Pool.routes = {
        "/containers/json": (403, {"password": "error-body-not-readable!42"}),
        "/images/json": (403, []),
        "/configs": (403, []),
    }
    report = run(context)
    assert report["status"] == "unavailable"
    assert not report["findings"]
    assert sum(s["denied"] for s in report["sources"]) == 3


def test_broken_response_keeps_closed_values_and_marks_partial(context):
    Pool.routes["/containers/c1/json"] = (
        200,
        b'{"Config":{"password":"closed-before-error!42"},"pending":"not-complete',
    )
    report = run(context)
    assert report["status"] == "partial"
    assert "closed-before-error!42" in {str(f["value"]) for f in report["findings"]}
    assert all("not-complete" not in str(f["value"]) for f in report["findings"])
    assert not next(s for s in report["sources"] if s["id"] == "docker.container_configs")["complete"]


def test_grouped_credentials_are_one_object_not_separate_fields(context):
    from redposture_core.discovery_values import CredentialObject

    context.args.container = "c1"
    Pool.routes["/containers/c1/json"] = (
        200,
        {"Config": {"oauth": {"client_id": "qa", "client_secret": "inactive-oauth!42"}}},
    )
    report = run(context)
    assert report["status"] == "complete"
    (finding,) = report["findings"]
    assert finding["type"] == "oauth_credentials" and isinstance(finding["value"], CredentialObject)


def test_unverified_access_does_not_start_content_requests(context):
    report = module.discover(context, {"status": "detected"})
    assert report["status"] == "partial" and not Pool.calls and not report["findings"]


def test_container_selector_is_valid_for_discovery_but_not_standalone():
    from redposture_core.cli_args import parse_args
    from redposture_core.modules.docker.policy import validate_args

    console = SimpleNamespace(error=lambda message: None)
    assert (
        validate_args(parse_args(["docker", "-t", "127.0.0.1", "--container", "selected", "--discover"]), console)
        is None
    )
    assert validate_args(parse_args(["docker", "-t", "127.0.0.1", "--container", "selected"]), console) == 2
