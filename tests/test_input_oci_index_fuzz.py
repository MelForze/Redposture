"""Opt-in OCI index traversal scenarios using local, inert registry fixtures."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import tarfile
from collections import Counter
from types import SimpleNamespace
from typing import Any
from urllib.parse import quote

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run synthetic OCI index cases", allow_module_level=True)

from redposture_core.modules.registry import actions  # noqa: E402
from redposture_core.storage_discovery import (  # noqa: E402
    DiscoveryCollector,
    _scan_registry_manifest,
    discover_registry_sources,
)


def _collector(*, image: str | None = None) -> DiscoveryCollector:
    ctx = SimpleNamespace(
        host="synthetic.registry.invalid",
        port=5000,
        args=SimpleNamespace(discover_time=30, timeout=1, image=image, repository=None, tag=None),
        credential=SimpleNamespace(username=None, password=None, token=None),
    )
    return DiscoveryCollector("docker-registry", ctx, {"status": "open_no_auth", "is_registry": True})


def _json_response(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def _digest(body: bytes) -> str:
    return "sha256:" + hashlib.sha256(body).hexdigest()


def _publish_object(routes: dict[str, tuple[int, bytes]], kind: str, value: Any) -> str:
    body = _json_response(value)
    digest = _digest(body)
    routes[f"/v2/qa/app/{kind}/{digest}"] = (200, body)
    return digest


def _publish_platform(routes: dict[str, tuple[int, bytes]], marker: str) -> str:
    config = _publish_object(routes, "blobs", {"platform_marker": marker})
    return _publish_object(routes, "manifests", {"schemaVersion": 2, "config": {"digest": config}, "layers": []})


def _internal_getter(routes: dict[str, tuple[int, bytes]], calls: list[str]):
    def get(path: str, _cap: int) -> tuple[int, bytes, dict[str, str], str | None]:
        calls.append(path)
        status, body = routes.get(path, (404, b""))
        if status == 0:
            raise OSError("synthetic child transport interruption")
        return status, body, {}, None

    return get


def _source(result: dict[str, Any], source_id: str) -> dict[str, Any]:
    return next(row for row in result["sources"] if row["id"] == source_id)


def _track_blob_objects(collector: DiscoveryCollector, monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    observed: list[Any] = []
    original_add = collector.add

    def track(path: Any, value: Any, *args: Any, **kwargs: Any) -> bool:
        if isinstance(path, str) and ("/config/" in path or "/layer/" in path):
            observed.append(value)
        return original_add(path, value, *args, **kwargs)

    monkeypatch.setattr(collector, "add", track)
    return observed


def test_public_discovery_reads_both_platforms_and_fetches_shared_blob_once(monkeypatch: pytest.MonkeyPatch) -> None:
    marker_arm = "SYNTHETIC_ONLY_PLATFORM_ARM64"
    marker_x86 = "SYNTHETIC_ONLY_PLATFORM_AMD64"
    marker_shared = "SYNTHETIC_ONLY_SHARED_LAYER"
    config_arm = _json_response({"platform_marker": marker_arm})
    config_x86 = _json_response({"platform_marker": marker_x86})
    layer_content = marker_shared.encode()
    tar_bytes = io.BytesIO()
    with tarfile.open(fileobj=tar_bytes, mode="w") as archive:
        member = tarfile.TarInfo("fixture.txt")
        member.size = len(layer_content)
        archive.addfile(member, io.BytesIO(layer_content))
    shared_layer = gzip.compress(tar_bytes.getvalue(), mtime=0)
    arm_digest, x86_digest, layer_digest = map(_digest, (config_arm, config_x86, shared_layer))
    layer = {
        "digest": layer_digest,
        "size": len(shared_layer),
        "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
    }
    arm_manifest = _json_response({"schemaVersion": 2, "config": {"digest": arm_digest}, "layers": [layer]})
    x86_manifest = _json_response({"schemaVersion": 2, "config": {"digest": x86_digest}, "layers": [layer]})
    arm_child, x86_child = map(_digest, (arm_manifest, x86_manifest))
    routes = {
        "/v2/qa/app/manifests/latest": _json_response(
            {
                "schemaVersion": 2,
                "manifests": [
                    {"digest": arm_child, "platform": {"os": "linux", "architecture": "arm64"}},
                    {"digest": x86_child, "platform": {"os": "linux", "architecture": "amd64"}},
                ],
            }
        ),
        f"/v2/qa/app/manifests/{arm_child}": arm_manifest,
        f"/v2/qa/app/manifests/{x86_child}": x86_manifest,
        f"/v2/qa/app/blobs/{arm_digest}": config_arm,
        f"/v2/qa/app/blobs/{x86_digest}": config_x86,
        f"/v2/qa/app/blobs/{layer_digest}": shared_layer,
    }
    calls: list[str] = []

    def request(_host: str, _port: int, method: str, path: str, _timeout: float, **kwargs: Any):
        assert method == "GET"
        headers = kwargs["headers"]
        assert "Authorization" not in headers
        if "/manifests/" in path:
            assert "application/vnd.oci.image.index.v1+json" in headers["Accept"]
        calls.append(path)
        body = routes[path]
        return 200, body, {"Content-Length": str(len(body))}, None

    monkeypatch.setattr(actions, "_http_request", request)
    collector = _collector(image="qa/app:latest")
    observed = _track_blob_objects(collector, monkeypatch)
    record = {"status": "open_no_auth", "is_registry": True}
    discover_registry_sources(collector.ctx, record, collector, "docker-registry")
    result = collector.result()

    assert result["status"] == "complete", result["partial_reasons"]
    assert calls.count(f"/v2/qa/app/manifests/{arm_child}") == 1
    assert calls.count(f"/v2/qa/app/manifests/{x86_child}") == 1
    assert calls.count(f"/v2/qa/app/blobs/{arm_digest}") == 1
    assert calls.count(f"/v2/qa/app/blobs/{x86_digest}") == 1
    assert calls.count(f"/v2/qa/app/blobs/{layer_digest}") == 1
    assert _source(result, "docker-registry.oci_manifests")["read"] == 3
    assert _source(result, "docker-registry.oci_config")["read"] == 2
    assert _source(result, "docker-registry.oci_layer")["read"] == 1
    markers = [value["platform_marker"] if isinstance(value, dict) else value for value in observed]
    assert Counter(markers) == Counter((marker_arm, marker_x86, marker_shared))
    assert result["findings"] == []


@pytest.mark.parametrize(
    ("status", "expected_denied", "expected_reason"),
    [
        pytest.param(403, 1, "access_denied", id="forbidden"),
        pytest.param(404, 0, "HTTP 404", id="platform-missing"),
        pytest.param(503, 0, "HTTP 503", id="service-unavailable"),
        pytest.param(0, 0, "synthetic child transport interruption", id="interrupted-transport"),
    ],
)
def test_failed_platform_child_keeps_available_platform_result_and_partial_state(
    status: int, expected_denied: int, expected_reason: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = "SYNTHETIC_ONLY_AVAILABLE_PLATFORM"
    routes: dict[str, tuple[int, bytes]] = {}
    child_ok = _publish_platform(routes, marker)
    unavailable = _digest(b"synthetic suppressed platform")
    routes["/v2/qa/app/manifests/latest"] = (
        200,
        _json_response({"manifests": [{"digest": unavailable}, {"digest": child_ok}]}),
    )
    routes[f"/v2/qa/app/manifests/{unavailable}"] = (status, b"")
    calls: list[str] = []
    collector = _collector()
    observed = _track_blob_objects(collector, monkeypatch)
    _scan_registry_manifest(collector, _internal_getter(routes, calls), "qa/app", "latest", set())
    result = collector.result()

    assert result["status"] == "partial"
    assert any(partial_reason.endswith(expected_reason) for partial_reason in result["partial_reasons"])
    assert Counter(value["platform_marker"] for value in observed) == Counter((marker,))
    assert result["findings"] == []
    manifests = _source(result, "docker-registry.oci_manifests")
    assert manifests["requested"] == 3 and manifests["read"] == 2 and manifests["denied"] == expected_denied
    assert not manifests["complete"]
    assert calls.count(f"/v2/qa/app/manifests/{child_ok}") == 1
    assert calls.count(f"/v2/qa/app/manifests/{unavailable}") == 1


@pytest.mark.parametrize("bad_child", ["empty_object", "invalid_json"], ids=["empty", "malformed-json"])
def test_invalid_platform_child_does_not_discard_adjacent_valid_child(
    bad_child: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = "SYNTHETIC_ONLY_NEIGHBOR_PLATFORM"
    routes: dict[str, tuple[int, bytes]] = {}
    valid_digest = _publish_platform(routes, marker)
    bad_body = b"{}" if bad_child == "empty_object" else b"{not-json"
    bad_digest = _digest(bad_body)
    routes["/v2/qa/app/manifests/latest"] = (
        200,
        _json_response({"manifests": [{"digest": bad_digest}, {"digest": valid_digest}]}),
    )
    routes[f"/v2/qa/app/manifests/{bad_digest}"] = (200, bad_body)
    calls: list[str] = []
    collector = _collector()
    observed = _track_blob_objects(collector, monkeypatch)
    _scan_registry_manifest(collector, _internal_getter(routes, calls), "qa/app", "latest", set())
    result = collector.result()

    assert result["status"] == "partial"
    assert Counter(value["platform_marker"] for value in observed) == Counter((marker,))
    assert result["findings"] == []
    manifests = _source(result, "docker-registry.oci_manifests")
    expected_reads = 3 if bad_child == "empty_object" else 2
    assert manifests["requested"] == 3 and manifests["read"] == expected_reads
    assert not manifests["complete"]
    assert calls.count(f"/v2/qa/app/manifests/{valid_digest}") == 1


def test_missing_child_descriptor_digest_keeps_adjacent_valid_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    marker = "SYNTHETIC_ONLY_DESCRIPTOR_NEIGHBOR"
    routes: dict[str, tuple[int, bytes]] = {}
    valid_digest = _publish_platform(routes, marker)
    routes["/v2/qa/app/manifests/latest"] = (200, _json_response({"manifests": [{}, {"digest": valid_digest}]}))
    calls: list[str] = []
    collector = _collector()
    observed = _track_blob_objects(collector, monkeypatch)
    _scan_registry_manifest(collector, _internal_getter(routes, calls), "qa/app", "latest", set())
    result = collector.result()

    assert result["status"] == "partial"
    assert any(reason.endswith("invalid_child_manifest") for reason in result["partial_reasons"])
    assert Counter(value["platform_marker"] for value in observed) == Counter((marker,))
    manifests = _source(result, "docker-registry.oci_manifests")
    assert manifests["requested"] == 2 and manifests["read"] == 2 and not manifests["complete"]
    assert calls.count(f"/v2/qa/app/manifests/{valid_digest}") == 1


@pytest.mark.parametrize(
    "malformed_digest",
    [
        pytest.param(42, id="non-string-digest"),
        pytest.param("sha256:not-hex", id="non-hex"),
        pytest.param("sha256:" + "A" * 64, id="noncanonical-sha256"),
        pytest.param("sha256:" + "a" * 63, id="short-sha256"),
        pytest.param("sha256:" + "a" * 65, id="long-sha256"),
        pytest.param("sha1:" + "a" * 64, id="wrong-sha1-length"),
        pytest.param("sha512:" + "a" * 127, id="short-sha512"),
        pytest.param("sha512:" + "a" * 129, id="long-sha512"),
        pytest.param("blake3:" + "a" * 63, id="short-blake3"),
        pytest.param("sha++256:" + "a" * 64, id="empty-algorithm-component"),
        pytest.param("sha256:" + "a" * 63 + "/", id="invalid-encoded-character"),
        pytest.param("sha256:" + "a" * 64 + ":suffix", id="extra-separator"),
    ],
)
def test_malformed_child_digest_is_not_requested_and_keeps_adjacent_valid_platform(
    malformed_digest: str | int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = "SYNTHETIC_ONLY_VALID_DIGEST_NEIGHBOR"
    routes: dict[str, tuple[int, bytes]] = {}
    valid_digest = _publish_platform(routes, marker)
    routes["/v2/qa/app/manifests/latest"] = (
        200,
        _json_response({"manifests": [{"digest": malformed_digest}, {"digest": valid_digest}]}),
    )
    calls: list[str] = []
    collector = _collector()
    observed = _track_blob_objects(collector, monkeypatch)
    _scan_registry_manifest(collector, _internal_getter(routes, calls), "qa/app", "latest", set())
    result = collector.result()

    assert result["status"] == "partial"
    assert Counter(value["platform_marker"] for value in observed) == Counter((marker,))
    assert calls.count(f"/v2/qa/app/manifests/{valid_digest}") == 1
    assert f"/v2/qa/app/manifests/{quote(str(malformed_digest), safe=':')}" not in calls
    assert any(reason.endswith("invalid_child_manifest") for reason in result["partial_reasons"])
    manifests = _source(result, "docker-registry.oci_manifests")
    assert manifests["requested"] == 2 and manifests["read"] == 2 and not manifests["complete"]


@pytest.mark.parametrize(
    "child_digest",
    [
        pytest.param("sha512:" + "a" * 128, id="sha512"),
        pytest.param("sha999_extension-v2:Opaque-encoded-value", id="opaque-extension"),
    ],
)
def test_valid_extended_child_digest_is_requested(
    child_digest: str,
) -> None:
    config = _json_response({"extension_marker": "SYNTHETIC_ONLY_CHILD_CONFIG"})
    config_digest = _digest(config)
    routes = {
        "/v2/qa/app/manifests/latest": (
            200,
            _json_response({"manifests": [{"digest": child_digest}]}),
        ),
        f"/v2/qa/app/manifests/{quote(child_digest, safe=':')}": (
            200,
            _json_response({"schemaVersion": 2, "config": {"digest": config_digest}, "layers": []}),
        ),
        f"/v2/qa/app/blobs/{config_digest}": (200, config),
    }
    calls: list[str] = []
    collector = _collector()
    _scan_registry_manifest(collector, _internal_getter(routes, calls), "qa/app", "latest", set())
    result = collector.result()

    assert calls.count(f"/v2/qa/app/manifests/{quote(child_digest, safe=':')}") == 1
    assert result["status"] == "complete", result["partial_reasons"]
    manifests = _source(result, "docker-registry.oci_manifests")
    assert manifests["requested"] == 2 and manifests["read"] == 2 and manifests["complete"]


def test_blob_deduplication_is_scoped_to_repository() -> None:
    payload = _json_response({"metadata": "synthetic-shared-config"})
    shared_digest = _digest(payload)
    routes = {
        "/v2/qa/one/manifests/latest": (200, _json_response({"config": {"digest": shared_digest}})),
        "/v2/qa/two/manifests/latest": (200, _json_response({"config": {"digest": shared_digest}})),
        f"/v2/qa/one/blobs/{shared_digest}": (200, payload),
        f"/v2/qa/two/blobs/{shared_digest}": (200, payload),
    }
    calls: list[str] = []
    getter = _internal_getter(routes, calls)
    collector = _collector()
    seen_blobs: set[tuple[str, str]] = set()
    _scan_registry_manifest(collector, getter, "qa/one", "latest", seen_blobs)
    _scan_registry_manifest(collector, getter, "qa/two", "latest", seen_blobs)
    result = collector.result()

    assert result["status"] == "complete"
    assert calls.count(f"/v2/qa/one/blobs/{shared_digest}") == 1
    assert calls.count(f"/v2/qa/two/blobs/{shared_digest}") == 1
    assert _source(result, "docker-registry.oci_config")["read"] == 2


def test_manifest_depth_limit_keeps_neighboring_platform_result(monkeypatch: pytest.MonkeyPatch) -> None:
    marker = "SYNTHETIC_ONLY_DEPTH_NEIGHBOR"
    routes: dict[str, tuple[int, bytes]] = {}
    neighbor = _publish_platform(routes, marker)
    deepest = _publish_platform(routes, "SYNTHETIC_ONLY_BEYOND_THE_LIMIT")
    at_limit = _publish_object(routes, "manifests", {"manifests": [{"digest": deepest}]})
    first = at_limit
    for _ in range(3):
        first = _publish_object(routes, "manifests", {"manifests": [{"digest": first}]})
    routes["/v2/qa/app/manifests/latest"] = (
        200,
        _json_response({"manifests": [{"digest": first}, {"digest": neighbor}]}),
    )
    calls: list[str] = []
    collector = _collector()
    observed = _track_blob_objects(collector, monkeypatch)
    _scan_registry_manifest(collector, _internal_getter(routes, calls), "qa/app", "latest", set())
    result = collector.result()

    assert result["status"] == "partial"
    assert any(reason.endswith("manifest_depth_limit") for reason in result["partial_reasons"])
    assert Counter(value["platform_marker"] for value in observed) == Counter((marker,))
    assert result["findings"] == []
    assert f"/v2/qa/app/manifests/{at_limit}" in calls
    assert f"/v2/qa/app/manifests/{deepest}" not in calls


def test_manifest_cycle_is_bounded_and_keeps_neighboring_platform_result(monkeypatch: pytest.MonkeyPatch) -> None:
    marker = "SYNTHETIC_ONLY_CYCLE_NEIGHBOR"
    routes: dict[str, tuple[int, bytes]] = {}
    valid_digest = _publish_platform(routes, marker)
    cycle_digest = _digest(b"synthetic recursive response reference")
    routes["/v2/qa/app/manifests/latest"] = (
        200,
        _json_response({"manifests": [{"digest": cycle_digest}, {"digest": valid_digest}]}),
    )
    routes[f"/v2/qa/app/manifests/{cycle_digest}"] = (
        200,
        _json_response({"manifests": [{"digest": cycle_digest}]}),
    )
    calls: list[str] = []
    collector = _collector()
    observed = _track_blob_objects(collector, monkeypatch)
    _scan_registry_manifest(collector, _internal_getter(routes, calls), "qa/app", "latest", set())
    result = collector.result()

    assert result["status"] == "partial"
    assert result["partial_reasons"]
    assert 1 <= calls.count(f"/v2/qa/app/manifests/{cycle_digest}") <= 4
    assert calls.count(f"/v2/qa/app/manifests/{valid_digest}") == 1
    assert Counter(value["platform_marker"] for value in observed) == Counter((marker,))
    assert _source(result, "docker-registry.oci_manifests")["complete"] is False
