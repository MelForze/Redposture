"""Panel metadata and actual OCI/assets contents have separate access evidence."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.modules.registry import actions
from redposture_core.storage_discovery import DiscoveryCollector, discover_registry_sources


def run(
    monkeypatch, product, *, denied=None, layer_fault=None, selected=False, invalid_descriptor=False, nexus_oci=False
):
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        body = b'password="inactive-layer!42"'
        item = tarfile.TarInfo("app.env")
        item.size = len(body)
        tar.addfile(item, io.BytesIO(body))
    payload = gzip.compress(archive.getvalue(), mtime=0)
    if layer_fault == "archive_trailer":
        payload = payload[:-6]
    hashed = b"another layer" if layer_fault == "digest_mismatch" else payload
    layer_digest = "sha256:" + hashlib.sha256(hashed).hexdigest()
    routes: dict[str, tuple[str, Any]] = {
        "/v2/_catalog?n=100": ("repository_catalog_pages", {"repositories": ["qa/app"]}),
        "/v2/qa/app/tags/list?n=100": ("tag_catalog_pages", {"tags": ["latest"]}),
        "/v2/qa/app/manifests/latest": (
            "oci_manifests",
            {
                "config": {"digest": "sha256:cfg"},
                "layers": [{"digest": layer_digest, "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"}],
            },
        ),
        "/v2/qa/app/blobs/sha256:cfg": ("oci_config", {"password": "inactive-config!42"}),
        f"/v2/qa/app/blobs/{layer_digest}": ("oci_layer", payload),
        "/api/v2.0/projects?page_size=100&page=1": ("project_catalog_pages", [{"name": "qa"}]),
        "/api/v2.0/projects/qa/repositories?page_size=100&page=1": ("repository_catalog_pages", [{"name": "qa/app"}]),
        "/service/rest/v1/repositories": (
            "repository_catalog_pages",
            [{"name": "raw", "format": "raw", "type": "hosted"}],
        ),
        "/service/rest/v1/repositories/raw/hosted/raw": (
            "repository_configuration",
            {"name": "raw", "format": "raw", "type": "hosted"},
        ),
        "/service/rest/v1/components?repository=raw": (
            "component_catalog_pages",
            {"items": [{"assets": [{"path": "app.env", "downloadUrl": "/repository/raw/app.env"}]}]},
        ),
        "/repository/raw/app.env": ("asset_contents", b'password="inactive-asset!42"'),
    }
    if invalid_descriptor:
        routes["/v2/qa/app/manifests/latest"] = ("oci_manifests", {"layers": [{}]})
    calls = []

    def request(host, port, method, path, timeout, **kwargs):
        assert method == "GET"
        calls.append(path)
        kind, data = routes[path]
        if kind == denied:
            return 403, b'password="not-a-source!42"', {}, None
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        if kind == "oci_layer" and layer_fault == "response_truncated":
            return 200, body[: len(body) // 2], {"X-RedPosture-Truncated": "true"}, None
        return 200, body, {}, None

    monkeypatch.setattr(actions, "_http_request", request)
    ctx = SimpleNamespace(
        host="qa",
        port=5000,
        args=SimpleNamespace(discover_time=30, timeout=1, image="qa/app:latest" if selected else None),
        credential=SimpleNamespace(username=None, password=None, token=None),
    )
    prior = {
        "status": "open_no_auth",
        "is_registry": True,
        **({"is_nexus": True, "probe_status": 200 if nexus_oci else 404} if product == "nexus" else {}),
    }
    c = DiscoveryCollector(product, ctx, prior)
    discover_registry_sources(ctx, prior, c, product)
    return c.result(), calls


@pytest.mark.parametrize("product", ["docker-registry", "harbor", "nexus"])
def test_manifest_reports_actual_payload_reads_and_panel_backend_boundary(monkeypatch, product):
    result, _ = run(monkeypatch, product)
    assert result["status"] == "complete", result["partial_reasons"]
    rows = {r["id"].removeprefix(product + "."): r for r in result["sources"]}
    for source in (
        ["repository_catalog_pages", "component_catalog_pages", "asset_contents", "repository_configuration"]
        if product == "nexus"
        else ["repository_catalog_pages", "tag_catalog_pages", "oci_manifests", "oci_config", "oci_layer"]
    ):
        assert rows[source]["read"] == 1 and rows[source]["complete"], rows[source]
    assert {f["value"] for f in result["findings"]} == (
        {"inactive-asset!42"} if product == "nexus" else {"inactive-config!42", "inactive-layer!42"}
    )
    if product == "nexus":
        assert rows["oci_endpoint"]["unsupported"] and rows["oci_endpoint"]["read"] == 0


@pytest.mark.parametrize(
    "product,kind", [("docker-registry", "oci_config"), ("harbor", "oci_layer"), ("nexus", "asset_contents")]
)
def test_denied_payload_is_not_counted_as_read_or_parsed(monkeypatch, product, kind):
    result, _ = run(monkeypatch, product, denied=kind)
    assert result["status"] in {"partial", "unavailable"}
    row = next(r for r in result["sources"] if r["id"] == product + "." + kind)
    assert row["denied"] == 1 and row["read"] == 0 and not row["complete"]
    assert all(f["value"] != "not-a-source!42" for f in result["findings"])


@pytest.mark.parametrize("product", ["docker-registry", "harbor", "nexus"])
@pytest.mark.parametrize(
    ("fault", "reason", "read_count"),
    [
        ("archive_trailer", "invalid_archive_or_payload", 1),
        ("digest_mismatch", "digest_mismatch", 0),
        ("response_truncated", "response_truncated", 0),
    ],
)
def test_damaged_layer_is_partial_without_invalidating_other_sources(monkeypatch, product, fault, reason, read_count):
    result, calls = run(monkeypatch, product, layer_fault=fault, nexus_oci=True)

    assert result["status"] == "partial", result["partial_reasons"]
    assert len(result["partial_reasons"]) == 1
    assert result["partial_reasons"][0].startswith("image/qa/app/latest/layer/")
    assert result["partial_reasons"][0].endswith(f": {reason}")
    rows = {r["id"].removeprefix(product + "."): r for r in result["sources"]}
    assert rows["oci_layer"]["requested"] == 1 and rows["oci_layer"]["read"] == read_count
    assert not rows["oci_layer"]["complete"] and rows["oci_layer"]["denied"] == 0
    for source in ("oci_endpoint", "oci_manifests", "oci_config"):
        assert rows[source]["complete"], rows[source]
    assert rows["oci_manifests"]["read"] == rows["oci_config"]["read"] == 1
    assert sum("/blobs/" in path for path in calls) == 2
    expected_values = {"inactive-config!42"}
    if product == "nexus":
        assert rows["asset_contents"]["read"] == 1 and rows["asset_contents"]["complete"]
        expected_values.add("inactive-asset!42")
    if fault == "archive_trailer":
        # A missing trailer leaves an incomplete source, but the previously
        # decoded and closed TAR member remains usable.
        expected_values.add("inactive-layer!42")
    assert {row["value"] for row in result["findings"]} == expected_values
    assert len(result["findings"]) == len(expected_values)


def test_image_selector_does_not_claim_catalog_was_read(monkeypatch):
    result, calls = run(monkeypatch, "docker-registry", selected=True)
    rows = {r["id"]: r for r in result["sources"]}
    assert result["status"] == "complete"
    assert rows["docker-registry.repository_catalog_pages"]["requested"] == 0
    assert not any("_catalog" in p or "tags/list" in p for p in calls)


def test_invalid_descriptor_cannot_leave_manifest_source_complete(monkeypatch):
    result, _ = run(monkeypatch, "docker-registry", selected=True, invalid_descriptor=True)
    assert result["status"] == "partial"
    row = next(r for r in result["sources"] if r["id"] == "docker-registry.oci_manifests")
    assert not row["complete"]


@pytest.mark.parametrize("mode", ["repositories", "tags", "harbor_projects", "harbor_repositories", "nexus_components"])
def test_repeated_page_marks_only_its_catalog_walk_incomplete(mode):
    from redposture_core import storage_discovery as s

    product = "harbor" if mode.startswith("harbor") else "nexus" if mode.startswith("nexus") else "docker-registry"
    ctx = SimpleNamespace(host="qa", port=80, args=SimpleNamespace(discover_time=30, repository=None, asset=None))
    c = DiscoveryCollector(product, ctx, {"status": "open_no_auth"})

    def get(path, cap):
        value: Any
        if mode == "repositories":
            value = {"repositories": ["app"] * 100}
        elif mode == "tags":
            value = {"tags": ["latest"] * 100}
        elif mode.startswith("harbor"):
            if "/repositories?" in path:
                value = [{"name": "qa/app"}] * 100 if mode == "harbor_repositories" else []
            else:
                value = [{"name": "qa"}] * (100 if mode == "harbor_projects" else 1)
        else:
            value = [{"name": "raw"}] if path.endswith("/repositories") else {"items": [], "continuationToken": "same"}
        return 200, json.dumps(value).encode(), {}, None

    if mode == "repositories":
        s._registry_catalog(c, get)
    elif mode == "tags":
        s._registry_tags(c, get, "app")
    elif mode.startswith("harbor"):
        s._harbor_repositories(c, get)
    else:
        s._discover_nexus_assets(c, get, ctx)
    result = c.result()
    assert result["status"] == "partial"
    kind = (
        "tag_catalog_pages"
        if mode == "tags"
        else "project_catalog_pages"
        if mode == "harbor_projects"
        else "component_catalog_pages"
        if mode == "nexus_components"
        else "repository_catalog_pages"
    )
    rows = {row["id"]: row for row in result["sources"]}
    assert rows[product + "." + kind]["read"] > 0 and not rows[product + "." + kind]["complete"]
    if mode == "harbor_repositories":
        assert rows["harbor.project_catalog_pages"]["complete"], (
            "repository paging failure must not invalidate finished project catalog"
        )
