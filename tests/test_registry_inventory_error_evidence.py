"""Failed/partial catalogues are not exact empty inventories or invalid auth."""

from __future__ import annotations

import json

import pytest

from redposture_core.modules.registry import actions, product_render
from tests.test_registry_item9 import _core_options

FIELDS = {
    "harbor": ("harbor_projects", "harbor_project_count", "projects"),
    "nexus": ("nexus_repository_details", "nexus_repository_count", "repositories"),
    "gitlab": ("gitlab_repositories", "gitlab_repository_count", "repositories"),
    "docker-registry": ("images", "image_count", "images"),
}


def core(monkeypatch, product, rows, error):
    monkeypatch.setattr(
        actions,
        "_fetch_harbor_info",
        lambda *_a, **_k: ({"harbor_version": "v2.11.1"}, None) if product == "harbor" else (None, "not harbor"),
    )
    monkeypatch.setattr(
        actions,
        "_fetch_nexus_info",
        lambda *_a, **_k: ({"version": "3.72.0"}, None) if product == "nexus" else (None, "not nexus"),
    )
    monkeypatch.setattr(
        actions,
        "_fetch_gitlab_info",
        lambda *_a, **_k: ({"service": "container_registry"}, None) if product == "gitlab" else (None, "not gitlab"),
    )
    monkeypatch.setattr(
        actions,
        "_fetch_registry_catalog",
        lambda *_a, **_k: (rows, error) if product in {"gitlab", "docker-registry"} else ([], None),
    )
    monkeypatch.setattr(actions, "_fetch_repository_tags", lambda *_a, **_k: (["v1"], None))
    monkeypatch.setattr(actions, "_inspect_image", lambda *_a, **_k: {})
    monkeypatch.setattr(actions, "_fetch_harbor_projects", lambda *_a, **_k: (rows, error))
    monkeypatch.setattr(actions, "_fetch_harbor_repositories", lambda *_a, **_k: ([], None))
    monkeypatch.setattr(actions, "_fetch_nexus_repository_records", lambda *_a, **_k: (rows, error))
    monkeypatch.setattr(actions, "_fetch_nexus_components", lambda *_a, **_k: ([], None))
    options = _core_options(product, show_images=True)
    options["show_repositories"] = product == "nexus"
    return actions._audit_registry_host_core(
        "qa.invalid",
        5000,
        1,
        0,
        **options,
        initial_probe=(404, b"", {}, None)
        if product == "nexus"
        else (200, b"{}", {"docker-distribution-api-version": "registry/2.0"}, None),
        initial_nexus=({"version": "3.72.0"}, None) if product == "nexus" else None,
    )


@pytest.mark.parametrize("product", FIELDS)
@pytest.mark.parametrize("kind", ["denied", "reset", "partial", "empty"])
def test_catalogue_error_preserves_scope_and_count_completeness(monkeypatch, product, kind):
    reason = ("partial: " if kind == "partial" else "") + "catalogue " + kind + ": " + "full-reason-" * 30
    rows = (
        []
        if kind == "empty"
        else ([{"name": "retained", "format": "docker"}] if product == "nexus" else ["retained"])
        if kind == "partial"
        else None
    )
    error = None if kind == "empty" else reason
    record = core(monkeypatch, product, rows, error)
    field, count_field, label = FIELDS[product]
    assert record[count_field] == (0 if kind == "empty" else 1 if kind == "partial" else None)
    assert record["status"] == "open_no_auth"  # A data error is not an auth rejection.
    if product == "harbor":
        # Failed projects do not negate a separately completed V2 catalogue.
        assert record["image_count"] == 0 and not record.get("inventory_evidence", {}).get("images")
    if kind == "empty":
        assert record[field] == []
        assert not record.get("inventory_evidence", {}).get(field)
    else:
        evidence = record["inventory_evidence"][field]
        assert evidence["complete"] is False and reason in evidence["error"]
        assert evidence["observed"] == (1 if kind == "partial" else None)
        if kind != "partial":
            assert record[field] is None
        raw = json.dumps(record)
        assert reason in raw and "\x1b" not in raw
    if product != "docker-registry":
        record["module"] = product
        line = product_render._format_detect_record(record, "txt")
        count = "0" if kind == "empty" else "1+" if kind == "partial" else "unknown partial"
        assert f"({label}:{count})" in line


@pytest.mark.parametrize("tags", [None, [], ["retained"]])
def test_failed_or_partial_tag_page_cannot_be_an_exact_image_count(monkeypatch, tags):
    record = core(monkeypatch, "docker-registry", ["app"], None)
    reason = "partial: tag read reset"
    monkeypatch.setattr(actions, "_fetch_repository_tags", lambda *_a, **_k: (tags, reason))
    # Re-enter the same production collector with the changed tag reader.
    options = _core_options("docker-registry", show_images=True)
    record = actions._audit_registry_host_core(
        "qa.invalid",
        5000,
        1,
        0,
        **options,
        initial_probe=(200, b"{}", {"docker-distribution-api-version": "registry/2.0"}, None),
    )
    assert record["image_count"] == (1 if tags else None)
    assert not record["images"] if not tags else record["images"] == ["app:retained"]
    assert record["inventory_evidence"]["images"]["complete"] is False
    assert reason in record["inventory_evidence"]["images"]["error"]
    record.update(module="docker-registry", show_images=True)
    lines = product_render._format_detail_records(record, "txt")
    expected = "1+" if tags else "unknown partial"
    assert any(f"(images:{expected})" in line for line in lines)
    assert any(reason in line for line in lines)
    assert not any("<no images>" in line for line in lines)


@pytest.mark.parametrize("components", [None, [], [{"name": "app", "version": "v1"}]])
def test_nexus_component_failure_keeps_repository_count_independent(monkeypatch, components):
    core(monkeypatch, "nexus", [{"name": "repo", "format": "docker"}], None)
    reason = "partial: components unavailable"
    monkeypatch.setattr(actions, "_fetch_nexus_components", lambda *_a, **_k: (components, reason))
    options = _core_options("nexus", show_images=True)
    options["show_repositories"] = True
    record = actions._audit_registry_host_core(
        "qa.invalid",
        5000,
        1,
        0,
        **options,
        initial_probe=(404, b"", {}, None),
        initial_nexus=({"version": "3.72.0"}, None),
    )
    assert record["nexus_repository_count"] == 1
    assert not record.get("inventory_evidence", {}).get("nexus_repository_details")
    assert record["image_count"] == (1 if components else None)
    row = record["nexus_repository_details"][0]
    assert row["components"] == (1 if components else None)
    assert row["components_partial"] is True and reason in row["components_error"]
    record["module"] = "nexus"
    lines = product_render._format_detail_records(record, "txt")
    expected = "1+" if components else "unknown partial"
    assert any(f"(components:{expected})" in line for line in lines)


def test_partial_data_stage_keeps_auth_proof_and_complete_debug_reason(monkeypatch):
    from tests.test_registry_count_scope import options
    from tests.test_registry_verified_probe_handoff import context, detected

    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    ctx = context()
    ctx.args.debug = True
    reason = "reset after completed row: " + "detail-" * 80
    payload = {
        "status": "open_no_auth",
        "is_registry": True,
        "images": ["app:v1"],
        "debug": True,
        "inventory_evidence": {"images": {"complete": False, "observed": 1, "error": reason}},
    }
    monkeypatch.setattr(actions, "_audit_registry_host_core", lambda *_a, **_k: dict(payload))
    try:
        record = actions.collect_registry_data(
            ctx, {**detected(), "status": "valid_credentials", "provided_credentials_ok": True}, options()
        )
        assert record["provided_credentials_ok"] is True and record["status"] == "valid_credentials"
        assert record["inventory_partial"] is True
        data = next(stage for stage in record["stages"] if stage["stage_name"] == "data")
        assert data["result"] == "partial" and reason in data["error"]
        assert any(reason in event for event in record["debug_events"])
        assert "\x1b" not in json.dumps(record)
    finally:
        ctx.lifecycle_state.close()
        actions._THREAD_LOCAL_HTTP.state = previous


@pytest.mark.parametrize("product", ["harbor", "nexus", "gitlab"])
@pytest.mark.parametrize(
    "value,partial,color,text",
    [(None, True, "orange", "unknown partial"), (1, True, "true_red", "1+"), (0, False, "bright_green", "0")],
)
def test_inventory_count_colors_follow_airflow(product, value, partial, color, text):
    from tests.test_registry_product_output_style import _RecordingConsole

    field, count_field, label = FIELDS[product]
    record = {"module": product, "host": "qa.invalid", "port": 5000, "auth_required": True, count_field: value}
    if partial:
        record["inventory_evidence"] = {field: {"complete": False, "observed": value, "error": "partial read"}}
    line = product_render._format_detect_record(record, "txt")
    console = _RecordingConsole()
    assert product_render._render_colored_registry_line(console, line)
    assert (f"{label}:{text}", color) in console.paint_calls
    assert "\x1b" not in line


@pytest.mark.parametrize("mode", ["catalogue_error", "empty", "components_error", "partial_assets"])
def test_nexus_assets_do_not_claim_empty_after_an_upstream_failure(monkeypatch, mode):
    catalogue = None if mode == "catalogue_error" else [] if mode == "empty" else [{"name": "repo", "format": "raw"}]
    reason = "partial: controlled asset reader failure"
    core(monkeypatch, "nexus", catalogue, reason if mode == "catalogue_error" else None)
    components = (
        [{"name": "blob", "assets": [{"path": "blob", "downloadUrl": "http://qa.invalid/blob"}]}]
        if mode == "partial_assets"
        else None
    )
    monkeypatch.setattr(actions, "_fetch_nexus_components", lambda *_a, **_k: (components, reason))
    options = _core_options("nexus", show_images=False)
    options["assets"] = True
    record = actions._audit_registry_host_core(
        "qa.invalid",
        5000,
        1,
        0,
        **options,
        initial_probe=(404, b"", {}, None),
        initial_nexus=({"version": "3.72.0"}, None),
    )
    record["module"] = "nexus"
    lines = product_render._format_detail_records(record, "txt")
    if mode == "empty":
        assert record["nexus_assets"] == []
        assert not record.get("inventory_evidence", {}).get("nexus_assets")
        assert any("(assets:0)" in line for line in lines)
    else:
        assert record["inventory_evidence"]["nexus_assets"]["complete"] is False
        assert reason in record["inventory_evidence"]["nexus_assets"]["error"]
        count = "1+" if mode == "partial_assets" else "unknown partial"
        assert any(f"(assets:{count})" in line for line in lines)
        assert not any("<no assets>" in line for line in lines)


@pytest.mark.parametrize("product", ["harbor", "nexus", "gitlab", "docker-registry"])
@pytest.mark.parametrize("verdict", [True, False, None])
def test_authentication_never_attributes_anonymous_inventory_to_a_pair(monkeypatch, product, verdict):
    from tests.test_registry_verified_probe_handoff import context, detected

    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    ctx = context()
    monkeypatch.setattr(actions, "_verify_registry_credential", lambda *_a, **_k: (verdict, "controlled verifier"))
    monkeypatch.setattr(
        actions,
        "_http_request",
        lambda *_a, **_k: (200, b"{}", {"docker-distribution-api-version": "registry/2.0"}, None),
    )
    monkeypatch.setattr(actions, "_fetch_nexus_info", lambda *_a, **_k: ({"version": "3.72.0"}, None))
    prior = {
        **detected(),
        "nexus_repository_count": 0,
        "nexus_repository_details": [],
        "harbor_project_count": 7,
        "harbor_projects": ["anonymous"],
        "gitlab_repository_count": 2,
        "image_count": 9,
        "images": ["anonymous:v1"],
        "inventory_evidence": {"images": {"complete": False, "observed": 9, "error": "anonymous read incomplete"}},
    }
    try:
        record = actions.authenticate_registry(ctx, prior, {"product": product})
        assert record["provided_credentials_ok"] is verdict
        for field in (
            "nexus_repository_count",
            "nexus_repository_details",
            "harbor_project_count",
            "harbor_projects",
            "gitlab_repository_count",
            "image_count",
            "images",
        ):
            assert record.get(field) is None, (field, record.get(field))
        assert not record.get("inventory_evidence")
        assert prior["nexus_repository_count"] == 0 and prior["image_count"] == 9
    finally:
        ctx.lifecycle_state.close()
        actions._THREAD_LOCAL_HTTP.state = previous


def test_no_credential_auth_stage_keeps_the_same_anonymous_inventory(monkeypatch):
    from tests.test_registry_verified_probe_handoff import context, detected

    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    ctx = context()
    ctx.credential.username = ctx.credential.password = ctx.credential.token = None
    monkeypatch.setattr(
        actions, "_verify_registry_credential", lambda *_a, **_k: pytest.fail("anonymous identity changed")
    )
    prior = {**detected(), "nexus_repository_count": 0}
    try:
        assert actions.authenticate_registry(ctx, prior, {"product": "nexus"})["nexus_repository_count"] == 0
    finally:
        ctx.lifecycle_state.close()
        actions._THREAD_LOCAL_HTTP.state = previous
