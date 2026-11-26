"""Later data failures cannot erase this target's completed product proof."""

from __future__ import annotations

import json

import pytest

from redposture_core.modules.registry import actions, product_render
from tests.test_registry_count_scope import options
from tests.test_registry_product_output_style import _RecordingConsole
from tests.test_registry_verified_probe_handoff import context, detected


@pytest.fixture(autouse=True)
def restore_transport():
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    yield
    actions._THREAD_LOCAL_HTTP.state = previous


@pytest.mark.parametrize("vendor", ["harbor", "gitlab", "nexus"])
@pytest.mark.parametrize("kind", ["reset", "timeout", "rate_limit", "unavailable", "not_found"])
def test_late_vendor_api_failure_keeps_completed_product_not_new_capability(monkeypatch, vendor, kind):
    ctx = context()
    info = {"version": "confirmed-before-data"}
    reason = f"{vendor} API {kind}: " + "full-explanation-" * 30
    prior = {
        **detected(),
        f"is_{vendor}": True,
        f"{vendor}_info": info,
        "status": "valid_credentials",
        "provided_credentials_ok": True,
    }
    late = {
        "is_registry": kind != "reset",
        f"is_{vendor}": False if kind == "not_found" else None,
        f"{vendor}_info": None,
        f"{vendor}_error": reason,
        "status": "fail" if kind == "reset" else "not_registry" if vendor == "nexus" else "open_no_auth",
        "error": reason if kind == "reset" else None,
    }
    monkeypatch.setattr(actions, "_audit_registry_host_core", lambda *_a, **_k: dict(late))
    selected = options()
    selected.update(harbor=vendor == "harbor", gitlab=vendor == "gitlab", nexus=vendor == "nexus")
    result = actions.collect_registry_data(ctx, prior, selected)
    assert result[f"is_{vendor}"] is True
    assert result[f"{vendor}_info"] == info and result[f"{vendor}_info"] is not info
    assert result[f"{vendor}_error"] == reason
    assert result["provided_credentials_ok"] is True and result["status"] == "valid_credentials"
    assert result["detection_preserved"] is True
    assert result.get(f"{vendor}_repository_count") is None  # Version is not a catalogue grant.
    stage = next(row for row in result["stages"] if row["stage_name"] == "data")
    assert stage["result"] == ("fail" if kind == "reset" else "partial")
    assert reason in stage["error"]
    raw = json.dumps(result)
    assert reason in raw and "\x1b" not in raw and "object at" not in raw
    assert prior[f"{vendor}_info"] == info and late[f"{vendor}_info"] is None
    result.update(module=vendor, host="registry.local", port=5443)
    line = product_render._format_detect_record(result, "txt")
    assert "version:confirmed-before-data" in line and "\x1b" not in line
    console = _RecordingConsole()
    assert product_render._render_colored_registry_line(console, line)
    assert ("auth required:True", "bright_green") in console.paint_calls
    assert any(
        color == "white" and "Registry" in text or color == "white" and vendor.title() in text
        for text, color in console.paint_calls
    )


@pytest.mark.parametrize("prior_flag", [None, False])
def test_unknown_or_negative_vendor_cannot_be_promoted_after_late_error(monkeypatch, prior_flag):
    ctx = context()
    prior = {**detected(), "is_harbor": prior_flag, "harbor_info": None}
    monkeypatch.setattr(
        actions,
        "_audit_registry_host_core",
        lambda *_a, **_k: {
            "is_registry": True,
            "is_harbor": None,
            "harbor_info": None,
            "harbor_error": "status 503",
            "status": "open_no_auth",
            "error": None,
        },
    )
    result = actions.collect_registry_data(ctx, prior, options())
    assert result["is_harbor"] is None and result["harbor_info"] is None
    assert not result.get("detection_preserved")


def test_later_complete_vendor_info_has_priority_over_earlier_version(monkeypatch):
    ctx = context()
    prior = {**detected(), "is_harbor": True, "harbor_info": {"version": "first"}}
    current = {"version": "second", "auth_mode": "db_auth"}
    monkeypatch.setattr(
        actions,
        "_audit_registry_host_core",
        lambda *_a, **_k: {
            "is_registry": True,
            "is_harbor": True,
            "harbor_info": current,
            "harbor_error": None,
            "status": "open_no_auth",
            "error": None,
        },
    )
    result = actions.collect_registry_data(ctx, prior, options())
    assert result["harbor_info"] == current and result["harbor_info"]["version"] == "second"
    assert result["stages"][-1]["result"] == "ok"


@pytest.mark.parametrize("vendor", ["harbor", "gitlab", "nexus"])
def test_actual_core_late_vendor_error_retains_the_completed_lifecycle_proof(monkeypatch, vendor):
    ctx = context()
    reason = f"{vendor} metadata API returned status 503: full detail"
    for name in ("harbor", "gitlab", "nexus"):
        monkeypatch.setattr(
            actions,
            f"_fetch_{name}_info",
            lambda *_a, current=name, **_k: (None, reason if current == vendor else f"not {current}"),
        )
    key = (ctx.credential.username, ctx.credential.password, ctx.credential.token, ctx.credential.source)
    ctx.lifecycle_state.credential_probes[key] = (
        (404, b"", {}, None)
        if vendor == "nexus"
        else (200, b"{}", {"docker-distribution-api-version": "registry/2.0"}, None)
    )
    prior = {
        **detected(),
        f"is_{vendor}": True,
        f"{vendor}_info": {"version": "proven"},
        "provided_credentials_ok": True,
        "status": "valid_credentials",
    }
    selected = options()
    selected.update(harbor=vendor == "harbor", gitlab=vendor == "gitlab", nexus=vendor == "nexus")
    result = actions.collect_registry_data(ctx, prior, selected)
    assert result[f"is_{vendor}"] is True and result[f"{vendor}_info"] == {"version": "proven"}
    assert result["provided_credentials_ok"] is True and result[f"{vendor}_error"] == reason
    assert result["stages"][-1]["result"] == "partial"
    assert reason in result["stages"][-1]["error"]
