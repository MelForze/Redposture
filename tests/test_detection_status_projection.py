"""Derived detection diagnostics and Registry carriers are not product proof.

These tests call the actual local producers, without running a fingerprint,
contacting a service or treating the supplied confirmed bit as an API fact.
"""

from __future__ import annotations

import json

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.modules.gitlab.stage import _merge_detected_surfaces
from redposture_core.stage_runtime import _with_http_detection_diagnostics


@pytest.mark.parametrize(
    "case,status,extra,confirmed,expected",
    [
        ("confirmed", "detected", {"detection_status": "probable"}, True, "confirmed"),
        ("cancelled", "cancelled", {"detection_status": "probable"}, False, "cancelled"),
        ("probable", "detected", {"detection_status": "probable"}, False, "probable"),
        ("operational", "fail", {"operational_failure": True}, False, "transport_failure"),
        ("connection_failed", "connection_failed", {}, False, "transport_failure"),
        ("not_service", "not_service", {"detection_signals": ["own.signal", "", 7, None]}, False, "not_service"),
        (
            "prior_detail",
            "detected",
            {"detection_status": "console", "detection_detail_status": "kept"},
            False,
            "not_service",
        ),
        ("unsupported_module", "detected", {"detection_status": "opaque"}, True, "opaque"),
    ],
    ids=lambda value: value if isinstance(value, str) else None,
)
def test_detection_diagnostic_branch_preserves_context_without_inventing_proof(
    case, status, extra, confirmed, expected
):
    module = "oracle" if case == "unsupported_module" else "qdrant"
    reason = "existing verifier unavailable " + "full-diagnostic-" * 50
    payload = {
        "host": "qa.invalid",
        "port": 6333,
        "module": module,
        "status": status,
        "auth_required": None,
        "neighbor_count": 0,
        "provided_credentials_ok": None,
        "error": reason,
        **extra,
    }
    source = AuditRecord.from_mapping(payload, module=module)
    frozen = json.loads(json.dumps(source.to_dict()))
    result = _with_http_detection_diagnostics(source, confirmed=confirmed)
    public = json.loads(json.dumps(result.to_dict()))
    assert source.to_dict() == frozen
    assert public["status"] == status and public["auth_required"] is None
    assert public["provided_credentials_ok"] is None and public["neighbor_count"] == 0
    assert public["error"] == reason
    assert public["detection_status"] == expected
    if case == "unsupported_module":
        assert result is source and public == frozen
        return
    signals = public["detection_signals"]
    assert all(isinstance(item, str) and item for item in signals)
    if case == "not_service":
        assert signals == ["own.signal"]
    elif confirmed:
        assert signals == ["qdrant.probe", "qdrant.product_fingerprint"]
    else:
        assert signals == ["qdrant.probe"]
    if not confirmed:
        assert "qdrant.product_fingerprint" not in signals
    previous = extra.get("detection_status")
    if previous is not None and previous != expected:
        assert public["detection_detail_status"] == extra.get("detection_detail_status", previous)
    else:
        assert "detection_detail_status" not in public
    # Normalizing the diagnostic cannot supply an independent product/ACL proof.
    assert "is_qdrant" not in public and "can_write" not in public
    if case == "probable":
        root_probable = AuditRecord(host="qa.invalid", port=6333, service="qdrant", module="qdrant", status="probable")
        assert _with_http_detection_diagnostics(root_probable, confirmed=False).extra["detection_status"] == "probable"


@pytest.mark.parametrize("layout", ["web_only", "both", "neither"])
def test_gitlab_combined_surface_keeps_unobserved_registry_separate(layout):
    web = {
        "host": "qa.invalid",
        "port": 5050,
        "is_gitlab": layout != "neither",
        "status": "detected" if layout != "neither" else "not_gitlab",
        "login_page": True,
    }
    registry = {
        "host": "qa.invalid",
        "port": 5050,
        "is_registry": layout == "both",
        "is_gitlab": layout == "both",
        "is_harbor": None,
        "is_nexus": False,
        "status": "auth_required",
        "provided_credentials_ok": None,
    }
    web_before, registry_before = dict(web), dict(registry)
    public = json.loads(json.dumps(_merge_detected_surfaces(None, web, registry).to_dict()))
    assert web == web_before and registry == registry_before
    assert public["is_gitlab"] is (layout != "neither")
    assert public["gitlab_surface"] == {"web_only": "web", "both": "web_and_registry", "neither": "none"}[layout]
    assert public["status"] == web["status"] and public["login_page"] is True
    assert "is_harbor" not in public and "is_nexus" not in public
    if layout == "both":
        assert public["container_registry"] == registry
        assert public["container_registry"]["is_harbor"] is None
        assert public["container_registry"]["is_nexus"] is False
        assert public["container_registry"]["provided_credentials_ok"] is None
    else:
        assert public["container_registry"] is None
    assert public.get("provided_credentials_ok") is not True


def test_registry_only_typed_carrier_does_not_coerce_unobserved_brand_into_false():
    web = {"is_gitlab": False, "status": "not_gitlab", "login_page": False}
    registry = {
        "is_registry": True,
        "is_gitlab": True,
        "is_harbor": None,
        "is_nexus": False,
        "status": "auth_required",
        "provided_credentials_ok": None,
        "gitlab_info": {"version": "17.8.1"},
    }
    public = json.loads(json.dumps(_merge_detected_surfaces(None, web, registry).to_dict()))
    assert public["gitlab_surface"] == "container_registry" and public["status"] == "detected"
    assert public["is_harbor"] is public["container_registry"]["is_harbor"] is None
    assert public["is_nexus"] is public["container_registry"]["is_nexus"] is False
    assert public["provided_credentials_ok"] is None
    assert public["container_registry"]["provided_credentials_ok"] is None
    assert public["login_page"] is False
    assert registry["status"] == public["container_registry"]["status"] == "auth_required"
