"""Own account-enabled metadata is separate from authenticated operation grants."""

from __future__ import annotations

import json

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.modules.elastic import actions
from tests.test_elastic_auth_output_v2 import _ctx, _detected_record


@pytest.mark.parametrize(
    "vendor,metadata,expected",
    [
        ("elasticsearch", {"roles": [], "enabled": True}, True),
        ("elasticsearch", {"roles": [], "enabled": False}, False),
        ("elasticsearch", {"roles": []}, None),
        ("elasticsearch", {"roles": [], "enabled": None}, None),
        ("elasticsearch", {"roles": [], "enabled": "false"}, None),
        ("opensearch", {"backend_roles": [], "disabled": True}, False),
        ("opensearch", {"backend_roles": [], "disabled": False}, True),
    ],
)
def test_account_enabled_reaches_actual_data_stage_and_public_json(monkeypatch, tmp_path, vendor, metadata, expected):
    calls = []

    def request(_host, _port, path, _timeout, **_kwargs):
        calls.append(path)
        return 200, json.dumps({"subject": metadata}).encode(), {}, None

    monkeypatch.setattr(actions, "_elastic_request", request)
    state = actions.ElasticLifecycleState()
    ctx = _ctx(state, "unused")
    # The existing capability phase is already complete but grants remain unknown.
    prior = {**_detected_record(), "vendor": vendor, "_elastic_capabilities_checked": True}
    record = actions._collect_elastic_data_with_session(
        ctx,
        prior,
        {"show_endpoints": False, "show_plugins": False, "show_cluster": False, "show_users": True, "discover": False},
    )
    public = AuditRecord.from_mapping(record, module="elastic").to_dict()
    path = tmp_path / "result.json"
    path.write_text(json.dumps(public))
    saved = json.loads(path.read_text())
    assert saved["users"][0]["enabled"] is expected
    assert saved["users"][0]["username"] == "subject"
    assert saved.get("auth_valid") is not True
    assert saved.get("can_write") is not True and saved.get("can_manage_security") is not True
    assert calls == ["/_plugins/_security/api/internalusers" if vendor == "opensearch" else "/_security/user"]
    assert "\x1b" not in path.read_text() and "object at" not in path.read_text()


@pytest.mark.parametrize("case", ["not_requested", "denied", "unavailable"])
def test_no_user_observation_does_not_fabricate_disabled_account(monkeypatch, case):
    calls = []

    def request(_host, _port, path, _timeout, **_kwargs):
        calls.append(path)
        return (403 if case == "denied" else 503), b"{}", {}, None

    monkeypatch.setattr(actions, "_elastic_request", request)
    prior = {**_detected_record(), "_elastic_capabilities_checked": True}
    result = actions._collect_elastic_data_with_session(
        _ctx(actions.ElasticLifecycleState(), "unused"),
        prior,
        {
            "show_endpoints": False,
            "show_plugins": False,
            "show_cluster": False,
            "show_users": case != "not_requested",
            "discover": False,
        },
    )
    public = AuditRecord.from_mapping(result, module="elastic").to_dict()
    assert public["users"] is None
    assert len(calls) == int(case != "not_requested")
    assert public.get("auth_valid") is not True
    assert result["users_error"] == (
        None if case == "not_requested" else "Access Denied" if case == "denied" else "status=503"
    )
