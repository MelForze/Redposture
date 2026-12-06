"""Focused regressions for the platform-service CVE evidence adapters."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.http_api import HttpResponse
from redposture_core.cve_readonly_platform_services import (
    collect_nomad_additional_cves,
    collect_yarn_additional_cves,
)


def _nomad_record(**overrides: object) -> AuditRecord:
    fields: dict[str, object] = {
        "host": "nomad.qa.invalid",
        "port": 4646,
        "is_nomad": True,
        "detection_status": "confirmed",
        "acl_enabled": True,
        "api_endpoint": "http://nomad.qa.invalid:4646",
        "anonymous_access": True,
    }
    fields.update(overrides)
    return AuditRecord.from_mapping(fields, module="nomad")


def _nomad_ctx(*, host: str = "nomad.qa.invalid", port: int = 4646, enum_cve: bool = True) -> SimpleNamespace:
    return SimpleNamespace(
        host=host,
        port=port,
        target=SimpleNamespace(scheme="http", path="/"),
        credential=SimpleNamespace(source="anonymous"),
        args=SimpleNamespace(enum_cve=enum_cve, timeout=3, retries=0),
        lifecycle_state=SimpleNamespace(http=object()),
    )


def test_nomad_only_server_scoped_disabled_acl_proves_negative(monkeypatch) -> None:
    from redposture_core.modules.nomad import actions

    calls: list[tuple[str, str]] = []

    def get(ctx, base, path, token=None, *, budget=None):
        calls.append((base, path))
        return HttpResponse(
            200,
            b'{"config":{"Server":{"Enabled":true},"ACL":{"Enabled":false}},"stats":{"nomad":{"server":"true","leader":"true"},"raft":{"state":"Leader"}}}',
            {},
        )

    monkeypatch.setattr(actions, "_get", get)
    result = collect_nomad_additional_cves(_nomad_ctx(), _nomad_record())

    fact = result.get("cve_condition_observations", {}).get("nomad.acl_policy_lookup_in_use")
    assert calls == [("http://nomad.qa.invalid:4646", "/v1/agent/self")]
    assert fact["value"] is False
    assert (
        fact["source"] == "GET /v1/agent/self leader stats plus config.Server.Enabled=true and config.ACL.Enabled=false"
    )
    assert fact["scope"] == "selected_nomad_leader_agent_configuration"


@pytest.mark.parametrize(
    "body",
    [
        b'{"config":{"Server":{"Enabled":false},"ACL":{"Enabled":false}}}',
        b'{"config":{"Server":{"Enabled":true},"ACL":{"Enabled":true}}}',
        b'{"config":{"Server":{},"ACL":{"Enabled":false}}}',
        b'{"config":{"Server":{"Enabled":true},"ACL":{}}}',
        b'{"config":{"Server":{"Enabled":true}}}',
        b'{"config":{"Server":{"Enabled":true},"ACL":{"Enabled":false}},"stats":{"nomad":{"server":"true","leader":"false"},"raft":{"state":"Follower"}}}',
        b'{"config":{"Server":{"Enabled":true},"ACL":{"Enabled":false}},"stats":{"nomad":{"server":"true","leader":"true"},"raft":{"state":"Follower"}}}',
        b'{"config":{"Server":{"Enabled":true},"ACL":{"Enabled":false}},"stats":{"nomad":{"server":"true"},"raft":{"state":"Leader"}}}',
        b'{"config":{"Server":{"Enabled":true},"ACL":{"Enabled":false}},"stats":{"nomad":{"server":"true","leader":"true"}}}',
        b"not-json",
    ],
)
def test_nomad_client_acl_or_incomplete_server_config_stays_unknown(monkeypatch, body: bytes) -> None:
    from redposture_core.modules.nomad import actions

    monkeypatch.setattr(actions, "_get", lambda *args, **kwargs: HttpResponse(200, body, {}))
    assert collect_nomad_additional_cves(_nomad_ctx(), _nomad_record()) == {}


@pytest.mark.parametrize(
    "record",
    [
        _nomad_record(detection_status="probable"),
        _nomad_record(is_nomad=False),
        _nomad_record(anonymous_access=False),
    ],
)
def test_nomad_acl_condition_stays_unknown_without_confirmed_typed_fact(record: AuditRecord) -> None:
    assert collect_nomad_additional_cves(_nomad_ctx(), record) == {}


def test_nomad_acl_condition_does_not_cross_target_or_enum_scope() -> None:
    assert collect_nomad_additional_cves(_nomad_ctx(host="other.qa.invalid"), _nomad_record()) == {}
    assert collect_nomad_additional_cves(_nomad_ctx(enum_cve=False), _nomad_record()) == {}


def test_nomad_acl_condition_does_not_cross_endpoint_or_actor(monkeypatch) -> None:
    from redposture_core.modules.nomad import actions

    calls: list[str] = []
    monkeypatch.setattr(actions, "_get", lambda *args, **kwargs: calls.append("get"))
    assert (
        collect_nomad_additional_cves(_nomad_ctx(), _nomad_record(api_endpoint="http://elsewhere.invalid:4646")) == {}
    )
    actor = _nomad_ctx()
    actor.credential = SimpleNamespace(source="provided", token="unverified")
    assert collect_nomad_additional_cves(actor, _nomad_record()) == {}
    assert calls == []


@pytest.mark.parametrize(
    "response",
    [
        HttpResponse(403, b"denied", {}),
        HttpResponse(200, b'{"config":', {}, truncated=True),
        HttpResponse(
            200,
            b'{"config":{"Server":{"Enabled":true},"ACL":{"Enabled":false}},"stats":{"nomad":{"server":"true","leader":"true"},"raft":{"state":"Leader"}}}',
            {},
            redirect_history=("http://login.invalid/",),
        ),
    ],
)
def test_nomad_acl_denied_redirected_or_truncated_is_unknown(monkeypatch, response: HttpResponse) -> None:
    from redposture_core.modules.nomad import actions

    monkeypatch.setattr(actions, "_get", lambda *args, **kwargs: response)
    assert collect_nomad_additional_cves(_nomad_ctx(), _nomad_record()) == {}


def _yarn_context() -> SimpleNamespace:
    return SimpleNamespace(
        host="yarn.qa.invalid",
        port=8088,
        target=SimpleNamespace(scheme="http", path="/"),
        credential=SimpleNamespace(source="anonymous"),
        args=SimpleNamespace(enum_cve=True, timeout=3, retries=0),
        lifecycle_state=SimpleNamespace(http=object()),
    )


def _yarn_record(**overrides: object) -> AuditRecord:
    fields: dict[str, object] = {
        "host": "yarn.qa.invalid",
        "port": 8088,
        "is_yarn": True,
        "detection_status": "confirmed",
        "api_endpoint": "http://yarn.qa.invalid:8088",
        "anonymous_access": True,
    }
    fields.update(overrides)
    return AuditRecord.from_mapping(fields, module="yarn")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("org.apache.hadoop.yarn.server.resourcemanager.scheduler.capacity.conf.ZKConfigurationStore", True),
        ("file", False),
        ("memory", False),
        ("org.example.CustomStore", None),
    ],
)
def test_yarn_config_reader_classifies_only_exact_store_values(monkeypatch, value: str, expected: bool | None) -> None:
    from redposture_core.modules.yarn import actions

    calls: list[tuple[str, str]] = []
    body = {"properties": [{"key": "yarn.scheduler.configuration.store.class", "value": value}]}

    def get(ctx, base, path, **kwargs):
        calls.append((base, path))
        return HttpResponse(200, json.dumps(body).encode(), {"content-type": "application/json"})

    monkeypatch.setattr(actions, "_get", get)
    result = collect_yarn_additional_cves(_yarn_context(), _yarn_record())

    assert calls == [("http://yarn.qa.invalid:8088", "/conf?name=yarn.scheduler.configuration.store.class")]
    facts = result.get("cve_condition_observations", {})
    fact = facts.get("yarn.zk_configuration_store_used")
    if expected is None:
        assert fact is None
    else:
        assert fact["value"] is expected
        assert fact["module"] == "yarn"
        assert fact["host"] == "yarn.qa.invalid"
        assert fact["port"] == 8088
        assert fact["scope"] == "selected_yarn_resource_manager"


@pytest.mark.parametrize(
    "response",
    [
        HttpResponse(403, b"denied", {}),
        HttpResponse(200, b"not json", {}),
        HttpResponse(200, b'{"properties":[', {}, truncated=True),
        HttpResponse(
            200,
            b'{"properties":[]}',
            {"location": "http://login.invalid/"},
            final_url="http://login.invalid/",
            redirect_history=("http://login.invalid/",),
        ),
        HttpResponse(200, b'{"properties":[{"key":"other","value":"file"}]}', {}),
        HttpResponse(
            200,
            b'{"properties":[{"key":"yarn.scheduler.configuration.store.class","value":"zk"},'
            b'{"key":"other","value":"extra"}]}',
            {},
        ),
        HttpResponse(
            200,
            b'{"properties":[{"key":"yarn.scheduler.configuration.store.class"}]}',
            {},
        ),
    ],
)
def test_yarn_denied_or_incomplete_config_is_unknown(monkeypatch, response: HttpResponse) -> None:
    from redposture_core.modules.yarn import actions

    monkeypatch.setattr(actions, "_get", lambda *args, **kwargs: response)
    assert collect_yarn_additional_cves(_yarn_context(), _yarn_record()) == {}


@pytest.mark.parametrize(
    "record",
    [
        _yarn_record(anonymous_access=False),
        _yarn_record(detection_status="probable"),
        _yarn_record(host="elsewhere.invalid"),
        _yarn_record(api_endpoint="http://elsewhere.invalid:8088"),
    ],
)
def test_yarn_reader_requires_confirmed_anonymous_identity_and_same_origin(monkeypatch, record: AuditRecord) -> None:
    from redposture_core.modules.yarn import actions

    calls: list[str] = []
    monkeypatch.setattr(actions, "_get", lambda *args, **kwargs: calls.append(args[2]))
    assert collect_yarn_additional_cves(_yarn_context(), record) == {}
    assert calls == []


def test_yarn_timeout_and_actor_mismatch_leave_condition_unknown(monkeypatch) -> None:
    from redposture_core.modules.yarn import actions

    calls: list[str] = []

    def timeout(*args, **kwargs):
        calls.append("timeout")
        raise TimeoutError("timeout")

    monkeypatch.setattr(actions, "_get", timeout)
    assert collect_yarn_additional_cves(_yarn_context(), _yarn_record()) == {}
    assert calls == ["timeout"]
    calls.clear()

    actor_ctx = _yarn_context()
    actor_ctx.credential = SimpleNamespace(source="provided", token="not-verified")
    assert collect_yarn_additional_cves(actor_ctx, _yarn_record()) == {}
    assert calls == []


def test_yarn_reader_preserves_selected_https_resource_manager_origin(monkeypatch) -> None:
    from redposture_core.modules.yarn import actions

    ctx = _yarn_context()
    ctx.host = "secure-yarn.qa.invalid"
    ctx.port = 8443
    ctx.target = SimpleNamespace(scheme="https", path="/")
    calls: list[tuple[str, str]] = []
    body = {
        "properties": [
            {
                "key": "yarn.scheduler.configuration.store.class",
                "value": "zk",
            }
        ]
    }

    def get(_ctx, base, path, **kwargs):
        calls.append((base, path))
        return HttpResponse(200, json.dumps(body).encode(), {"content-type": "application/json"})

    monkeypatch.setattr(actions, "_get", get)
    record = _yarn_record(
        host=ctx.host,
        port=ctx.port,
        api_endpoint="https://secure-yarn.qa.invalid:8443",
    )
    result = collect_yarn_additional_cves(ctx, record)

    assert calls == [("https://secure-yarn.qa.invalid:8443", "/conf?name=yarn.scheduler.configuration.store.class")]
    assert result["cve_condition_observations"]["yarn.zk_configuration_store_used"]["value"] is True


def test_yarn_reader_keeps_reverse_proxy_base_path(monkeypatch) -> None:
    from redposture_core.modules.yarn import actions

    ctx = _yarn_context()
    ctx.target = SimpleNamespace(scheme="https", path="/proxy")
    calls: list[tuple[str, str]] = []

    def get(_ctx, base, path, **kwargs):
        calls.append((base, path))
        return HttpResponse(
            200,
            b'{"properties":[{"key":"yarn.scheduler.configuration.store.class","value":"zk"}]}',
            {},
        )

    monkeypatch.setattr(actions, "_get", get)
    record = _yarn_record(api_endpoint="https://yarn.qa.invalid:8088/proxy")
    result = collect_yarn_additional_cves(ctx, record)

    assert calls == [("https://yarn.qa.invalid:8088/proxy", "/conf?name=yarn.scheduler.configuration.store.class")]
    assert result["cve_condition_observations"]["yarn.zk_configuration_store_used"]["value"] is True
