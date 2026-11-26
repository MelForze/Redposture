"""Finite product/protocol aliases through actual local callers and typed records.

Supplied provider replies are controlled inputs, not vendor API or ACL proof.
These tests never authenticate, execute commands or contact a service.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.clients.zookeeper import ZkImplementationFingerprint, ZkKeeperVirtualProbe
from redposture_core.console import Console
from redposture_core.modules.gitlab.stage import _merge_detected_surfaces
from redposture_core.modules.keeper import stage as keeper_stage
from redposture_core.modules.registry import actions as registry
from redposture_core.modules.registry import stage as registry_stage
from redposture_core.modules.zookeeper import engine as keeper_engine
from redposture_core.stage_runtime import AuditCredentialRun, AuditHookContext
from tests.test_stage_keeper import _protocol_detect


@pytest.fixture(autouse=True)
def restore_registry_transport():
    before = getattr(registry._THREAD_LOCAL_HTTP, "state", None)
    yield
    registry._THREAD_LOCAL_HTTP.state = before


def public(payload: dict[str, Any], module: str) -> dict[str, Any]:
    return json.loads(json.dumps(AuditRecord.from_mapping(payload, module=module).to_dict()))


@pytest.mark.parametrize("provider_state", ["foreign", "unavailable", "gitlab", "harbor", "nexus"])
def test_registry_optional_brand_aliases_keep_provider_none_false_and_true(monkeypatch, provider_state):
    requests = []

    def request(_host, _port, _method, path, _timeout, **_kwargs):
        requests.append(path)
        assert path == "/v2/"
        return 200, b"{}", {"docker-distribution-api-version": "registry/2.0"}, None

    monkeypatch.setattr(registry, "_http_request", request)
    expected: dict[str, bool | None] = {}
    reply: tuple[dict[str, str] | None, str | None]
    for vendor in ("gitlab", "harbor", "nexus"):
        if provider_state == "unavailable":
            reply = (None, "controlled vendor request unavailable")
            expected[vendor] = None
        elif provider_state == vendor:
            reply = ({"harbor_version": "v2.11.1"} if vendor == "harbor" else {"version": "17.8.1"}, None)
            expected[vendor] = True
        else:
            reply = (None, "not " + vendor)
            expected[vendor] = False
        monkeypatch.setattr(registry, "_fetch_" + vendor + "_info", lambda *_a, _reply=reply, **_k: _reply)
    result = registry._audit_registry_host_core(
        "qa.invalid",
        5443,
        1,
        0,
        username=None,
        password=None,
        token=None,
        docker=False,
        show_images=False,
        show_tags=False,
        repository=None,
        tag=None,
        metadata=False,
        harbor=False,
        gitlab=False,
        nexus=False,
        assets=False,
        inspect=False,
        image=None,
        download=False,
        download_dir="unused",
        console=Console(),
        debug=False,
    )
    assert requests == ["/v2/"]
    assert result["is_registry"] is True and result["status"] == "open_no_auth"
    # These three typed aliases use the same Registry producer. Labelling a
    # record here is carrier coverage, not confirmation of that selected vendor.
    for module in ("docker-registry", "harbor", "nexus"):
        output = public(result, module)
        for vendor, value in expected.items():
            assert "is_" + vendor in output
            assert output["is_" + vendor] is value
        assert output["is_registry"] is True
        assert "provided_credentials_ok" not in output
        assert output["provided_credentials"] is False
        assert output["auth_required"] is False


def test_plain_registry_detect_leaves_unobserved_brand_none_instead_of_core_negative(monkeypatch):
    monkeypatch.setattr(
        registry,
        "_http_request",
        lambda *_a, **_k: (200, b"{}", {"docker-distribution-api-version": "registry/2.0"}, None),
    )
    monkeypatch.setattr(registry, "_fetch_nexus_info", lambda *_a, **_k: (None, "not nexus"))
    monkeypatch.setattr(registry, "_fetch_harbor_info", lambda *_a, **_k: (None, "not harbor"))
    args = parse_args(["docker-registry", "-t", "qa.invalid", "--retries", "0"])
    spec = registry_stage.build_registry_spec(args, product="docker-registry")
    ctx = AuditHookContext(
        args=args,
        logger=None,
        host="qa.invalid",
        port=5443,
        credential=AuditCredentialRun(source="anonymous"),
        lifecycle_state=registry.RegistryLifecycleState(),
    )
    assert spec.detect is not None
    record = public(spec.detect(ctx).to_dict(), "docker-registry")
    assert record["is_registry"] is True and record["status"] == "open_no_auth"
    assert record["is_gitlab"] is None and record["is_harbor"] is None
    assert record["is_nexus"] is False
    assert "provided_credentials_ok" not in record
    assert record["provided_credentials"] is False


@pytest.mark.parametrize("layout", ["web", "both", "registry", "foreign", "unknown_vendor", "transport"])
def test_gitlab_root_product_and_lifecycle_aliases_follow_actual_surface_merger(layout):
    web_ok = layout in {"web", "both"}
    web_status = "fail" if layout == "transport" else "detected" if web_ok else "not_gitlab"
    web = {
        "host": "qa.invalid",
        "port": 5050,
        "is_gitlab": web_ok,
        "status": web_status,
        "login_page": web_ok,
        "error": "controlled web transport failure" if layout == "transport" else None,
    }
    registry_ok = layout in {"both", "registry"}
    registry_record = {
        "host": "qa.invalid",
        "port": 5050,
        "is_registry": layout not in {"web", "transport"},
        "is_gitlab": True if registry_ok else None if layout == "unknown_vendor" else False,
        "is_harbor": None,
        "is_nexus": False,
        "status": "fail" if layout == "transport" else "auth_required",
        "provided_credentials_ok": None,
        "gitlab_info": {"version": "17.8.1"} if registry_ok else None,
    }
    frozen_web = json.loads(json.dumps(web))
    frozen_registry = json.loads(json.dumps(registry_record))
    output = json.loads(json.dumps(_merge_detected_surfaces(None, web, registry_record).to_dict()))
    assert web == frozen_web and registry_record == frozen_registry
    assert output["is_gitlab"] is (web_ok or registry_ok)
    assert output["status"] == ("detected" if registry_ok and not web_ok else web_status)
    assert (
        output["gitlab_surface"]
        == {
            "web": "web",
            "both": "web_and_registry",
            "registry": "container_registry",
            "foreign": "none",
            "unknown_vendor": "none",
            "transport": "none",
        }[layout]
    )
    assert output["login_page"] is web_ok
    assert output.get("provided_credentials_ok") is not True
    if layout == "registry":
        # Root product confirmed by the selected Registry surface; auth state
        # and provider None/False are distinct and not a web login-page proof.
        assert output["is_registry"] is True
        assert output["is_harbor"] is None and output["is_nexus"] is False
    else:
        assert "is_registry" not in output and "is_harbor" not in output and "is_nexus" not in output
    if registry_ok:
        assert output["container_registry"] == registry_record
        assert output["container_registry"]["status"] == "auth_required"
        assert output["container_registry"]["provided_credentials_ok"] is None
    else:
        assert output["container_registry"] is None
    if layout == "transport":
        assert output["error"] == web["error"]


@pytest.mark.parametrize(
    "case",
    [
        "four_letter_keeper",
        "four_letter_apache",
        "virtual_confirmed",
        "virtual_unconfirmed",
        "virtual_error",
        "protocol_failure",
    ],
)
def test_keeper_protocol_virtual_and_lifecycle_aliases_remain_independent(monkeypatch, case):
    args = parse_args(["keeper", "-t", "qa.invalid", "--retries", "0"])
    spec = keeper_stage.build_keeper_spec(args)
    assert spec.lifecycle_state_factory is not None and spec.detect is not None and spec.is_detected is not None
    state = spec.lifecycle_state_factory(None)
    calls: list[str] = []

    class AnonymousClient:
        def probe_keeper_virtual_nodes(self):
            calls.append("virtual")
            if case == "virtual_error":
                raise OSError("controlled virtual read unavailable")
            return ZkKeeperVirtualProbe(
                case == "virtual_confirmed",
                api_version=2 if case == "virtual_confirmed" else None,
                children=("api_version", "feature_flags") if case == "virtual_confirmed" else (),
                reason=None if case == "virtual_confirmed" else "virtual children incomplete",
            )

        def close(self):
            return None

    def protocol_detect(ctx, options):
        calls.append("protocol")
        if case == "protocol_failure":
            return {
                "host": ctx.host,
                "port": ctx.port,
                "is_zookeeper": False,
                "status": "fail",
                "auth_required": None,
                "error": "controlled protocol unavailable",
            }
        record = _protocol_detect(ctx, options)
        ctx.lifecycle_state.anonymous_client = AnonymousClient()
        return record

    def fingerprint(*_a, **_k):
        calls.append("fingerprint")
        assert case != "protocol_failure"
        if case == "four_letter_keeper":
            return ZkImplementationFingerprint("clickhouse-keeper", True, "confirmed")
        if case == "four_letter_apache":
            return ZkImplementationFingerprint("apache-zookeeper", False, "confirmed")
        return ZkImplementationFingerprint("zookeeper-compatible", None, "unconfirmed")

    # The selected product wrapper has an unrelated optional DDL probe; its
    # result is outside this protocol/brand alias corpus and must not do I/O.
    monkeypatch.setattr(keeper_stage.actions, "probe_ddl_access", lambda *_a: ("Unknown", "outside alias scope"))
    monkeypatch.setattr(keeper_engine.zookeeper_actions, "detect_zookeeper", protocol_detect)
    monkeypatch.setattr(keeper_engine, "fingerprint_zookeeper_implementation", fingerprint)
    ctx = AuditHookContext(
        args=args,
        logger=None,
        host="qa.invalid",
        port=9181,
        credential=AuditCredentialRun(source="anonymous"),
        lifecycle_state=state,
    )
    record = spec.detect(ctx)
    output = json.loads(json.dumps(record.to_dict()))
    confirmed = case in {"four_letter_keeper", "virtual_confirmed"}
    assert spec.is_detected(record) is confirmed
    assert output["is_zookeeper_compatible"] is (case != "protocol_failure")
    assert output["status"] == (
        "fail"
        if case == "protocol_failure"
        else "not_keeper"
        if case == "four_letter_apache"
        else "open_no_auth"
        if confirmed
        else "not_keeper_unconfirmed"
    )
    assert output["is_keeper"] is (True if confirmed else False if case == "four_letter_apache" else None)
    if case.startswith("virtual_"):
        assert calls == ["protocol", "fingerprint", "virtual"]
        assert output["keeper_virtual_probe"]["confirmed"] is (case == "virtual_confirmed")
        if case == "virtual_error":
            assert output["keeper_virtual_probe"]["reason"] == "controlled virtual read unavailable"
    elif case == "protocol_failure":
        assert calls == ["protocol"]
        assert "keeper_virtual_probe" not in output
        assert output["error"] == "controlled protocol unavailable"
    else:
        assert calls == ["protocol", "fingerprint"]
        assert output["keeper_virtual_probe"] is None
