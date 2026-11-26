"""UNEXECUTED first-pass review regressions, before proof/ref-walk fixes."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.modules.yarn import completed_discovery as module
from redposture_core.stage_runtime import AuditCredentialRun, AuditHookContext


@pytest.mark.parametrize(
    "field,value",
    [
        ("host", "other.invalid"),
        ("port", 9443),
        ("module", "other"),
        ("service", "another-service"),
        ("status", "auth_required"),
        ("auth_required", True),
        ("anonymous_access", False),
        ("api_endpoint", "http://qa.invalid:8088/other"),
    ],
)
def test_unchanged_private_nonce_cannot_project_different_public_proof(field: str, value: Any) -> None:
    published: list[Any] = []
    capsules: list[Any] = []

    def publish(payload: Any) -> bool:
        published.append(payload)
        return True

    def opener(_payload: Any, factory: Any) -> Any:
        capsule = factory(lambda: False)
        capsules.append(capsule)
        return capsule

    args = SimpleNamespace(discover=True, discover_time=30, output_format="json")
    ctx = AuditHookContext(
        args,
        object(),
        "qa.invalid",
        8088,
        AuditCredentialRun(),
        publish_completed_frontier=publish,
        open_completed_data_checkpoint=opener,
    )
    prior = {
        "host": "qa.invalid",
        "port": 8088,
        "module": "yarn",
        "service": "yarn",
        "is_yarn": True,
        "status": "open_no_auth",
        "api_endpoint": "http://qa.invalid:8088/proxy",
        "anonymous_access": True,
        "auth_required": False,
    }
    module.build_collector(ctx, prior)
    try:
        assert len(published) == len(capsules) == 1
        altered = {**published[0], field: value, "cancelled": True}
        assert altered[module.PRIVATE_CONTEXT] == published[0][module.PRIVATE_CONTEXT]
        with pytest.raises(ValueError, match="proof|target|context|access"):
            module.materialize_checkpoint(capsules[0], AuditRecord.from_mapping(altered, module="yarn"), "json")
    finally:
        for capsule in capsules:
            capsule.close()


def test_append_does_not_walk_all_previous_reference_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    class NoWalk(dict):
        def __iter__(self) -> Any:
            raise AssertionError("one event must not walk all previous reference keys")

        def keys(self) -> Any:
            raise AssertionError("one event must not copy all previous reference keys")

    owner = module._Journal()
    monkeypatch.setattr(owner, "_disk_refs", NoWalk({f"old-disk-{i}": None for i in range(1000)}))
    monkeypatch.setattr(owner, "_spool_refs", NoWalk({f"old-spool-{i}": None for i in range(1000)}))
    try:
        assert (
            owner.append_event(
                {
                    "kind": "finding",
                    "finding": {"value": "owned-small"},
                    "location": {"object": "/conf"},
                    "identity": ["value", "own-one"],
                }
            )
            == 1
        )
        assert (
            owner.append_event(
                {
                    "kind": "finding",
                    "finding": {"value": "owned-two"},
                    "location": {"object": "/conf"},
                    "identity": ["value", "own-two"],
                }
            )
            == 2
        )
    finally:
        owner.finish()
