"""Selected PVE actor, sealed writer and acknowledged completed-prefix output."""

from __future__ import annotations

import gc
import threading
import weakref
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.modules.proxmox import completed_discovery as module
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.stage_runtime import AuditCredentialRun, AuditHookContext, LineOutputSink

TOKEN = "reader@pve!qa=owned-secret"
VALUE = "owned-pve-completed-password"


@pytest.mark.parametrize("discover", [False, True])
def test_checkpoint_resources_are_opt_in_for_discovery_data_only(discover: bool) -> None:
    from redposture_core.cli_args import parse_args
    from redposture_core.modules.proxmox.stage import build_proxmox_spec
    from redposture_core.stage_runtime import AuditCommandRunner

    args = parse_args(["proxmox", "-t", "127.0.0.1:8006", *(["--discover"] if discover else [])])
    runner = AuditCommandRunner(args=args, spec=build_proxmox_spec(args))
    try:
        assert callable(runner.spec.materialize_completed_data_checkpoint) is discover
        assert callable(runner.spec.close_completed_data_checkpoint) is discover
        assert (module.PRIVATE_CONTEXT in runner.spec.structured_output_redact_fields) is discover
        detect = runner._ctx(
            "127.0.0.1", 8006, None, AuditCredentialRun(), phase="detect", run_deep_checks=False, debug_emit=None
        )
        assert detect.open_completed_data_checkpoint is None
        data = runner._ctx(
            "127.0.0.1", 8006, None, AuditCredentialRun(), phase="data", run_deep_checks=True, debug_emit=None
        )
        # _ctx outside an active credential ledger must never open a resource,
        # even for an opted-in module. Actual positive opening is exercised by
        # opened() and the command-runner SIGINT tests.
        assert data.open_completed_data_checkpoint is None
    finally:
        runner._close_all_lifecycle_states()


def opened(token: str = TOKEN, username: str | None = None) -> tuple[Any, Any, Any, Any]:
    headers = {"Authorization": "PVEAPIToken=" + token if not token.startswith("PVEAPIToken=") else token}
    state = SimpleNamespace(
        scheme="https",
        host="qa.invalid",
        port=8006,
        http=object(),
        resolved_auth=(headers, "pveapitoken", username, None, []),
    )
    published = []
    ctx = AuditHookContext(
        SimpleNamespace(discover=True, output_format="json"),
        object(),
        "qa.invalid",
        8006,
        AuditCredentialRun(token=token, source="provided"),
        lifecycle_state=state,
        publish_completed_frontier=lambda data: published.append(data) is None,
        open_completed_data_checkpoint=lambda _data, factory: factory(lambda: False),
    )
    prior = AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_proxmox": True,
            "status": "token_ok",
            "auth_required": True,
            "auth_method": "pveapitoken",
            "auth_username": username,
        },
        module="proxmox",
        service="proxmox",
    )
    resource = module.open_checkpoint(ctx, prior, state)
    assert resource is not None and len(published) == 1
    return resource, AuditRecord.from_mapping(published[0], module="proxmox"), ctx, state


def add(resource: Any, value: str = VALUE) -> None:
    resource.findings.append({"sample": value, "reason": "password", "endpoint": "/storage", "path": "$[0].password"})


@pytest.mark.parametrize("token,username", [(TOKEN, None), (TOKEN, "reader@pve"), ("PVEAPIToken=" + TOKEN, None)])
def test_normal_token_forms_do_not_invent_missing_server_username(token: str, username: str | None) -> None:
    resource, record, _ctx, _state = opened(token, username)
    try:
        add(resource)
        result = module.materialize_checkpoint(resource, record, "json").to_dict()
        assert result["auth_username"] is username
        assert result["status"] == "token_ok" and result["auth_required"] is True
        assert [row["sample"] for row in result["findings"]] == [VALUE]
    finally:
        resource.close()


@pytest.mark.parametrize(
    "field,value",
    [
        ("host", "other.invalid"),
        ("port", 9443),
        ("module", "other"),
        ("service", "other"),
        ("status", "open_no_auth"),
        ("auth_required", False),
        ("auth_username", "other@pve"),
        ("auth_method", "anonymous"),
        (module.PRIVATE_CONTEXT, "another-invocation"),
    ],
)
def test_projection_rejects_replaced_target_or_access_proof(field: str, value: Any) -> None:
    resource, record, _ctx, _state = opened()
    try:
        add(resource)
        with pytest.raises(ValueError, match="context|proof"):
            module.materialize_checkpoint(
                resource, AuditRecord.from_mapping({**record.to_dict(), field: value}, module="proxmox"), "json"
            )
    finally:
        resource.close()


def test_changed_token_cannot_commit_under_previous_actor() -> None:
    resource, record, _ctx, state = opened()
    try:
        add(resource)
        state.resolved_auth = (
            {"Authorization": "PVEAPIToken=reader@pve!qa=another-secret"},
            "pveapitoken",
            None,
            None,
            [],
        )
        with pytest.raises(ValueError, match="token context|actor"):
            add(resource, "wrong-actor-value")
        assert len(resource.findings) == 1
        projected = module.materialize_checkpoint(resource, record, "json").to_dict()
        assert [row["sample"] for row in projected["findings"]] == [VALUE]
    finally:
        resource.close()


@pytest.mark.parametrize("kind", ["sources", "metadata"])
def test_changed_actor_cannot_replace_completed_source_or_capability_snapshot(kind: str) -> None:
    resource, record, _ctx, state = opened()
    source = {"id": "proxmox.global_storage_config", "requested": 1, "read": 0, "complete": False}
    try:
        add(resource)
        resource.source_snapshot([source])
        resource.metadata_snapshot({"cap_modify": False})
        state.resolved_auth = (
            {"Authorization": "PVEAPIToken=other@pve!qa=other-secret"},
            "pveapitoken",
            None,
            None,
            [],
        )
        with pytest.raises(ValueError, match="token context|actor"):
            if kind == "sources":
                resource.source_snapshot([{**source, "read": 1, "complete": True}])
            else:
                resource.metadata_snapshot({"cap_modify": True})
        projected = module.materialize_checkpoint(resource, record, "json").to_dict()
        assert projected["cap_modify"] is False
        assert projected["discover_sources"] == [source]
        assert [row["sample"] for row in projected["findings"]] == [VALUE]
        assert "token context" in projected["data_checkpoint_error"]
    finally:
        resource.close()


def test_pending_source_is_not_falsely_complete_after_seal() -> None:
    resource, record, _ctx, _state = opened()
    try:
        add(resource)
        row = {
            "id": "proxmox.global_storage_config",
            "requested": 1,
            "read": 0,
            "denied": 0,
            "unsupported": False,
            "complete": False,
        }
        resource.source_snapshot([row])
        row["complete"] = True
        projected = module.materialize_checkpoint(resource, record, "json").to_dict()
        assert projected["discover_sources"][0]["complete"] is False
        with pytest.raises(NestedSchedulerCancelled):
            add(resource, "late-value")
        resource.source_snapshot([{**row, "read": 1}])
        assert projected["partial"] is True and projected["cancelled"] is True
        assert resource.sources[0]["read"] == 0
    finally:
        resource.close()


@pytest.mark.parametrize("written", [False, True])
def test_ack_replays_only_unwritten_values(tmp_path: Path, written: bool) -> None:
    resource, record, _ctx, _state = opened()
    add(resource)
    sink = LineOutputSink(str(tmp_path / "out.txt"), lambda _line: None)
    if not written:
        sink.close()
    try:
        assert (
            resource.emit(
                VALUE,
                lambda: sink.emit_many_ack(
                    [f'PROXMOX\tqa.invalid\t8006\t [!] Pass Value="{VALUE}" Place="/storage$[0].password"']
                ),
            )
            is written
        )
        projected = module.materialize_checkpoint(resource, record, "txt").to_dict()
        pending = Path(projected["_stream_lines_file"])
        try:
            assert pending.read_text().count(VALUE) == int(not written)
        finally:
            pending.unlink()
    finally:
        sink.close()
        resource.close()


def test_output_callback_holds_no_registry_or_admission_lock() -> None:
    resource, _record, _ctx, _state = opened()
    add(resource)
    checks = []

    def writer() -> bool:
        def inspect() -> None:
            for lock in (resource.admission, resource.findings._lock):
                acquired = lock.acquire(timeout=1)
                checks.append(acquired)
                if acquired:
                    lock.release()

        thread = threading.Thread(target=inspect)
        thread.start()
        thread.join(3)
        assert checks == [True, True]
        return True

    try:
        assert resource.emit(VALUE, writer) is True
    finally:
        resource.close()


def test_emission_metadata_failure_preserves_written_supplement(monkeypatch: pytest.MonkeyPatch) -> None:
    resource, record, _ctx, _state = opened()
    add(resource)

    def fail(*_args: Any) -> None:
        raise OSError("owned emission metadata disk error END")

    monkeypatch.setattr(resource.findings, "mark_emitted", fail)
    try:
        assert resource.emit(VALUE, lambda: True) is True
        projected = module.materialize_checkpoint(resource, record, "txt").to_dict()
        path = Path(projected["_stream_lines_file"])
        try:
            assert VALUE not in path.read_text()
        finally:
            path.unlink()
        assert projected["data_checkpoint_error"].endswith("END")
    finally:
        resource.close()


def test_ticket_rotation_and_supplied_pair_mismatch_are_distinct_contexts() -> None:
    resource, _record, ctx, state = opened()
    resource.close()
    ctx = replace(ctx, credential=AuditCredentialRun(username="reader@pam", password="owned-pass", source="provided"))
    state.resolved_auth = (
        {"Cookie": "PVEAuthCookie=owned-ticket-one", "CSRFPreventionToken": "owned-csrf"},
        "password",
        "reader@pam",
        "owned-pass",
        [],
    )
    original = module.actor_digest(ctx, state)
    state.resolved_auth = (
        {"Cookie": "PVEAuthCookie=owned-ticket-two", "CSRFPreventionToken": "owned-csrf"},
        "password",
        "reader@pam",
        "owned-pass",
        [],
    )
    assert module.actor_digest(ctx, state) != original
    state.resolved_auth = ({"Cookie": "PVEAuthCookie=owned-ticket-two"}, "password", "another@pam", "owned-pass", [])
    with pytest.raises(ValueError, match="password context"):
        module.actor_digest(ctx, state)


def test_custom_headers_and_effective_proxy_are_bound_without_serializing_objects() -> None:
    from redposture_core.http_headers import custom_http_headers

    resource, _record, ctx, state = opened()
    try:
        original = module.actor_digest(ctx, state)
        with custom_http_headers([("X-QA-Scope", "another-context")]):
            assert module.actor_digest(ctx, state) != original
        ctx.args._proxy_config = SimpleNamespace(raw_url="socks5://127.0.0.1:19001")
        assert module.actor_digest(ctx, state) != original
    finally:
        resource.close()


def test_per_field_actor_check_does_not_walk_full_history() -> None:
    class NoWalk(list):
        def __iter__(self):
            raise AssertionError("actor check must not replay all credentials")

    resource, _record, ctx, state = opened()
    try:
        state.resolved_auth = (*state.resolved_auth[:4], NoWalk([{}] * 10000))
        for _ in range(32):
            assert module.actor_digest(ctx, state) == resource.digest
    finally:
        resource.close()


def test_status_metadata_is_owned_and_cannot_replace_auth_proof() -> None:
    resource, record, _ctx, _state = opened()
    try:
        metadata = {
            "cap_read": True,
            "cap_modify": False,
            "added_user": "owned-created@pve",
            "added_password": "owned-new-user-password",
            "auth_attempts": [{"status": "accepted", "nested": {"source": "original"}}],
            "status": "open_no_auth",
        }
        resource.metadata_snapshot(metadata)
        metadata["auth_attempts"][0]["nested"]["source"] = "changed-after-snapshot"
        projected = module.materialize_checkpoint(resource, record, "json").to_dict()
        assert projected["cap_read"] is True and projected["cap_modify"] is False
        assert (
            projected["added_user"] == "owned-created@pve" and projected["added_password"] == "owned-new-user-password"
        )
        assert projected["auth_attempts"][0]["nested"]["source"] == "original"
        assert projected["status"] == "token_ok" and projected["auth_required"] is True
    finally:
        resource.close()


def test_sealed_result_does_not_retain_request_context() -> None:
    resource, record, ctx, state = opened()
    reference = weakref.ref(ctx)
    add(resource)
    projected = module.materialize_checkpoint(resource, record, "json")
    resource.close()
    del ctx, state
    gc.collect()
    assert reference() is None
    assert [row["sample"] for row in projected.extra["findings"]] == [VALUE]


def test_full_disk_value_outlives_request_and_capsule() -> None:
    from redposture_core.discovery_values import DiskBackedText

    resource, record, _ctx, _state = opened()
    value = DiskBackedText()
    value.append_text("owned-large-λ-" * 10000)
    value.finish()
    expected = value.digest
    resource.findings.append({"sample": value, "reason": "password", "endpoint": "/storage", "path": "$[0].password"})
    projected = module.materialize_checkpoint(resource, record, "json")
    resource.close()
    del value
    assert projected.extra["findings"][0]["sample"].digest == expected


def test_seal_waits_for_one_inflight_ack_unit() -> None:
    resource, _record, _ctx, _state = opened()
    add(resource)
    entered, release, started, sealed = (threading.Event() for _ in range(4))
    results = []

    def writer():
        entered.set()
        assert release.wait(3)
        return True

    def emit():
        results.append(resource.emit(VALUE, writer))

    def seal():
        started.set()
        resource.seal()
        sealed.set()

    first = threading.Thread(target=emit)
    second = threading.Thread(target=seal)
    try:
        first.start()
        assert entered.wait(2)
        second.start()
        assert started.wait(2)
        assert not sealed.wait(0.02)
    finally:
        release.set()
        first.join(4)
        second.join(4)
        resource.close()
    assert results == [True] and sealed.is_set()
    assert [(row["sample"], written) for row, written in resource.findings.iter_with_emission()] == [(VALUE, True)]
