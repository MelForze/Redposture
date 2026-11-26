"""Local YARN journal ownership, linearization and actor-context contracts."""

from __future__ import annotations

import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.data_discovery import render_discovery
from redposture_core.discovery_values import DiskBackedText, iter_json_chunks
from redposture_core.modules.yarn import completed_discovery as module
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.secret_detection import fingerprint
from redposture_core.stage_runtime import AuditCredentialRun, AuditHookContext, LineOutputSink

SECRET = "owned-completed-discovery!42"
CONTEXT = {"invocation": "owned-one", "origin": "http://qa.invalid:8088/proxy", "request_context": "anonymous"}


def finding(value: Any = SECRET) -> tuple[dict[str, Any], tuple[str, str]]:
    digest = fingerprint(value)
    return {
        "type": "password",
        "confidence": "high",
        "detectors": ["sensitive_field"],
        "value": value,
        "fingerprint": digest,
        "object_path": "$.rm_configuration.properties[0].value",
        "source": "anonymous",
    }, ("value", digest)


def record(context: Any = None) -> AuditRecord:
    return AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 8088,
            "module": "yarn",
            "service": "yarn",
            "api_endpoint": CONTEXT["origin"],
            "is_yarn": True,
            "status": "open_no_auth",
            "auth_required": False,
            "anonymous_access": True,
            "cancelled": True,
            "error": "owned full cancellation cause END",
            module.PRIVATE_CONTEXT: CONTEXT if context is None else context,
        },
        module="yarn",
    )


def pair(stopped: Any = lambda: False) -> tuple[Any, Any]:
    capsule = module.Capsule(CONTEXT, stopped, "anonymous", record().to_dict())
    return capsule, module._CheckpointRegistry(capsule)


def add(registry: Any, value: Any = SECRET) -> tuple[str, str]:
    item, identity = finding(value)
    registry.add(item, identity=identity, location={"object": "/conf", "property_key": "password", "property_index": 0})
    return identity


def test_current_normal_registry_is_not_finished_or_unlinked_by_auxiliary_close() -> None:
    capsule, registry = pair()
    identity = add(registry)
    capsule.close()
    capsule.close()
    assert registry.lookup(identity)["value"] == SECRET
    with pytest.raises(NestedSchedulerCancelled):
        add(registry, "late-must-not-publish")
    assert len(registry) == 1


@pytest.mark.parametrize("field", ["invocation", "origin", "request_context"])
def test_projection_rejects_other_request_context_even_when_generic_actor_tuple_matches(field: str) -> None:
    capsule, registry = pair()
    add(registry)
    try:
        with pytest.raises(ValueError, match="request context mismatch"):
            module.materialize_checkpoint(capsule, record({**CONTEXT, field: "another-context"}), "json")
    finally:
        capsule.close()


def test_source_checkpoint_counts_closed_property_before_source_context_exits() -> None:
    capsule = module.Capsule(CONTEXT, lambda: False, "anonymous", record().to_dict())
    args = SimpleNamespace(discover=True, discover_time=30, output_format="json")
    ctx = AuditHookContext(args, object(), "qa.invalid", 8088, AuditCredentialRun())
    collector = module._CheckpointCollector(ctx, record().to_dict(), capsule)
    collector.declare_sources("exposed_rm_configuration")
    try:
        with collector.source_attempt(module.SOURCE, scope="validated_returned_conf_property_rows") as evidence:
            evidence.status = 200
            evidence.accept()
            collector.checkpoint_property(evidence.count, 200)
            collector.add("rm_configuration.properties[0].value", SECRET, field_name="password")
            projected = module.materialize_checkpoint(capsule, record(), "json").to_dict()
            (source,) = projected["content_discovery"]["sources"]
            assert source["read"] == 1 and source["complete"] is False
            assert source["denied"] == 0 and projected["auth_required"] is False
    finally:
        capsule.close()


def test_cancel_before_emit_replays_once_and_does_not_call_writer() -> None:
    stopped = threading.Event()
    capsule, registry = pair(stopped.is_set)
    identity = add(registry)
    written: list[bool] = []
    stopped.set()
    try:
        assert capsule.emit(identity, lambda: written.append(True) is None) is False
        projected = module.materialize_checkpoint(capsule, record(), "txt").to_dict()
        lines = render_discovery("yarn", projected)
        assert sum(SECRET in line for line in lines) == 1
        assert any("status:partial" in line for line in lines)
        assert not written
    finally:
        capsule.close()


def test_sink_write_before_legacy_mark_is_not_replayed(tmp_path: Path) -> None:
    capsule, registry = pair()
    identity = add(registry)
    path = tmp_path / "saved.txt"
    sink = LineOutputSink(str(path), lambda _line: None)
    line = f'YARN\tqa.invalid\t8088\t [!] Pass Value="{SECRET}" Place="$.rm_configuration.properties[0].value"'
    try:
        assert capsule.emit(identity, lambda: sink.emit_many_ack([line])) is True
        # Deliberately no registry.mark_emitted: the capsule acknowledgement is
        # the durable boundary before the legacy caller's subsequent mark.
        projected = module.materialize_checkpoint(capsule, record(), "txt").to_dict()
        sink.emit_many(render_discovery("yarn", projected))
    finally:
        sink.close()
        capsule.close()
    assert path.read_text().count(SECRET) == 1
    assert "status:partial" in path.read_text()


def test_seal_waits_for_ack_unit_without_store_or_finding_lock_during_callback() -> None:
    capsule, registry = pair()
    identity = add(registry)
    entered, release, sealed = (threading.Event() for _ in range(3))
    failures: list[BaseException] = []
    snapshots: list[Any] = []

    def writer() -> bool:
        assert capsule.store_lock.acquire(blocking=False)
        capsule.store_lock.release()
        acquired: list[bool] = []

        def inspect() -> None:
            got = registry._lock.acquire(timeout=1)
            acquired.append(got)
            if got:
                registry._lock.release()

        thread = threading.Thread(target=inspect)
        thread.start()
        thread.join(2)
        assert acquired == [True]
        entered.set()
        assert release.wait(2)
        return True

    def emit() -> None:
        try:
            assert capsule.emit(identity, writer) is True
        except BaseException as exc:
            failures.append(exc)

    def seal() -> None:
        try:
            snapshots.append(capsule.seal())
            sealed.set()
        except BaseException as exc:
            failures.append(exc)

    producer, observer = threading.Thread(target=emit), threading.Thread(target=seal)
    producer.start()
    try:
        assert entered.wait(2)
        observer.start()
        assert not sealed.wait(0.05)
    finally:
        release.set()
        producer.join(2)
        if observer.ident is not None:
            observer.join(2)
    try:
        assert not failures and sealed.is_set()
        assert snapshots[0].owner.was_written(identity) is True
    finally:
        capsule.close()


def test_journal_torn_insert_keeps_prior_highwater_and_full_storage_cause(monkeypatch: pytest.MonkeyPatch) -> None:
    capsule, registry = pair()
    add(registry)
    owner = capsule._owner
    original = owner._db
    detail = "owned journal insert failure " + "full-cause-" * 30 + "END"

    class Connection:
        failed = False

        def execute(self, sql: str, *args: Any) -> Any:
            if sql.startswith("INSERT OR IGNORE INTO emitted") and not self.failed:
                self.failed = True
                raise OSError(detail)
            return original.execute(sql, *args)

        def __getattr__(self, name: str) -> Any:
            return getattr(original, name)

    monkeypatch.setattr(owner, "_db", Connection())
    add(registry, "second-committed-registry-but-journal-failed")
    try:
        assert capsule._high_water == 1 and owner._count == 1
        projected = module.materialize_checkpoint(capsule, record(), "json").to_dict()
        assert {row["value"] for row in projected["content_discovery"]["findings"]} == {SECRET}
        assert projected["data_checkpoint_error"] == detail
        assert projected["status"] == "open_no_auth"
    finally:
        capsule.close()


def test_written_ack_storage_failure_keeps_exact_once_supplement(monkeypatch: pytest.MonkeyPatch) -> None:
    capsule, registry = pair()
    identity = add(registry)
    detail = "owned emission metadata disk failure FULL-END"

    def fail(*_args: Any) -> None:
        raise OSError(detail)

    monkeypatch.setattr(capsule._owner, "acknowledge", fail)
    try:
        assert capsule.emit(identity, lambda: True) is True
        projected = module.materialize_checkpoint(capsule, record(), "txt").to_dict()
        assert not any(SECRET in line for line in render_discovery("yarn", projected))
        assert projected["data_checkpoint_error"] == detail
    finally:
        capsule.close()


def test_sealed_disk_value_outlives_original_worker_and_resource() -> None:
    value = DiskBackedText()
    value.append_text("Qa7-large-owned-" * 10000)
    value.finish()
    expected = value.digest
    capsule, registry = pair()
    add(registry, value)
    projected = module.materialize_checkpoint(capsule, record(), "json").to_dict()
    capsule.close()
    del registry, value
    (finding_row,) = projected["content_discovery"]["findings"]
    assert finding_row["value"].digest == expected
    encoded = iter_json_chunks(projected)
    assert sum(len(chunk) for chunk in encoded) > 100000


def test_existing_inventory_snapshot_is_owned_and_not_reencoded_per_property() -> None:
    capsule, registry = pair()
    inventory = {"apps": [{"id": "application_1_1", "name": "owned"}], "app_specs": [], "apps_access": "allowed"}
    capsule.inventory(inventory)
    inventory["apps"][0]["name"] = "mutated-by-caller"
    add(registry)
    try:
        projected = module.materialize_checkpoint(capsule, record(), "json").to_dict()
        assert projected["apps"][0]["name"] == "owned"
        assert capsule._high_water == 2
    finally:
        capsule.close()


def test_default_scan_has_no_checkpoint_factory_or_io(monkeypatch: pytest.MonkeyPatch) -> None:
    from redposture_core.modules.yarn import actions, stage

    args = SimpleNamespace(discover=False)

    def forbidden(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("ordinary scan cannot construct checkpoint resources")

    monkeypatch.setattr(module, "Capsule", forbidden)
    spec = stage.build_yarn_spec(args)
    assert spec.preserve_completed_frontier is False
    assert spec.materialize_completed_data_checkpoint is None and spec.close_completed_data_checkpoint is None
    ctx = SimpleNamespace(args=args, host="qa.invalid", port=8088)
    prior = {"is_yarn": True, "api_endpoint": "http://qa.invalid:8088"}
    result = actions.data_record(ctx, prior)
    assert "content_discovery" not in result


def test_private_invocation_identity_does_not_capture_header_values_or_raw_metadata() -> None:
    from redposture_core.http_headers import custom_http_headers

    published: list[Any] = []
    capsules: list[Any] = []

    def publish(payload: Any) -> bool:
        published.append(payload)
        return True

    def open_checkpoint(payload: Any, factory: Any) -> Any:
        capsule = factory(lambda: False)
        assert payload[module.PRIVATE_CONTEXT] == capsule.context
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
        open_completed_data_checkpoint=open_checkpoint,
    )
    prior = {
        "host": "qa.invalid",
        "port": 8088,
        "is_yarn": True,
        "status": "open_no_auth",
        "api_endpoint": CONTEXT["origin"],
        "anonymous_access": True,
        "auth_required": False,
        "cluster_info": {"password": "unrelated-private-body"},
    }
    try:
        for _ in range(2):
            with custom_http_headers([("X-QA-Token", "private-header-never-in-checkpoint")]):
                module.build_collector(ctx, prior)
        first, second = published
        assert first[module.PRIVATE_CONTEXT]["invocation"] != second[module.PRIVATE_CONTEXT]["invocation"]
        assert all(row[module.PRIVATE_CONTEXT]["request_context"] == "configured_headers" for row in published)
        assert "private-header-never-in-checkpoint" not in str(published)
        assert "unrelated-private-body" not in str(published)
        assert all(row["auth_required"] is False and row["anonymous_access"] is True for row in published)
    finally:
        for capsule in capsules:
            capsule.close()


def test_nonempty_candidate_is_not_silently_checkpointed_as_anonymous() -> None:
    called: list[Any] = []
    args = SimpleNamespace(discover=True, discover_time=30, output_format="json")
    ctx = AuditHookContext(
        args,
        object(),
        "qa.invalid",
        8088,
        AuditCredentialRun(token="unverified-token"),
        publish_completed_frontier=lambda payload: called.append(payload) is None,
        open_completed_data_checkpoint=lambda *_args: called.append("factory"),
    )
    prior = {
        "host": "qa.invalid",
        "port": 8088,
        "is_yarn": True,
        "status": "open_no_auth",
        "api_endpoint": CONTEXT["origin"],
        "anonymous_access": True,
    }
    collector = module.build_collector(ctx, prior)
    assert not isinstance(collector, module._CheckpointCollector) and not called


def test_seal_close_failure_keeps_committed_prefix_and_full_cause(monkeypatch: pytest.MonkeyPatch) -> None:
    capsule, registry = pair()
    add(registry)
    detail = "owned writer close error FULL-CLOSE-END"
    original = capsule._owner.finish

    def fail() -> None:
        original()
        raise OSError(detail)

    monkeypatch.setattr(capsule._owner, "finish", fail)
    try:
        projected = module.materialize_checkpoint(capsule, record(), "json").to_dict()
        assert {row["value"] for row in projected["content_discovery"]["findings"]} == {SECRET}
        assert projected["data_checkpoint_error"] == detail
    finally:
        capsule.close()


def test_projection_read_failure_does_not_discard_prior_replayed_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    capsule, registry = pair()
    add(registry)
    add(registry, "second-own-value!42")
    original = capsule._owner.prefix
    detail = "owned later projection read error FULL-PROJECT-END"

    def partial(high_water: int) -> Any:
        events = original(high_water)
        try:
            yield next(events)
            raise OSError(detail)
        finally:
            events.close()

    monkeypatch.setattr(capsule._owner, "prefix", partial)
    try:
        projected = module.materialize_checkpoint(capsule, record(), "json").to_dict()
        assert {row["value"] for row in projected["content_discovery"]["findings"]} == {SECRET}
        assert projected["data_checkpoint_error"] == detail
    finally:
        capsule.close()


def test_seal_cannot_overtake_real_registry_commit_before_journal_ack(monkeypatch: pytest.MonkeyPatch) -> None:
    capsule, registry = pair()
    item, identity = finding()
    entered, release, sealed = (threading.Event() for _ in range(3))
    snapshots: list[Any] = []
    failures: list[BaseException] = []
    append = capsule._owner.append_event

    def blocked(event: Any) -> int:
        assert registry.lookup(identity)["value"] == SECRET
        entered.set()
        assert release.wait(2)
        return append(event)

    monkeypatch.setattr(capsule._owner, "append_event", blocked)

    def producer() -> None:
        try:
            registry.add(item, identity=identity, location={"object": "/conf", "property_index": 0})
        except BaseException as exc:
            failures.append(exc)

    def observer() -> None:
        try:
            snapshots.append(capsule.seal())
            sealed.set()
        except BaseException as exc:
            failures.append(exc)

    worker, coordinator = threading.Thread(target=producer), threading.Thread(target=observer)
    worker.start()
    try:
        assert entered.wait(2)
        coordinator.start()
        assert not sealed.wait(0.05)
    finally:
        release.set()
        worker.join(2)
        if coordinator.ident is not None:
            coordinator.join(2)
    try:
        assert not failures and sealed.is_set()
        assert snapshots[0].high_water == 1
        projected = module.materialize_checkpoint(capsule, record(), "json").to_dict()
        assert {row["value"] for row in projected["content_discovery"]["findings"]} == {SECRET}
    finally:
        capsule.close()
