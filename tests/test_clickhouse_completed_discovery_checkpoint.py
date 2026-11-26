"""Fail-first module-local freeze/actor/frontier contracts for actual cancel RED."""

from __future__ import annotations

import importlib
import importlib.util
import threading
from copy import deepcopy

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.modules.clickhouse import stage
from redposture_core.modules.clickhouse.discover.findings import FindingStore
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.secret_detection import fingerprint

VALUE = "qa-owned-completed-checkpoint-password"


def add(store, offset=0):
    key = "value:" + fingerprint(VALUE)
    finding = store.get(key) or {
        "type": "password",
        "confidence": "high",
        "value": VALUE,
        "fingerprint": fingerprint(VALUE),
        "locations": [],
        "occurrences": 0,
        "location_count": 0,
    }
    location = {"database": "app", "table": "events", "column": "payload", "object_path": "$", "row_offset": offset}
    store.record_location(key, finding, location)
    return key, finding, location


def freeze(store):
    method = getattr(store, "freeze_for_checkpoint", None)
    assert callable(method), "ClickHouse FindingStore needs a local admitted-writer freeze, not registry.finish"
    return method()


def checkpoint(actor, *, stopped=lambda: False):
    name = "redposture_core.modules.clickhouse.completed_discovery"
    assert importlib.util.find_spec(name) is not None, "module-local capsule is required by actual-runner SIGINT RED"
    module = importlib.import_module(name)
    return module.DiscoveryCheckpoint(actor, cancelled=stopped)


def actor():
    return {
        "module": "clickhouse",
        "service": "clickhouse",
        "host": "qa.invalid",
        "port": 9000,
        "status": "valid_credentials",
        "is_clickhouse": True,
        "protocol": "native",
        "provided_username": "reader",
        "provided_password": "first-secret",
        "provided_credentials_ok": True,
        "effective_username": "reader",
        "effective_password": "first-secret",
        "effective_database": "app",
        "credentials_source": "provided",
    }


def test_completed_discovery_runtime_hooks_are_opted_in_only_for_discover():
    basic = parse_args(["clickhouse", "-t", "127.0.0.1:9000"])
    discovering = parse_args(["clickhouse", "-t", "127.0.0.1:9000", "--discover"])
    assert stage.build_clickhouse_spec(basic).preserve_completed_frontier is False
    spec = stage.build_clickhouse_spec(discovering)
    assert spec.preserve_completed_frontier is True
    assert callable(spec.materialize_completed_data_checkpoint) and callable(spec.close_completed_data_checkpoint)


def test_frozen_view_keeps_repeated_locations_without_finalizing_live_registry():
    store = FindingStore()
    add(store, 0)
    add(store, 1)
    add(store, 1)
    rows = freeze(store)
    assert store._registry._db is not None, "freezing must not close the producer's registry"
    assert len(rows) == 1 and rows[0]["occurrences"] == rows[0]["location_count"] == 2
    assert {p["row_offset"] for p in rows[0]["locations"]} == {0, 1}


@pytest.mark.parametrize("operation", ["record", "set", "import", "delete"])
def test_every_finding_writer_rejects_after_checkpoint_seal(operation):
    store = FindingStore()
    key, finding, location = add(store)
    freeze(store)
    with pytest.raises(NestedSchedulerCancelled):
        if operation == "record":
            store.record_location(key, finding, {**location, "row_offset": 1})
        elif operation == "set":
            store[key] = finding
        elif operation == "import":
            store.import_finding(key, finding)
        else:
            del store[key]
    assert store[key]["location_count"] == 1


def test_coordinator_freeze_does_not_wait_for_late_producer_or_admit_its_location():
    store = FindingStore()
    add(store)
    ready, release = threading.Event(), threading.Event()
    rejected = []

    def producer():
        ready.set()
        assert release.wait(2), "own local producer release deadline"
        try:
            add(store, 1)
        except NestedSchedulerCancelled:
            rejected.append(True)

    thread = threading.Thread(target=producer)
    thread.start()
    try:
        assert ready.wait(1)
        rows = freeze(store)
        assert thread.is_alive() and rows[0]["location_count"] == 1
    finally:
        release.set()
        thread.join(3)
    assert not thread.is_alive() and rejected == [True]
    assert rows[0]["location_count"] == 1


@pytest.mark.parametrize(
    "field,other",
    [
        ("effective_password", "second-secret"),
        ("protocol", "http"),
        ("effective_database", "other"),
        ("provided_password", "second-supplied-secret"),
    ],
)
def test_capsule_actor_check_is_stronger_than_generic_runtime_actor_tuple(field, other):
    selected = actor()
    capsule = checkpoint(selected)
    capsule.bind_store(FindingStore())
    foreign = {**selected, field: other, "cancelled": True, "partial": True}
    try:
        with pytest.raises(ValueError, match="actor"):
            capsule.materialize(AuditRecord.from_mapping(foreign, module="clickhouse", service="clickhouse"), "json")
    finally:
        capsule.close()


def test_zero_findings_completed_units_and_coverage_survive_capsule_materialization():
    selected = actor()
    capsule = checkpoint(selected)
    capsule.bind_store(FindingStore())
    sources = [
        {
            "id": "clickhouse.table_chunks",
            "implemented": True,
            "requested": 1,
            "read": 1,
            "denied": 0,
            "unsupported": False,
            "complete": True,
        },
        {
            "id": "clickhouse.table_configuration",
            "implemented": True,
            "requested": 1,
            "read": 0,
            "denied": 0,
            "unsupported": False,
            "complete": False,
        },
    ]
    coverage = {
        "status": "complete",
        "rows_scanned": 1,
        "bytes_scanned": 8,
        "total_chunks": 1,
        "completed_chunks": 1,
        "coverage_percent": 100.0,
    }
    original_sources, original_coverage = deepcopy(sources), deepcopy(coverage)
    capsule.source_snapshot(sources)
    capsule.coverage_row("app.events.payload", coverage)
    capsule.counts(tables_scanned=1, bytes_scanned=8, coverage_percent=100.0)
    try:
        record = capsule.materialize(
            AuditRecord.from_mapping(
                {**selected, "cancelled": True, "partial": True}, module="clickhouse", service="clickhouse"
            ),
            "json",
        )
        report = record.extra["discover_report"]
        assert report["finding_count"] == 0 and list(report["findings"]) == []
        assert report["sources"] == original_sources
        assert report["coverage"]["app.events.payload"] == original_coverage
        assert report["bytes_scanned"] == 8 and report["tables_scanned"] == 1
        assert report["status"] == "partial" and "cancelled" in report["partial_reasons"]
        assert sources == original_sources and coverage == original_coverage
    finally:
        capsule.close()


def test_actor_proof_rejects_context_pair_different_from_selected_verified_session():
    from types import SimpleNamespace

    from redposture_core.modules.clickhouse.completed_discovery import actor_proof

    selected = actor()
    context = SimpleNamespace(
        host="qa.invalid",
        port=9000,
        credential=SimpleNamespace(username="reader", password="second-secret", source="provided"),
    )
    session = SimpleNamespace(
        protocol="native", username="reader", password="first-secret", database="app", client=object()
    )
    selected["credential_attempts"] = [
        {"username": "reader", "password": "first-secret", "source": "provided", "ok": True}
    ]
    with pytest.raises(ValueError, match="actor"):
        actor_proof(context, selected, session, None, None)


def test_actor_proof_preserves_selected_existing_history_and_does_not_invent_capability_evidence():
    from types import SimpleNamespace

    from redposture_core.modules.clickhouse.completed_discovery import actor_proof

    selected = actor()
    proven = {
        "username": "reader",
        "password": "first-secret",
        "source": "provided",
        "ok": True,
        "credential_capabilities": {"read_capability": True, "database_count": 1},
    }
    history = [proven, {"username": "other", "password": "other-secret", "source": "provided", "ok": True}]
    selected["credential_attempts"] = deepcopy(history)
    context = SimpleNamespace(
        host="qa.invalid",
        port=9000,
        credential=SimpleNamespace(username="reader", password="first-secret", source="provided"),
    )
    session = SimpleNamespace(
        protocol="native", username="reader", password="first-secret", database="app", client=object()
    )
    proof = actor_proof(context, selected, session, None, None)
    assert proof["credential_attempts"] == [proven]
    assert selected["credential_attempts"] == history
    assert proof["provided_username"] == "reader" and proof["provided_password"] == "first-secret"


def test_materialization_keeps_acknowledged_content_and_configuration_partial_causes():
    selected = actor()
    capsule = checkpoint(selected)
    capsule.bind_store(FindingStore())
    causes = ["source_scan_incomplete", "legacy_locations_incomplete"]
    capsule.counts(partial_reasons=list(causes), configuration_diagnostics=["table_configuration:incomplete_response"])
    try:
        record = capsule.materialize(
            AuditRecord.from_mapping(
                {**selected, "cancelled": True, "partial": True}, module="clickhouse", service="clickhouse"
            ),
            "json",
        )
        reasons = record.extra["discover_report"]["partial_reasons"]
        assert set(causes + ["table_configuration:incomplete_response", "cancelled"]) <= set(reasons)
    finally:
        capsule.close()


def test_actor_digest_binds_supported_raw_proxy_strings_without_reading_credentials_files():
    from types import SimpleNamespace

    from redposture_core.modules.clickhouse.completed_discovery import actor_proof

    context = SimpleNamespace(
        host="qa.invalid",
        port=9000,
        credential=SimpleNamespace(username="reader", password="first-secret", source="provided"),
    )
    session = SimpleNamespace(
        protocol="native", username="reader", password="first-secret", database="app", client=object()
    )
    first = actor_proof(context, actor(), session, None, "socks5://127.0.0.1:1080")
    second = actor_proof(context, actor(), session, None, "socks5://127.0.0.1:1081")
    assert first["_clickhouse_checkpoint_actor"] != second["_clickhouse_checkpoint_actor"]


def test_changed_response_actor_cannot_commit_foreign_value_before_metadata_callback():
    selected = {**actor(), "_clickhouse_checkpoint_actor": "selected-response-owner"}
    current = {"digest": "selected-response-owner", "cancelled": False}
    name = "redposture_core.modules.clickhouse.completed_discovery"
    assert importlib.util.find_spec(name) is not None
    module = importlib.import_module(name)
    capsule = module.DiscoveryCheckpoint(
        selected,
        cancelled=lambda: current["cancelled"],
        verify_actor=lambda: current["digest"],
    )
    store = FindingStore()
    capsule.bind_store(store)
    add(store)
    current["digest"] = "foreign-response-owner"
    foreign_value = "qa-foreign-context-password"
    key = "value:" + fingerprint(foreign_value)
    finding = {
        "type": "password",
        "confidence": "high",
        "value": foreign_value,
        "fingerprint": fingerprint(foreign_value),
        "locations": [],
        "occurrences": 0,
        "location_count": 0,
    }
    try:
        store.record_location(
            key,
            finding,
            {
                "source_kind": "table_configuration",
                "database": "foreign",
                "table": "config",
                "configuration_field": "engine_full",
                "object_path": "$",
            },
        )
    except NestedSchedulerCancelled:
        pass
    current["cancelled"] = True
    try:
        record = capsule.materialize(
            AuditRecord.from_mapping(
                {**selected, "cancelled": True, "partial": True}, module="clickhouse", service="clickhouse"
            ),
            "json",
        )
        values = {row["value"] for row in record.extra["discover_report"]["findings"]}
        assert VALUE in values and foreign_value not in values
    finally:
        capsule.close()


@pytest.mark.parametrize("username,password", [(None, "first-secret"), ("", "first-secret"), ("reader", None)])
def test_actor_proof_retains_actual_default_user_and_empty_password_normalization(username, password):
    from types import SimpleNamespace

    from redposture_core.modules.clickhouse.completed_discovery import actor_proof

    selected = {**actor(), "provided_username": username, "provided_password": password}
    context = SimpleNamespace(
        host="qa.invalid",
        port=9000,
        credential=SimpleNamespace(username=username, password=password, source="provided"),
    )
    session = SimpleNamespace(
        protocol="native", username=username or "default", password=password or "", database="app", client=object()
    )
    proof = actor_proof(context, selected, session, None, None)
    assert proof["provided_username"] == username and proof["provided_password"] == password
    assert proof["effective_username"] == (username or "default")
    assert proof["effective_password"] == (password or "")


def saved_pending(capsule, selected):
    from pathlib import Path

    record = capsule.materialize(
        AuditRecord.from_mapping(
            {**selected, "cancelled": True, "partial": True}, module="clickhouse", service="clickhouse"
        ),
        "txt",
    )
    path = Path(record.extra["_stream_lines_file"])
    try:
        return path.read_text(), list(record.extra["discover_report"]["findings"])
    finally:
        path.unlink()


@pytest.mark.parametrize("before_gate", [False, True])
def test_ack_false_or_cancel_before_emit_replays_completed_value_once(before_gate):
    selected = actor()
    stopped = threading.Event()
    capsule = checkpoint(selected, stopped=stopped.is_set)
    store = FindingStore()
    capsule.bind_store(store)
    key, _finding, _place = add(store)
    calls = []
    if before_gate:
        stopped.set()
    try:
        assert capsule.emit(key, lambda: calls.append(True) or False) is False
        assert calls == ([] if before_gate else [True])
        stopped.set()
        pending, findings = saved_pending(capsule, selected)
        assert pending.count(VALUE) == 1 and len(findings) == 1
    finally:
        capsule.close()


def test_ack_write_before_mark_cannot_interleave_cancel_frontier_or_hold_capsule_lock():
    selected = actor()
    stopped = threading.Event()
    capsule = checkpoint(selected, stopped=stopped.is_set)
    store = FindingStore()
    capsule.bind_store(store)
    key, _finding, _place = add(store)
    written, release, metadata_done, cancel_started, cancel_done = (threading.Event() for _ in range(5))
    errors, result = [], {}

    def accepted():
        written.set()  # The atomic sink unit is complete, ACK bookkeeping not yet run.
        assert release.wait(3)
        return True

    def emit():
        try:
            result["ack"] = capsule.emit(key, accepted)
        except BaseException as exc:
            errors.append(exc)

    def metadata():
        capsule.counts(tables_scanned=1)
        metadata_done.set()

    def cancel():
        cancel_started.set()
        try:
            result["pending"], result["findings"] = saved_pending(capsule, selected)
        except BaseException as exc:
            errors.append(exc)
        finally:
            cancel_done.set()

    producer, reader, coordinator = (
        threading.Thread(target=emit),
        threading.Thread(target=metadata),
        threading.Thread(target=cancel),
    )
    producer.start()
    try:
        assert written.wait(2)
        # A different thread can enter metadata while a callback owns emission.
        reader.start()
        assert metadata_done.wait(1), "user sink callback must not own the capsule/store lock"
        stopped.set()
        coordinator.start()
        assert cancel_started.wait(1)
        assert capsule._emission_lock.acquire(blocking=False) is False
        assert not cancel_done.is_set()
    finally:
        release.set()
        for thread in (producer, reader, coordinator):
            if thread.ident is not None:
                thread.join(4)
        capsule.close()
    assert not errors and not any(thread.is_alive() for thread in (producer, reader, coordinator))
    assert result["ack"] is True and result["pending"] == "" and len(result["findings"]) == 1


@pytest.mark.parametrize("bad", [None, "io_error"])
def test_ack_invalid_none_and_sink_errors_are_never_converted_to_false(bad):
    selected = actor()
    capsule = checkpoint(selected)
    store = FindingStore()
    capsule.bind_store(store)
    key, _finding, _place = add(store)

    def accepted():
        if bad == "io_error":
            raise OSError("own controlled sink failure")
        return None

    try:
        with pytest.raises(OSError if bad == "io_error" else TypeError):
            capsule.emit(key, accepted)
        pending, findings = saved_pending(capsule, selected)
        assert pending.count(VALUE) == 1 and len(findings) == 1
    finally:
        capsule.close()


@pytest.mark.parametrize("mode", ["provided", "default", "anonymous", "limited"])
def test_known_auth_facts_and_capabilities_survive_proof_and_cancel_projection(mode):
    from types import SimpleNamespace

    from redposture_core.modules.clickhouse.completed_discovery import actor_proof

    username, password = (None, None) if mode == "anonymous" else ("reader", "first-secret")
    supplied = mode in {"provided", "limited"}
    facts = {
        "auth_status": {"provided": "valid", "default": "valid", "anonymous": "anonymous_open", "limited": "limited"}[
            mode
        ],
        "provided_credentials": supplied,
        "default_credentials": mode == "default",
        "defcreds_enabled": mode == "default",
        "anonymous_access": mode == "anonymous",
        "read_capability": mode != "limited",
        "execute_capability": False,
        "admin_capability": False,
        "database_count": 0 if mode == "limited" else 1,
        "credential_capabilities": {
            "read_capability": mode != "limited",
            "execute_capability": False,
            "admin_capability": False,
            "database_count": 0 if mode == "limited" else 1,
        },
    }
    selected = {
        **actor(),
        **facts,
        "provided_username": username,
        "provided_password": password if supplied else None,
        "provided_credentials_ok": True if supplied else None,
        "credentials_source": "default" if mode == "default" else "provided" if supplied else "anonymous",
        "database_names": ["do-not-copy-catalogue"],
        "table_dumps": ["do-not-copy-data"],
    }
    context = SimpleNamespace(
        host="qa.invalid",
        port=9000,
        credential=SimpleNamespace(username=username, password=password, source=selected["credentials_source"]),
    )
    session = SimpleNamespace(
        protocol="native", username=username or "default", password=password or "", database="app", client=object()
    )
    proof = actor_proof(context, selected, session, None, None)
    capsule = checkpoint(proof)
    capsule.bind_store(FindingStore())
    try:
        record = capsule.materialize(
            AuditRecord.from_mapping(
                {**proof, "cancelled": True, "partial": True}, module="clickhouse", service="clickhouse"
            ),
            "json",
        )
        projected = record.to_dict()
        for key, expected in facts.items():
            assert projected.get(key) == expected, (mode, key)
        assert "database_names" not in proof and "table_dumps" not in proof
        assert projected["provided_credentials_ok"] == selected["provided_credentials_ok"]
    finally:
        capsule.close()


def test_actual_collect_actor_admissions_do_not_rescan_credential_history(monkeypatch):
    from types import SimpleNamespace

    from redposture_core.cli_args import parse_args
    from redposture_core.modules.clickhouse import actions, stage
    from redposture_core.modules.clickhouse.discover.findings import FindingStore
    from redposture_core.secret_detection import fingerprint

    walks = []

    class History(list):
        def __iter__(self):
            walks.append(True)
            return super().__iter__()

    selected_attempt = {"username": "reader", "password": "correct", "source": "provided", "ok": True}
    history = History(
        [{"username": "other" + str(i), "password": "unused", "source": "provided", "ok": False} for i in range(64)]
        + [selected_attempt]
    )
    args = parse_args(["clickhouse", "-t", "127.0.0.1:9000", "-u", "reader", "-p", "correct", "--discover"])
    state = actions.ClickHouseLifecycleState()
    session = actions._ChSession("native", SimpleNamespace(disconnect=lambda: None), "reader", "correct", "default")
    state.credential_sessions[("reader", "correct", "provided")] = session
    state.auth_attempts = [selected_attempt]
    observed = []
    resources = []

    def opener(proof, factory):
        resource = factory(lambda: False)
        resources.append(resource)
        return resource

    ctx = SimpleNamespace(
        args=args,
        host="127.0.0.1",
        port=9000,
        lifecycle_state=state,
        credential=SimpleNamespace(username="reader", password="correct", source="provided"),
        publish_completed_frontier=lambda proof: True,
        open_completed_data_checkpoint=opener,
    )
    payload = {
        "module": "clickhouse",
        "service": "clickhouse",
        "host": ctx.host,
        "port": ctx.port,
        "status": "valid_credentials",
        "is_clickhouse": True,
        "auth_required": True,
        "provided_username": "reader",
        "provided_password": "correct",
        "provided_credentials_ok": True,
        "effective_username": "reader",
        "effective_password": "correct",
        "effective_database": "default",
        "credentials_source": "provided",
        "credential_attempts": [selected_attempt],
    }
    original_proof = actions.actor_proof

    def instrumented_proof(context, raw, selected, tls, proxy):
        raw["credential_attempts"] = history
        return original_proof(context, raw, selected, tls, proxy)

    def discovery(_session, **kwargs):
        capsule = kwargs["completed_checkpoint"]
        before = len(walks)
        assert before >= 1, "the known history must actually be inspected before admissions"
        store = FindingStore()
        assert capsule.bind_store(store)
        value = "qa-finite-history-scaling-password"
        key = "value:" + fingerprint(value)
        for offset in range(32):
            finding = store.get(key) or {
                "value": value,
                "fingerprint": fingerprint(value),
                "type": "password",
                "confidence": "high",
                "locations": [],
            }
            store.record_location(key, finding, {"database": "app", "table": "events", "row_offset": offset})
            capsule.coverage_row("app.events.payload", {"rows_scanned": offset + 1})
            capsule.counts(bytes_scanned=offset + 1)
        assert store[key]["location_count"] == 32
        assert len(walks) == 1, "actor admission must not multiply credential-history scans by locations/metadata"
        observed.append(True)
        return {"status": "complete", "findings": [], "finding_count": 0}

    monkeypatch.setattr(actions, "actor_proof", instrumented_proof)
    monkeypatch.setattr(actions, "_run_clickhouse_actions_on_session", lambda *args, **kwargs: {})
    monkeypatch.setattr(actions, "run_discovery", discovery)
    try:
        result = actions.collect_clickhouse_data(ctx, payload, stage._build_clickhouse_host_stage_options(args))
        assert observed and result["discover_report"]["status"] == "complete"
    finally:
        for resource in resources:
            resource.close()
        state.close()
