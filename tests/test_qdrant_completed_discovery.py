"""Qdrant checkpoint ACK, actor and lifecycle boundaries, controlled models."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.discovery_spool import SpoolingFindings, SpoolingStrings
from redposture_core.modules.qdrant import completed_discovery as checkpoint
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.stage_runtime import _copy_completed_frontier_metadata
from tests.test_qdrant_full_info_reader import URI, _context, _Pool, _prior


def owned(output_format="txt", ack=True):
    ctx = _context(_Pool({}))
    ctx.args.output_format = output_format
    saved, resources, written = [], [], []
    ctx.publish_completed_frontier = lambda payload: saved.append(payload) or True

    def open_resource(payload, factory):
        resource = factory(lambda: False)
        resources.append(resource)
        return resource

    ctx.open_completed_data_checkpoint = open_resource
    ctx.live_emit_ack = lambda lines: written.extend(lines) or ack
    ctx.live_discovery_value_ack = lambda *args, **kwargs: written.append(kwargs["value"]) or ack
    record = {
        **_prior(["qa-selected"]).to_dict(),
        "host": ctx.host,
        "port": ctx.port,
        "module": "qdrant",
        "service": "qdrant",
        "is_qdrant": True,
    }
    collector = checkpoint.build_collector(ctx, record, ctx.lifecycle_state)
    collector.declare_sources("collection_catalog", "collection_info", "point_payloads")
    return SimpleNamespace(ctx=ctx, collector=collector, capsule=resources[0], proof=saved[0], written=written)


@pytest.mark.parametrize("ack", [True, False])
@pytest.mark.parametrize("long", [True, False])
def test_only_acknowledged_values_are_suppressed_at_checkpoint(ack, long):
    run = owned(ack=ack)
    uri = "postgres://qa:" + "x" * 70_000 + "@db.invalid/db" if long else URI
    assert run.collector.add("info", {"dsn": uri})
    record = checkpoint.materialize_checkpoint(run.capsule, AuditRecord.from_mapping(run.proof), "txt")
    report = record.extra["content_discovery"]
    assert len(report["findings"]) == 1
    assert len(list(report["findings"].iter_unemitted())) == int(not ack)
    assert report["status"] == "partial"


@pytest.mark.parametrize("field", ["nonce", "origin", "pool", "headers", "credential", "selector"])
def test_changed_actor_cannot_add_to_previous_completed_findings(field):
    run = owned(output_format="json")
    assert run.collector.add("first", {"dsn": URI})
    state = run.ctx.lifecycle_state
    if field == "nonce":
        state.reader_nonce = "another-invocation"
    elif field == "origin":
        state.host = "other.invalid"
    elif field == "pool":
        state.http = _Pool({})
    elif field == "headers":
        state.action_headers = {"api-key": "other-key"}
    elif field == "credential":
        run.ctx.credential.token = "other-key"
    else:
        run.ctx.args.collection = "another-collection"
    with pytest.raises((ValueError, OSError), match="actor/origin/lifecycle"):
        run.collector.add("late", {"dsn": "postgres://qa:late-password@db.invalid/db"})
    record = checkpoint.materialize_checkpoint(run.capsule, AuditRecord.from_mapping(run.proof), "json")
    assert [finding["value"] for finding in record.extra["content_discovery"]["findings"]] == [URI]
    assert "changed" in record.extra["data_checkpoint_error"]
    assert "qdrant/checkpoint: context_mismatch" in record.extra["content_discovery"]["partial_reasons"]


@pytest.mark.parametrize(
    "field,value",
    [
        ("host", "other.invalid"),
        ("port", 16333),
        ("is_qdrant", 1),
        ("provided_credentials_ok", False),
        ("status", "open_no_auth"),
    ],
)
def test_projection_rejects_foreign_or_changed_access_proof(field, value):
    run = owned(output_format="json")
    with pytest.raises(ValueError, match="target/access proof"):
        checkpoint.materialize_checkpoint(run.capsule, AuditRecord.from_mapping({**run.proof, field: value}), "json")
    run.capsule.close()


def test_open_source_is_incomplete_in_frozen_report_and_late_commit_is_rejected():
    run = owned(output_format="json")
    with run.collector.source_attempt("qdrant.collection_info"):
        assert run.collector.add("info", {"dsn": URI})
        result = checkpoint.materialize_checkpoint(run.capsule, AuditRecord.from_mapping(run.proof), "json")
        source = next(
            row for row in result.extra["content_discovery"]["sources"] if row["id"] == "qdrant.collection_info"
        )
        assert source["requested"] == 1 and source["read"] == 0 and source["complete"] is False
        with pytest.raises(NestedSchedulerCancelled):
            run.collector.add("late", {"password": "late-owned-password"})


def test_written_value_does_not_repeat_if_persisting_its_ack_fails(monkeypatch):
    run = owned()
    monkeypatch.setattr(
        SpoolingFindings, "mark_emitted", lambda *_args: (_ for _ in ()).throw(OSError("owned ACK fault"))
    )
    assert run.collector.add("info", {"dsn": URI})
    result = checkpoint.materialize_checkpoint(run.capsule, AuditRecord.from_mapping(run.proof), "txt")
    report = result.extra["content_discovery"]
    assert len(report["findings"]) == 1 and list(report["findings"].iter_unemitted()) == []
    assert result.extra["data_checkpoint_error"] == "owned ACK fault"


def test_large_catalogue_is_owned_by_capsule_without_plain_frontier_copy():
    ctx = _context(_Pool({}))
    ctx.args.output_format = "json"
    saved, resources = [], []
    ctx.publish_completed_frontier = lambda payload: saved.append(_copy_completed_frontier_metadata(payload)) or True

    def opener(payload, factory):
        resource = factory(lambda: False)
        resources.append(resource)
        return resource

    ctx.open_completed_data_checkpoint = opener
    names = SpoolingStrings(f"qa-{number:05d}" for number in range(10_000))
    names.finish()
    record = {
        **_prior([]).to_dict(),
        "host": ctx.host,
        "port": ctx.port,
        "module": "qdrant",
        "service": "qdrant",
        "is_qdrant": True,
        "collections": names,
        "collections_count": 10_000,
    }
    collector = checkpoint.build_collector(ctx, record, ctx.lifecycle_state)
    assert collector.add("info", {"dsn": URI})
    projected = checkpoint.materialize_checkpoint(resources[0], AuditRecord.from_mapping(saved[0]), "json")
    assert projected.extra["collections"] is names
    assert projected.extra["collections_count"] == len(projected.extra["collections"]) == 10_000
    assert projected.extra["collections"][-1] == "qa-09999"


def test_catalogue_view_storage_failure_keeps_completed_findings(monkeypatch):
    from redposture_core.modules.qdrant import discovery_output

    run = owned()
    run.capsule.metadata["show_collections"] = True
    assert run.collector.add("info", {"dsn": URI})
    monkeypatch.setattr(
        discovery_output, "write_views", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("owned view fault"))
    )
    projected = checkpoint.materialize_checkpoint(run.capsule, AuditRecord.from_mapping(run.proof), "txt")
    report = projected.extra["content_discovery"]
    assert [finding["value"] for finding in report["findings"]] == [URI]
    assert report["status"] == "partial" and "qdrant/output: storage_failure" in report["partial_reasons"]
    assert projected.extra["data_checkpoint_error"] == "owned view fault"


def test_unknown_catalogue_owner_cannot_invoke_user_hooks():
    run = owned(output_format="json")
    touched = []

    class Unowned(list):
        def __iter__(self):
            touched.append(True)
            raise AssertionError("must not inspect an unknown owner")

    with pytest.raises(ValueError, match="unexpected Qdrant catalogue owner"):
        checkpoint.Capsule(run.proof, lambda: "same", lambda: False, catalogue=Unowned())
    assert touched == []
    run.capsule.close()
