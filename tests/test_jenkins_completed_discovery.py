"""Owned committed findings, source frontiers and truthful output ACKs."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.discovery_sources import SourceManifest
from redposture_core.modules.jenkins import completed_discovery as completed
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.secret_detection import fingerprint


def payload():
    return AuditRecord.from_mapping(
        {
            "host": "qa.invalid",
            "port": 8080,
            "is_jenkins": True,
            "status": "valid_credentials",
            "auth_required": True,
            "provided_credentials_ok": True,
            "credential_state": "valid",
            "authenticated_identity": "qa",
            "api_endpoint": "https://qa.invalid:8080/ci",
            completed.PRIVATE_CONTEXT: "owned-invocation",
        },
        module="jenkins",
        service="jenkins",
    ).to_dict()


def make(*, written=False):
    capsule = completed.Capsule(payload(), lambda: "selected-actor", lambda: False)
    emitted = []

    def emit(lines):
        emitted.extend(lines)
        return written

    ctx = SimpleNamespace(host="qa.invalid", port=8080, args=SimpleNamespace(discover_time=30), live_emit_ack=emit)
    collector = completed.Collector(ctx, payload(), capsule)
    return capsule, collector, emitted


@pytest.mark.parametrize("written", [False, True])
def test_only_acknowledged_output_suppresses_final_replay(written):
    capsule, collector, emitted = make(written=written)
    collector.add("owned-source", {"password": "complete-value!42"})
    assert len(emitted) == 1
    assert capsule.findings._db is not None
    row = capsule.findings._db.execute("SELECT emitted FROM findings").fetchone()
    assert row == (int(written),)
    result = completed.materialize_checkpoint(capsule, AuditRecord.from_mapping(payload()), "txt")
    assert list(result.extra["content_discovery"]["emitted_fingerprints"]) == (
        [fingerprint("complete-value!42")] if written else []
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("host", "other.invalid"),
        ("port", 9090),
        ("provided_credentials_ok", False),
        ("authenticated_identity", "another-actor"),
        (completed.PRIVATE_CONTEXT, "another-invocation"),
    ],
)
def test_projection_cannot_move_completed_secrets_to_another_context(field, value):
    capsule, collector, _ = make()
    collector.add("owned-source", {"password": "complete-value!42"})
    altered = payload()
    altered[field] = value
    with pytest.raises(ValueError):
        completed.materialize_checkpoint(capsule, AuditRecord.from_mapping(altered), "json")


def test_actor_change_rejects_late_commit_without_losing_completed_value():
    capsule, collector, _ = make()
    collector.add("owned-source", {"password": "complete-value!42"})
    capsule.verify = lambda: "another-actor"
    with pytest.raises(ValueError, match="actor/origin/lifecycle"):
        collector.add("late-source", {"password": "unowned-value!42"})
    record = completed.materialize_checkpoint(capsule, AuditRecord.from_mapping(payload()), "json")
    report = record.extra["content_discovery"]
    assert [f["value"] for f in report["findings"]] == ["complete-value!42"]
    assert report["status"] == "partial" and "data_checkpoint_error" in record.extra


def test_sealed_writer_cannot_add_a_late_finding():
    capsule, collector, _ = make()
    collector.add("owned-source", {"password": "complete-value!42"})
    record = completed.materialize_checkpoint(capsule, AuditRecord.from_mapping(payload()), "json")
    with pytest.raises(NestedSchedulerCancelled):
        collector.add("late-source", {"password": "unowned-value!42"})
    assert [f["value"] for f in record.extra["content_discovery"]["findings"]] == ["complete-value!42"]


def test_pending_source_is_incomplete_but_prior_completed_source_retains_read_count():
    capsule, collector, _ = make()
    collector.source_manifest = SourceManifest()
    with collector.source_attempt("jenkins.agent_catalog") as read:
        read.accept()
    with collector.source_attempt("jenkins.agent_configs"):
        collector.add("owned-source", {"password": "complete-value!42"})
        record = completed.materialize_checkpoint(capsule, AuditRecord.from_mapping(payload()), "json")
    rows = {r["id"]: r for r in record.extra["content_discovery"]["sources"]}
    assert rows["jenkins.agent_catalog"]["read"] == 1 and rows["jenkins.agent_catalog"]["complete"]
    assert rows["jenkins.agent_configs"]["read"] == 0 and not rows["jenkins.agent_configs"]["complete"]


def test_unknown_output_ack_is_not_silently_accepted():
    capsule, collector, _ = make()
    collector.ctx.live_emit = lambda _lines: capsule.emit(lambda: None)
    with pytest.raises(TypeError, match="Boolean"):
        collector.add("owned-source", {"password": "complete-value!42"})
    result = completed.materialize_checkpoint(capsule, AuditRecord.from_mapping(payload()), "json")
    assert list(result.extra["content_discovery"]["emitted_fingerprints"]) == []


def test_cancelled_projection_preserves_finished_inventory_without_adopting_foreign_metadata():
    from redposture_core.discovery_spool import SpoolingRecords

    capsule, collector, _ = make()
    collector.add("owned-source", {"password": "complete-value!42"})
    jobs = SpoolingRecords()
    jobs.append({"name": "finished-job"})
    nodes = [{"name": "finished-node"}]
    capsule.inventory(
        {
            "jobs": jobs,
            "nodes": nodes,
            "plugins": [{}] * 501,
            "jobs_count": 1,
            "nodes_access": "allowed",
            "foreign_count": 999,
            "credential_state": "invalid",
        }
    )
    nodes[0]["name"] = "late-mutation"
    result = completed.materialize_checkpoint(capsule, AuditRecord.from_mapping(payload()), "json").to_dict()
    assert result["jobs"] is jobs and jobs._db is None
    assert list(result["jobs"]) == [{"name": "finished-job"}]
    assert result["nodes"] == [{"name": "finished-node"}]
    assert result["jobs_count"] == 1 and result["nodes_access"] == "allowed"
    assert "plugins" not in result and "foreign_count" not in result
    assert result["credential_state"] == "valid"
    assert [row["value"] for row in result["content_discovery"]["findings"]] == ["complete-value!42"]
    completed.close_checkpoint(capsule)


def test_successful_output_ack_survives_emission_journal_failure(monkeypatch):
    capsule, collector, emitted = make(written=True)

    def failed_journal(*_args):
        raise OSError("emission journal full")

    monkeypatch.setattr(completed.OccurrenceRegistry, "mark_emitted", failed_journal)
    collector.add("owned-source", {"password": "complete-value!42"})
    assert len(emitted) == 1
    result = completed.materialize_checkpoint(capsule, AuditRecord.from_mapping(payload()), "txt").to_dict()
    assert result["data_checkpoint_error"] == "emission journal full"
    report = result["content_discovery"]
    assert [row["value"] for row in report["findings"]] == ["complete-value!42"]
    assert list(report["emitted_fingerprints"]) == [fingerprint("complete-value!42")]
    assert "jenkins/checkpoint: checkpoint_failure" in report["partial_reasons"]
    completed.close_checkpoint(capsule)
