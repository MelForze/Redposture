"""Owned MinIO cancellation frontier and acknowledged output admission."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.modules.minio import completed_discovery as completed
from redposture_core.modules.minio import stage
from redposture_core.scheduler import NestedSchedulerCancelled


def payload():
    return {
        "host": "owned.invalid",
        "port": 9000,
        "module": "minio",
        "service": "minio",
        "is_minio": True,
        "status": "valid_credentials",
        "detection_status": "confirmed",
        "auth_required": True,
        "api_endpoint": "https://owned.invalid:9000/prefix",
        "credential_state": "valid",
        "provided_credentials_ok": True,
        completed.PRIVATE_CONTEXT: "owned-context",
    }


def add(capsule, value="completed!42"):
    finding = {
        "type": "password",
        "fingerprint": value,
        "value": value,
        "source_kind": "admin_configuration",
        "place": "/minio/admin/v3/config#plaintext:L1",
        "object_path": "$",
    }
    return capsule.findings.add(finding, identity=("value", value), location={"place": finding["place"]})


def test_discover_only_checkpoint_opt_in_and_private_context_redaction():
    for enabled in (False, True):
        spec = stage.build_minio_spec(
            parse_args(["minio", "-t", "owned.invalid", *(["--discover"] if enabled else [])])
        )
        assert spec.preserve_completed_frontier is enabled
        assert bool(spec.materialize_completed_data_checkpoint) is enabled
        assert bool(spec.close_completed_data_checkpoint) is enabled
        assert completed.PRIVATE_CONTEXT in spec.structured_output_redact_fields


def test_source_prefix_and_auth_proof_survive_seal_without_late_writer():
    model = payload()
    capsule = completed.Capsule(model, lambda: "actor", lambda: False)
    capsule.sources(
        [
            {
                "id": "minio.admin_configuration",
                "implemented": True,
                "requested": 1,
                "read": 0,
                "denied": 0,
                "unsupported": False,
                "complete": True,
            }
        ],
        pending="minio.admin_configuration",
    )
    add(capsule)
    saved = completed.materialize_checkpoint(capsule, AuditRecord.from_mapping(model, module="minio"), "json").to_dict()
    assert saved["is_minio"] is True and saved["provided_credentials_ok"] is True and saved["auth_required"] is True
    assert saved["cancelled"] is True and saved["discover_coverage"] == "partial"
    assert [row["value"] for row in saved["secret_findings"]] == ["completed!42"]
    assert saved["discover_sources"][0]["complete"] is False
    with pytest.raises(NestedSchedulerCancelled):
        add(capsule, "late!42")


@pytest.mark.parametrize("written", [False, True])
def test_only_atomic_successful_ACK_marks_live_finding(written):
    capsule = completed.Capsule(payload(), lambda: "actor", lambda: False)
    add(capsule)
    capsule.findings.mark_emitted("value", "completed!42")
    assert capsule.findings._db.execute("SELECT emitted FROM findings").fetchone() == (0,)
    assert capsule.emit(lambda: written) is written
    assert list(capsule.findings.emitted_fingerprints()) == (["completed!42"] if written else [])
    capsule.close()


@pytest.mark.parametrize(
    "field,value", [("host", "foreign.invalid"), ("auth_required", False), ("provided_credentials_ok", False)]
)
def test_projection_rejects_foreign_target_or_rewritten_auth_proof(field, value):
    model = payload()
    capsule = completed.Capsule(model, lambda: "actor", lambda: False)
    with pytest.raises(ValueError):
        completed.materialize_checkpoint(
            capsule, AuditRecord.from_mapping({**model, field: value}, module="minio"), "json"
        )
    capsule.close()


def test_changed_selected_secret_origin_or_scope_cannot_reuse_actor_digest():
    ctx = SimpleNamespace(
        host="owned.invalid",
        port=9000,
        args=SimpleNamespace(),
        credential=SimpleNamespace(username="reader", password="selected", token=None, source="provided"),
    )
    client = SimpleNamespace(
        scheme="https",
        host="owned.invalid",
        port=9000,
        base_path="/prefix",
        access_key="reader",
        secret_key="selected",
        session_token="selected-session",
    )
    expected = completed.actor_digest(ctx, client)
    for obj, field, value in [
        (client, "secret_key", "other"),
        (client, "base_path", "/foreign"),
        (client, "session_token", "foreign-session"),
        (ctx.args, "bucket", "selected"),
    ]:
        previous = getattr(obj, field, None)
        setattr(obj, field, value)
        assert completed.actor_digest(ctx, client) != expected
        setattr(obj, field, previous)


def test_successful_output_ack_survives_emission_journal_failure(monkeypatch):
    model = payload()
    capsule = completed.Capsule(model, lambda: "actor", lambda: False)
    add(capsule)

    def failed_journal(*_args):
        raise OSError("emission journal full")

    monkeypatch.setattr(completed.OccurrenceRegistry, "mark_emitted", failed_journal)
    assert capsule.emit(lambda: True) is True
    saved = completed.materialize_checkpoint(capsule, AuditRecord.from_mapping(model, module="minio"), "txt").to_dict()
    assert saved["data_checkpoint_error"] == "emission journal full"
    assert saved["discover_coverage"] == "partial"
    assert [row["value"] for row in saved["secret_findings"]] == ["completed!42"]
    assert list(saved["secret_findings"].emitted_fingerprints()) == ["completed!42"]
    assert "checkpoint:storage_failure" in saved["discover_partial_reasons"]
    completed.close_checkpoint(capsule)


def test_sealed_checkpoint_keeps_original_source_and_progress_snapshot():
    capsule = completed.Capsule(payload(), lambda: "actor", lambda: False)
    rows = [{"id": "minio.objects", "read": 2, "complete": True}]
    capsule.sources(rows, pending="minio.objects")
    capsule.progress(["source interrupted"], 1234, 2)
    rows[0]["read"] = 999
    capsule.seal()
    capsule.sources([{"id": "foreign", "read": 999, "complete": True}])
    capsule.progress([], 9999, 999)
    saved = completed.materialize_checkpoint(
        capsule, AuditRecord.from_mapping(payload(), module="minio"), "json"
    ).to_dict()
    assert saved["discover_sources"] == [{"id": "minio.objects", "read": 2, "complete": False}]
    assert saved["discover_bytes_read"] == 1234 and saved["discover_objects_scanned"] == 2
    assert saved["discover_partial_reasons"] == ["source interrupted", "cancelled"]
    completed.close_checkpoint(capsule)
