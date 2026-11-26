"""Airflow checkpoint admission, actor binding and source/output semantics."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.modules.airflow import completed_discovery as completed
from redposture_core.modules.airflow import stage
from redposture_core.scheduler import NestedSchedulerCancelled


def payload():
    return {
        "host": "owned.invalid",
        "port": 8080,
        "module": "airflow",
        "service": "airflow",
        "status": "open_no_auth",
        "is_airflow": True,
        "detection_status": "confirmed",
        "api_generation": "v2",
        "api_endpoint": "https://owned.invalid:8080/prefix",
        "auth_required": False,
        "provided_credentials_ok": None,
        "credential_state": None,
        completed.PRIVATE_CONTEXT: "unique-test-context",
    }


def add(capsule, value="completed!42"):
    finding = {
        "type": "password",
        "fingerprint": value,
        "value": value,
        "source_kind": "server_config",
        "place": "/api/v2/config$.sections[0].options[0].value",
        "object_path": "$.sections[0].options[0].value",
    }
    capsule.findings.add(finding, identity=("value", value), location={"place": finding["place"]})


def test_discover_only_spec_opt_in_and_private_context_redaction():
    for discover in (False, True):
        spec = stage.build_airflow_spec(
            parse_args(["airflow", "-t", "owned.invalid", *(["--discover"] if discover else [])])
        )
        assert spec.preserve_completed_frontier is discover
        assert bool(spec.materialize_completed_data_checkpoint) is discover
        assert bool(spec.close_completed_data_checkpoint) is discover
        assert completed.PRIVATE_CONTEXT in spec.structured_output_redact_fields


def test_capsule_seals_closed_prefix_source_and_refuses_late_writer():
    model = payload()
    capsule = completed.Capsule(model, lambda: "actor", lambda: False)
    capsule.sources(
        [
            {
                "id": "airflow.server_config",
                "implemented": True,
                "requested": 1,
                "read": 0,
                "denied": 0,
                "unsupported": False,
                "complete": True,
            }
        ],
        pending="airflow.server_config",
    )
    add(capsule)
    record = completed.materialize_checkpoint(capsule, AuditRecord.from_mapping(model, module="airflow"), "json")
    saved = record.to_dict()
    assert saved["cancelled"] is True and saved["auth_required"] is False and saved["is_airflow"] is True
    assert [row["value"] for row in saved["discover_report"]["findings"]] == ["completed!42"]
    assert saved["discover_report"]["sources"][0]["complete"] is False
    with pytest.raises(NestedSchedulerCancelled):
        add(capsule, "late!42")


@pytest.mark.parametrize(
    "field,value", [("host", "foreign.invalid"), ("api_generation", "v1"), ("auth_required", True)]
)
def test_materialization_rejects_wrong_context_or_access_proof(field, value):
    model = payload()
    capsule = completed.Capsule(model, lambda: "actor", lambda: False)
    wrong = {**model, field: value}
    with pytest.raises(ValueError):
        completed.materialize_checkpoint(capsule, AuditRecord.from_mapping(wrong, module="airflow"), "json")
    capsule.close()


@pytest.mark.parametrize("written", [False, True])
def test_only_acknowledged_complete_output_is_marked_emitted(written):
    capsule = completed.Capsule(payload(), lambda: "actor", lambda: False)
    add(capsule)
    capsule.findings.mark_emitted("value", "completed!42")
    # Enumerating SpoolingFingerprints finalizes its producer. Inspect the
    # active bit without changing the lifetime being tested before the ACK.
    assert capsule.findings._db.execute("SELECT emitted FROM findings").fetchone() == (0,)
    assert capsule.emit(lambda: written) is written
    assert list(capsule.findings.emitted_fingerprints()) == (["completed!42"] if written else [])
    capsule.close()


def test_successful_output_with_failed_store_ACK_is_retained_by_supplement():
    model = payload()
    capsule = completed.Capsule(model, lambda: "actor", lambda: False)
    add(capsule)
    capsule.findings.finish()
    assert capsule.emit(lambda: True) is True
    assert capsule.written_supplement == ("value", "completed!42")
    record = completed.materialize_checkpoint(capsule, AuditRecord.from_mapping(model, module="airflow"), "txt")
    report = record.to_dict()["discover_report"]
    assert list(report["emitted_fingerprints"]) == ["completed!42"]
    assert [row["value"] for row in report["findings"]] == ["completed!42"]


def test_actor_change_rejects_commit_without_losing_earlier_value():
    actor = ["selected"]
    capsule = completed.Capsule(payload(), lambda: actor[0], lambda: False)
    add(capsule)
    actor[0] = "foreign"
    with pytest.raises(ValueError):
        add(capsule, "late!42")
    capsule.seal()
    assert [finding["value"] for finding in capsule.findings] == ["completed!42"]


def test_actor_digest_tracks_selected_session_pair_scope_and_origin():
    ctx = SimpleNamespace(
        host="owned.invalid",
        port=8080,
        args=SimpleNamespace(),
        credential=SimpleNamespace(username="reader", password="selected", token=None, source="provided"),
    )
    client = SimpleNamespace(
        scheme="https",
        host="owned.invalid",
        port=8080,
        base_path="/prefix",
        bearer_token="selected-jwt",
        basic_user=None,
        basic_password=None,
    )
    expected = completed.actor_digest(ctx, client, "v2")
    for obj, field, value in [
        (client, "base_path", "/other"),
        (client, "bearer_token", "stale-jwt"),
        (ctx.credential, "password", "other"),
        (ctx.args, "dag", ["selected"]),
    ]:
        previous = getattr(obj, field, None)
        setattr(obj, field, value)
        assert completed.actor_digest(ctx, client, "v2") != expected
        setattr(obj, field, previous)
