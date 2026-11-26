"""Portainer completed values, ACK provenance, actor and command boundaries."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.discovery_spool import SpoolingFindings
from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.portainer import completed_discovery as checkpoint
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.stage_runtime import AuditCredentialRun
from tests.test_portainer_service_specs import PATH, SECRET, Pool, context, record, service


def owned(output_format="json", ack=True, *, stopped=lambda: False):
    ctx = context(output_format=output_format)
    ctx.credential = AuditCredentialRun(username="qa", password="qa-actor-password")
    ctx.lifecycle_state = SimpleNamespace(sessions={}, ui_session_token=None, ui_session_api_key=None)
    proof, resources, written = [], [], []
    ctx.publish_completed_frontier = lambda payload: proof.append(payload) or True

    def opener(payload, factory):
        capsule = factory(stopped)
        resources.append(capsule)
        return capsule

    ctx.open_completed_data_checkpoint = opener
    ctx.live_emit_ack = lambda lines: written.extend(lines) or ack
    ctx.live_discovery_value_ack = lambda *args, **kwargs: written.append(kwargs["value"]) or ack
    prior = record()
    prior.update(provided_username="qa", provided_password="qa-actor-password", credential_state="valid")
    panel = {**prior, "ui": dict(prior["ui"])}
    collector = checkpoint.build_collector(ctx, prior, panel)
    return SimpleNamespace(
        ctx=ctx, panel=panel, collector=collector, capsule=resources[0], proof=proof[0], written=written
    )


def projected(run, output_format="json"):
    return checkpoint.materialize_checkpoint(run.capsule, AuditRecord.from_mapping(run.proof), output_format).to_dict()


@pytest.mark.parametrize("ack", [True, False])
@pytest.mark.parametrize("long", [True, False])
def test_completed_value_is_suppressed_only_after_output_acknowledgement(ack, long):
    run = owned("txt", ack)
    value = "postgres://qa:" + "q" * 90_000 + "@db.invalid/db" if long else SECRET
    assert run.collector.add("spec", {"password": value})
    report = projected(run, "txt")["content_discovery"]
    assert len(report["findings"]) == 1
    assert len(list(report["findings"].iter_unemitted())) == int(not ack)
    assert report["status"] == "partial"
    if long:
        assert isinstance(report["findings"][0]["value"], DiskBackedText)


@pytest.mark.parametrize("field", ["origin", "credential", "session", "selector", "container", "lifecycle", "proxy"])
def test_changed_actor_scope_cannot_commit_to_previous_findings(field):
    run = owned()
    assert run.collector.add("first", {"password": SECRET})
    if field == "origin":
        run.panel["ui"]["endpoint"] = "https://other.invalid"
    elif field == "credential":
        run.ctx.credential = AuditCredentialRun(username="other", password="other-password")
    elif field == "session":
        run.panel["ui"]["session_api_key"] = "other-key"
    elif field == "selector":
        run.ctx.args.endpoint = "another-endpoint"
    elif field == "container":
        run.ctx.args.container = "another-container"
    elif field == "proxy":
        run.ctx.args._proxy_config = "http://other.invalid:1234"
    else:
        run.ctx.lifecycle_state = SimpleNamespace(sessions={})
    with pytest.raises((OSError, ValueError), match="actor/origin/lifecycle"):
        run.collector.add("late", {"password": "late-unowned-value!42"})
    payload = projected(run)
    assert [str(row["value"]) for row in payload["content_discovery"]["findings"]] == [SECRET]
    assert "changed" in payload["data_checkpoint_error"]


@pytest.mark.parametrize(
    "field,value", [("host", "foreign.invalid"), ("port", 9000), ("provided_password", "other"), ("is_portainer", 1)]
)
def test_projection_rejects_foreign_target_or_access_proof(field, value):
    run = owned()
    with pytest.raises(ValueError, match="target/access proof"):
        checkpoint.materialize_checkpoint(run.capsule, AuditRecord.from_mapping({**run.proof, field: value}), "json")
    run.capsule.close()


def test_open_source_and_completed_row_count_survive_coordinator_projection():
    from redposture_core.modules.portainer.service_specs import discover_service_specs

    run = owned()

    def cancel():
        raise NestedSchedulerCancelled("controlled interruption")

    with pytest.raises(NestedSchedulerCancelled):
        discover_service_specs(
            run.ctx,
            run.panel,
            {"environments": {"records": [{"Id": 2}]}},
            run.collector,
            pool=Pool({PATH: (200, [service()])}, after=cancel),
        )
    payload = projected(run)
    report = payload["content_discovery"]
    assert [str(row["value"]) for row in report["findings"]] == [SECRET]
    assert report["status"] == "partial"
    assert all(row["requested"] == row["read"] == 1 and not row["complete"] for row in report["sources"])
    assert payload["cancelled"] is True and payload["provided_credentials_ok"] is True
    with pytest.raises(NestedSchedulerCancelled):
        run.collector.add("late", {"password": "late-after-projection!42"})


def test_projecting_during_active_source_never_claims_completion():
    run = owned()
    run.collector.declare_sources("swarm_service_specs")
    with run.collector.source_attempt("portainer.swarm_service_specs"):
        assert run.collector.add("spec", {"password": SECRET})
        report = projected(run)["content_discovery"]
        assert len(report["findings"]) == 1
        assert report["sources"][0]["requested"] == 1 and report["sources"][0]["complete"] is False


def test_successful_output_is_not_duplicated_when_persisting_ack_fails(monkeypatch):
    run = owned("txt")
    monkeypatch.setattr(
        SpoolingFindings, "mark_emitted", lambda *_args: (_ for _ in ()).throw(OSError("controlled ACK fault"))
    )
    assert run.collector.add("spec", {"password": SECRET})
    payload = projected(run, "txt")
    assert len(payload["content_discovery"]["findings"]) == 1
    assert not list(payload["content_discovery"]["findings"].iter_unemitted())
    assert payload["data_checkpoint_error"] == "controlled ACK fault"


def test_checkpoint_auxiliary_close_keeps_normal_result_owner_readable():
    run = owned()
    assert run.collector.add("spec", {"password": SECRET})
    report = run.collector.result()
    run.capsule.close()
    run.capsule.close()
    assert [str(row["value"]) for row in report["findings"]] == [SECRET]


def test_module_hooks_are_opt_in_for_discover():
    from redposture_core.modules.portainer.stage import build_portainer_spec

    discover = build_portainer_spec(SimpleNamespace(discover=True))
    ordinary = build_portainer_spec(SimpleNamespace(discover=False))
    assert discover.preserve_completed_frontier is True
    assert discover.materialize_completed_data_checkpoint is checkpoint.materialize_checkpoint
    assert discover.close_completed_data_checkpoint is checkpoint.close_checkpoint
    assert checkpoint.PRIVATE_CONTEXT in discover.structured_output_redact_fields
    assert not ordinary.preserve_completed_frontier and ordinary.materialize_completed_data_checkpoint is None
