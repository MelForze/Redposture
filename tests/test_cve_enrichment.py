"""Independent reader failures and scope conflicts cannot rewrite CVE facts."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cve_enrichment import CveCollectorChain
from redposture_core.scheduler import NestedSchedulerCancelled


def context(enabled=True):
    return SimpleNamespace(args=SimpleNamespace(enum_cve=enabled))


def record():
    return AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 443, "status": "valid_credentials", "provided_credentials_ok": True},
        module="gitlab",
    )


def test_explicit_opt_in_precedes_both_readers():
    def forbidden(*_args):
        pytest.fail("CVE reader ran without explicit opt-in")

    assert CveCollectorChain(forbidden, forbidden)(context(False), record()) == {}


def test_additional_reader_receives_base_evidence_without_modifying_access_proof():
    original = record()
    calls = []

    def primary(_ctx, rec):
        calls.append("primary")
        assert rec.status == "valid_credentials"
        return {
            "cve_component_inventory": {"status": "complete"},
            "cve_condition_observations": {"first": {"value": True}},
        }

    def additional(_ctx, rec):
        calls.append("additional")
        assert rec.extra["cve_component_inventory"] == {"status": "complete"}
        assert rec.extra["cve_condition_observations"]["first"]["value"] is True
        return {"cve_condition_observations": {"second": {"value": False}}}

    result = CveCollectorChain(primary, additional)(context(), original)
    assert calls == ["primary", "additional"]
    assert result["cve_condition_observations"] == {"first": {"value": True}, "second": {"value": False}}
    assert "cve_component_inventory" not in original.extra and original.extra["provided_credentials_ok"] is True


@pytest.mark.parametrize("failed", ["primary", "additional"])
def test_independent_reader_failure_keeps_other_completed_evidence(failed):
    def primary(_ctx, _rec):
        if failed == "primary":
            raise TimeoutError("private response must not be retained")
        return {"cve_condition_observations": {"first": {"value": True}}}

    def additional(_ctx, _rec):
        if failed == "additional":
            raise OSError("private response must not be retained")
        return {"cve_condition_observations": {"second": {"value": True}}}

    result = CveCollectorChain(primary, additional)(context(), record())
    assert set(result["cve_condition_observations"]) == ({"second"} if failed == "primary" else {"first"})
    assert result["cve_enrichment_diagnostics"][0]["collector"] == failed
    assert "private response" not in str(result)


@pytest.mark.parametrize("field,value", [("status", "weak_default_creds"), ("provided_credentials_ok", False)])
def test_reader_cannot_change_authentication_or_detection_fields(field, value):
    result = CveCollectorChain(
        lambda _ctx, _rec: {"cve_condition_observations": {"first": {"value": True}}},
        lambda _ctx, _rec: {field: value},
    )(context(), record())
    assert field not in result
    assert result["cve_condition_observations"] == {"first": {"value": True}}
    assert result["cve_enrichment_diagnostics"][0]["reason"] == "ValueError"


@pytest.mark.parametrize("other", [{"value": False, "scope": "job:first"}, {"value": True, "scope": "job:other"}])
def test_conflicting_value_or_object_scope_is_withdrawn_not_overwritten(other):
    first = {"value": True, "scope": "job:first"}
    result = CveCollectorChain(
        lambda _ctx, _rec: {"cve_condition_observations": {"condition": first}},
        lambda _ctx, _rec: {"cve_condition_observations": {"condition": other}},
    )(context(), record())
    assert result["cve_condition_observations"] == {}
    assert result["cve_enrichment_conflicts"] == ["condition"]


def test_cancellation_propagates_instead_of_starting_the_next_reader():
    def cancelled(_ctx, _rec):
        raise NestedSchedulerCancelled("stop")

    def forbidden(*_args):
        pytest.fail("reader started after cancellation")

    with pytest.raises(NestedSchedulerCancelled):
        CveCollectorChain(cancelled, forbidden)(context(), record())


@pytest.mark.parametrize("enabled", [True, False])
def test_shared_runtime_runs_the_composed_readers_only_for_explicit_enum_cve(enabled):
    from dataclasses import replace

    from redposture_core.stage_runtime import AuditCommandPlan, AuditCommandRunner
    from tests.test_cve import _grafana_spec

    spec, args = _grafana_spec()
    args.enum_cve = enabled
    calls = []

    def primary(_ctx, rec):
        calls.append("primary")
        assert rec.extra["is_grafana"] is True
        return {"cve_condition_observations": {"first": {"value": True}}}

    def additional(_ctx, rec):
        calls.append("additional")
        assert rec.extra["cve_condition_observations"]["first"] == {"value": True}
        return {"cve_condition_observations": {"second": {"value": False}}}

    runner = AuditCommandRunner(
        args=args, spec=replace(spec, cve_collect=CveCollectorChain(primary, additional)), emit_line=lambda _line: None
    )
    result = runner.run_plan(AuditCommandPlan(targets_by_port={3000: ("qa.invalid",)}, output_format="json"))
    assert calls == (["primary", "additional"] if enabled else [])
    assert result.records[0]["status"] == "open_no_auth"
    if enabled:
        assert result.records[0]["cve_condition_observations"] == {"first": {"value": True}, "second": {"value": False}}
