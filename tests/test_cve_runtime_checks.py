"""The optional CVE phase cannot alter credential/detection verdicts."""

from dataclasses import replace

import pytest

from redposture_core.stage_runtime import AuditCommandPlan, AuditCommandRunner
from tests.test_cve import _grafana_spec


@pytest.mark.parametrize("enabled", [True, False])
def test_cve_collector_runs_once_only_with_explicit_flag(enabled):
    spec, args = _grafana_spec()
    args.enum_cve = enabled
    calls = []

    def collect(ctx, record):
        calls.append((ctx.host, ctx.port, ctx.credential.source))
        assert record.extra["is_grafana"] is True
        return {"cve_check_results": []}

    runner = AuditCommandRunner(args=args, spec=replace(spec, cve_collect=collect), emit_line=lambda _line: None)
    result = runner.run_plan(AuditCommandPlan(targets_by_port={3000: ("qa.invalid",)}, output_format="json"))
    assert len(calls) == int(enabled)
    assert result.records[0]["status"] == "open_no_auth"
    assert ("cve_check_results" in result.records[0]) is enabled


@pytest.mark.parametrize("fault", ["verdict", "timeout"])
def test_bad_or_failed_cve_collector_keeps_original_verdict(fault):
    spec, args = _grafana_spec()

    def collect(_ctx, _record):
        if fault == "verdict":
            return {"status": "weak_default_creds", "provided_credentials_ok": True}
        raise TimeoutError("complete owned timeout detail")

    runner = AuditCommandRunner(args=args, spec=replace(spec, cve_collect=collect), emit_line=lambda _line: None)
    result = runner.run_plan(AuditCommandPlan(targets_by_port={3000: ("qa.invalid",)}, output_format="json"))
    record = result.records[0]
    assert record["status"] == "open_no_auth"
    assert record.get("provided_credentials_ok") is not True
    assert record["cve_check_error_detail"]


def test_unconfirmed_service_never_enters_cve_collector():
    spec, args = _grafana_spec()

    def collect(*_args):
        pytest.fail("CVE I/O on an unconfirmed service")

    original = spec.detect
    assert original is not None

    def detect(ctx):
        record = original(ctx)
        return replace(record, status="not_grafana", extra={"is_grafana": False})

    runner = AuditCommandRunner(
        args=args,
        spec=replace(spec, detect=detect, is_detected=lambda r: r.extra.get("is_grafana") is True, cve_collect=collect),
        emit_line=lambda _line: None,
    )
    runner.run_plan(AuditCommandPlan(targets_by_port={3000: ("qa.invalid",)}, output_format="json"))


@pytest.mark.parametrize("rebuild_data", [False, True])
def test_confirmation_uses_capability_version_and_survives_a_rebuilt_data_record(rebuild_data):
    spec, args = _grafana_spec()
    original = spec.detect
    assert original is not None

    def detect(ctx):
        rec = original(ctx)
        return replace(rec, extra={**rec.extra, "server_version": None})

    def capabilities(_ctx, rec):
        return replace(rec, extra={**rec.extra, "server_version": "8.2.6"})

    def data(_ctx, rec):
        return (
            replace(rec, extra={k: v for k, v in rec.extra.items() if not k.startswith("cve_")})
            if rebuild_data
            else rec
        )

    def collect(_ctx, rec):
        return {"cve_phase_version": rec.extra.get("server_version")}

    runner = AuditCommandRunner(
        args=args,
        spec=replace(spec, detect=detect, capabilities=capabilities, data=data, cve_collect=collect),
        emit_line=lambda _line: None,
    )
    result = runner.run_plan(AuditCommandPlan(targets_by_port={3000: ("qa.invalid",)}, output_format="json"))
    assert result.records[0]["cve_phase_version"] == "8.2.6"


def test_data_phase_merges_condition_observations_and_preserves_collected_overlap():
    spec, args = _grafana_spec()
    args.enum_cve = True

    def capabilities(_ctx, rec):
        return replace(
            rec,
            extra={
                **rec.extra,
                "cve_condition_observations": {"redis.arch_bits": {"value": True, "source": "collected"}},
            },
        )

    def data(_ctx, rec):
        return replace(
            rec,
            extra={
                **{k: v for k, v in rec.extra.items() if k != "cve_condition_observations"},
                "cve_condition_observations": {
                    "redis.arch_bits": {"value": False, "source": "stale_lifecycle"},
                    "redis.other_fact": {"value": True, "source": "selected"},
                },
            },
        )

    def collect(_ctx, rec):
        return {"cve_condition_observations": rec.extra["cve_condition_observations"]}

    runner = AuditCommandRunner(
        args=args,
        spec=replace(spec, capabilities=capabilities, data=data, cve_collect=collect),
        emit_line=lambda _line: None,
    )
    result = runner.run_plan(AuditCommandPlan(targets_by_port={3000: ("qa.invalid",)}, output_format="json"))
    assert result.records[0]["cve_condition_observations"] == {
        "redis.arch_bits": {"value": True, "source": "collected"},
        "redis.other_fact": {"value": True, "source": "selected"},
    }
