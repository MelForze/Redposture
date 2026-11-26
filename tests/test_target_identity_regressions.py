"""Equivalent inputs execute once without merging separate HTTP applications."""

import importlib
from dataclasses import replace
from types import SimpleNamespace as NS

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.module_registry import AUDIT_MODULE_NAMES
from redposture_core.stage_runtime import AuditCommandPlan, AuditCommandRunner, AuditCredentialRun, ModuleAuditSpec
from redposture_core.targeting import parse_scan_target_specs, stream_scan_target_specs


@pytest.mark.parametrize("module", AUDIT_MODULE_NAMES)
def test_every_module_plan_deduplicates_repeated_files_and_ports(module, tmp_path):
    path = tmp_path / "targets.txt"
    path.write_text("127.0.0.1:443\n127.0.0.1:443\n127.0.0.2:443\n")
    stage = importlib.import_module("redposture_core.modules." + module.replace("-", "_") + ".stage")
    build = getattr(stage, "build_" + module.replace("-", "_") + "_plan")
    plan = build(parse_args([module, "-t", f"{path},{path},127.0.0.1:443"]))
    assert plan.target_count == 2
    assert [(host, port) for _, host, port in plan.iter_targets()] == [("127.0.0.1", 443), ("127.0.0.2", 443)]


def test_manual_surface_hints_are_not_lost():
    from redposture_core.targeting import ScanTargetSpec

    backend = ScanTargetSpec(host="qa", surface_hint="backend")
    ui = replace(backend, surface_hint="ui")
    plan = AuditCommandPlan(target_specs_by_port={443: (backend, backend, ui)})
    assert plan.target_count == 2


def test_claims_spill_exactly_and_cleanup_on_reuse():
    from pathlib import Path

    from redposture_core.target_identity import ConfirmedTargetClaims

    claims = ConfirmedTargetClaims(memory_limit=2)
    for number in range(2000):
        assert claims.claim(("jupyter", "https://qa", number))
    assert not claims._memory
    assert claims._db is not None
    directory = Path(claims._temporary.name)
    for number in range(2000):
        assert not claims.claim(("jupyter", "https://qa", number))
    claims.clear()
    assert not directory.exists()
    assert claims.claim(("jupyter", "https://qa", 0))
    claims.close()
    assert not claims.claim(("late", "worker"))
    assert claims._db is None and not claims._memory


@pytest.mark.parametrize(
    "module", ["redis", "postgres", "mongodb", "oracle", "kafka", "keeper", "zookeeper", "grpc", "clickhouse"]
)
def test_confirmed_native_endpoint_does_not_inherit_unused_http_url_path(module):
    from redposture_core.target_identity import confirmed_target_key
    from redposture_core.targeting import ScanTargetSpec

    record = AuditRecord(
        host="qa", port=443, module=module, service=module, status="open", extra={"protocol": "native"}
    )
    bare = ScanTargetSpec(host="qa", explicit_port=443)
    url = ScanTargetSpec(host="qa", scheme="https", explicit_port=443, path="/lab")
    assert confirmed_target_key(record, bare, None) == confirmed_target_key(record, url, None)
    assert confirmed_target_key(record, bare, None) == confirmed_target_key(
        record, replace(url, surface_hint="backend"), None
    )


@pytest.mark.parametrize(
    "field,values",
    [
        ("surface", ("ui", "backend")),
        ("api_endpoint", ("http://qa:443/app", "https://qa:443/app")),
        ("api_endpoint", ("https://qa/app", "https://qa/other")),
    ],
)
def test_confirmed_identity_preserves_distinct_services(field, values):
    from redposture_core.target_identity import confirmed_target_key

    first = AuditRecord(
        host="qa",
        port=443,
        module="test",
        service="test",
        status="open",
        extra={"api_endpoint": "https://qa/app", field: values[0]},
    )
    second = replace(first, extra={**first.extra, field: values[1]})
    assert confirmed_target_key(first, None, None) != confirmed_target_key(second, None, None)


@pytest.mark.parametrize("parse", [parse_scan_target_specs, stream_scan_target_specs])
@pytest.mark.parametrize(
    "targets",
    [
        "https://example.test/,https://example.test/#a,https://example.test#b",
        "https://[2001:0db8::1]/,https://[2001:db8::1]#x",
    ],
)
def test_url_fragments_root_and_ip_spelling_are_one_input(parse, targets):
    parsed = parse(targets)
    specs = list(parsed.iter_specs()) if hasattr(parsed, "iter_specs") else parsed
    assert len(specs) == 1


@pytest.mark.parametrize(
    "targets",
    [
        "https://example.test/a,https://example.test/b",
        "http://example.test:443,https://example.test:443",
        "https://example.test/?token=a,https://example.test/?token=b",
    ],
)
def test_distinct_transports_mounts_and_queries_are_retained(targets):
    assert len(parse_scan_target_specs(targets)) == 2


def test_manual_plan_count_and_jobs_are_unique():
    plan = AuditCommandPlan(targets_by_port={443: ("host", "host", "other")})
    assert plan.target_count == 2
    assert plan.target_counts_by_port() == {443: 2}
    assert [host for _, host, _ in plan.iter_targets()] == ["host", "other"]


@pytest.mark.parametrize("different", [False, True])
@pytest.mark.parametrize("workers", [1, 4])
def test_confirmed_endpoint_claims_run_all_credentials_and_cleanup_once(different, workers):
    closed = []
    attempts = []

    def detect(ctx):
        return AuditRecord(
            host=ctx.host,
            port=ctx.port,
            module="test",
            service="test",
            status="auth_required",
            extra={"api_endpoint": "https://same.test/" + (ctx.host if different else "app")},
        )

    def auth(ctx, record):
        attempts.append((record.extra["api_endpoint"], ctx.credential.username))
        return replace(record, status="invalid_credentials")

    spec = ModuleAuditSpec(
        module="test",
        label="TEST",
        default_port=443,
        detect=detect,
        auth=auth,
        is_detected=lambda _: True,
        render=lambda _: (),
        record_all_credential_attempts=True,
        lifecycle_state_factory=lambda ctx: NS(host=ctx.host),
        lifecycle_state_close=lambda state: closed.append(state.host),
    )
    runner = AuditCommandRunner(args=NS(debug=False), spec=spec, emit_line=lambda _: None)
    plan = AuditCommandPlan(
        targets_by_port={443: ("a", "b")},
        workers=workers,
        credential_runs=tuple(AuditCredentialRun(username=user, password="qa") for user in ("one", "two")),
    )
    result = runner.run_plan(plan)
    assert len(result.records) == (2 if different else 1)
    assert len(attempts) == (4 if different else 2)
    assert sorted(closed) == ["a", "b"]


def test_spray_confirmed_alias_runs_pairs_once(monkeypatch, tmp_path):
    from redposture_core import stage_spray as spray

    calls = []

    def detect(ctx):
        return AuditRecord(
            host=ctx.host,
            port=443,
            module="airflow",
            service="airflow",
            status="auth_required",
            extra={"api_endpoint": "https://qa/app"},
        )

    def auth(ctx, record):
        calls.append(ctx.credential.username)
        return replace(record, status="invalid_credentials")

    spec = ModuleAuditSpec(
        module="airflow", label="AIRFLOW", default_port=443, detect=detect, auth=auth, is_detected=lambda _: True
    )
    monkeypatch.setattr(spray.importlib, "import_module", lambda _: NS(build_airflow_spec=lambda _: spec))
    candidates = tuple(spray.Candidate("pair", user, "qa") for user in ("one", "two"))
    from redposture_core.targeting import ScanTargetSpec

    journal = spray.AttemptJournal(str(tmp_path / "spray.sqlite"), "qa", False)
    try:
        gate = spray.RateGate(1000000, 0)
        for path in ("/app/lab", "/app/tree"):
            target = ScanTargetSpec(host="qa", scheme="https", explicit_port=443, path=path, raw="https://qa" + path)
            assert spray._run_target("airflow", NS(), "qa", 443, target, candidates, journal, gate, None)
        assert calls == ["one", "two"]
    finally:
        journal.close()
