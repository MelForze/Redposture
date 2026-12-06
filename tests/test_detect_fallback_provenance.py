"""One target's bounded native failure proof survives its sync continuation."""

import asyncio
from collections import Counter
from types import SimpleNamespace

import pytest

from redposture_core import stage_scan
from redposture_core.audit_models import AuditRecord
from redposture_core.clients.async_http_detect import AsyncHttpFallback
from redposture_core.detect_failures import DetectFailureEvidence, note_detection_failure, structured_timeout_seen
from redposture_core.detect_fallback import DetectFailureSnapshot
from redposture_core.scan_trace import ScanTraceCollector
from redposture_core.stage_runtime import AuditCommandRunner, ModuleAuditSpec
from redposture_core.targeting import ScanTargetSpec


def make_runner(*, module="mongodb", later_fallback=False):
    calls = []

    def detect(ctx):
        calls.append(("sync", ctx.args.timeout))
        note_detection_failure(ConnectionResetError("plain reset"), operation="sync")
        return AuditRecord(host=ctx.host, port=ctx.port, module=module, service=module, status="fail")

    async def native(ctx, _http):
        calls.append(("native", ctx.args.timeout))
        if not later_fallback or len(calls) == 1:
            note_detection_failure(TimeoutError("redacted"), operation="native")
        if later_fallback and len(calls) == 1:
            return AuditRecord(host=ctx.host, port=ctx.port, module=module, service=module, status="fail")
        raise AsyncHttpFallback("original codec required")

    spec = ModuleAuditSpec(
        module=module,
        label=module.upper(),
        default_port=1234,
        detect=detect,
        detect_async=native,
        async_detect_sync_hook=detect,
    )
    args = SimpleNamespace(timeout=0.5, retries=0, debug=False)
    return AuditCommandRunner(args=args, spec=spec, logger=None, emit_line=lambda _: None), calls


@pytest.mark.parametrize("later_fallback", [False, True])
def test_normal_audit_carries_proof_and_preserves_sync_retry_budget(later_fallback):
    runner, calls = make_runner(later_fallback=later_fallback)
    target = ScanTargetSpec("qa.invalid", explicit_port=1234)
    try:
        prepared = asyncio.run(runner._run_async_detect_with_state("qa.invalid", 1234, target, None))
        assert prepared is not None, "typed native proof must travel with the sync fallback"
        result = runner._run_target_pipeline("qa.invalid", 1234, target, (), None, prepared_detect=prepared)
        assert [item for item in calls if item[0] == "sync"] == [("sync", 0.5), ("sync", 7.0)]
        assert [item for item in calls if item[0] == "native"] == [("native", 0.5)] * (2 if later_fallback else 1)
        assert structured_timeout_seen(result.record) is True
        assert runner.args.timeout == 0.5
        assert not any("fallback" in name for name in vars(runner.args))
    finally:
        runner._close_all_lifecycle_states()


@pytest.mark.parametrize("trace", [False, True])
def test_scan_carries_native_proof_without_mutating_shared_job_args(monkeypatch, trace):
    runner, calls = make_runner()
    monkeypatch.setattr(stage_scan, "_stage_spec", lambda *_: runner.spec)
    ns = SimpleNamespace(timeout=0.5, retries=0, debug=False)
    if trace:
        ns._scan_trace = ScanTraceCollector()
    before = vars(ns).copy()
    target = ScanTargetSpec("qa.invalid", explicit_port=1234)
    job = ("mongodb", ns, "qa.invalid", 1234, target)
    value = asyncio.run(stage_scan._async_stage_probe(job, None))
    row = stage_scan._finish_native_probe(job, value, None)
    assert [item for item in calls if item[0] == "sync"] == [("sync", 0.5), ("sync", 7.0)]
    assert vars(ns) == before
    assert not any("retry_evidence" in name or "fallback_seed" in name for name in row)
    assert row["status"] in {"unverified", "unavailable"}
    if not trace:
        assert not any(name.startswith("debug_") for name in row)


def test_fallback_binding_does_not_cross_equal_but_distinct_target_objects():
    runner, calls = make_runner()
    original = ScanTargetSpec("qa.invalid", explicit_port=1234)
    other = ScanTargetSpec("qa.invalid", explicit_port=1234)
    try:
        prepared = asyncio.run(runner._run_async_detect_with_state("qa.invalid", 1234, original, None))
        assert prepared is not None
        result = runner._run_target_pipeline("qa.invalid", 1234, other, (), None, prepared_detect=prepared)
        assert [item for item in calls if item[0] == "sync"] == [("sync", 0.5)]
        assert structured_timeout_seen(result.record) is False
    finally:
        runner._close_all_lifecycle_states()


def test_uninstrumented_fallback_keeps_none_contract():
    runner, _calls = make_runner(module="redis")

    async def native(_ctx, _http):
        raise AsyncHttpFallback("custom codec")

    runner.spec = SimpleNamespace(**{**vars(runner.spec), "detect_async": native})
    try:
        assert asyncio.run(runner._run_async_detect_with_state("qa.invalid", 1234, None, None)) is None
    finally:
        runner._close_all_lifecycle_states()


@pytest.mark.parametrize("module", ["postgres", "kafka", "mongodb", "clickhouse"])
def test_sync_safety_retry_retains_initial_timeout_without_changing_attempt_budgets(module):
    calls = []

    def detect(ctx):
        calls.append(ctx.args.timeout)
        if len(calls) == 1:
            note_detection_failure(TimeoutError("localized deadline"), operation="initial_connect")
        else:
            note_detection_failure(ConnectionRefusedError("closed"), operation="safety_connect")
        return AuditRecord(
            host=ctx.host,
            port=ctx.port,
            module=module,
            service=module,
            status="fail",
            extra={"error": "initial unavailable" if len(calls) == 1 else "closed"},
        )

    runner = AuditCommandRunner(
        args=SimpleNamespace(timeout=0.5, retries=0),
        spec=ModuleAuditSpec(module=module, label=module.upper(), default_port=1234, detect=detect),
        logger=None,
        emit_line=lambda _: None,
    )
    try:
        result = runner._run_detect_with_state("qa.invalid", 1234, None, None)
        assert calls == [0.5, 7.0]
        assert runner.args.timeout == 0.5
        assert result.record.extra["error"] == "closed"
        assert structured_timeout_seen(result.record) is True
        proof = result.record.extra["detect_retry_evidence"]
        assert proof["counts"] == {"timeout": 1, "connection_failure": 1}
        assert proof["operations"] == {"initial_connect": 1, "safety_connect": 1}
    finally:
        runner._close_all_lifecycle_states()


def test_legacy_host_partial_observations_keep_opaque_timeout_recovery():
    calls = []

    def custom_host(host, port, timeout):
        calls.append(timeout)
        note_detection_failure(ConnectionRefusedError("closed"), operation="observed_legacy_connect")
        # A custom wrapper may normalize a later unobserved attempt to text.
        return {"host": host, "port": port, "is_kafka": False, "status": "fail", "error": "connection timeout"}

    runner = AuditCommandRunner(
        args=SimpleNamespace(timeout=0.5, retries=0),
        spec=ModuleAuditSpec(module="kafka", label="KAFKA", default_port=1234, host_stage=custom_host),
        logger=None,
        emit_line=lambda _: None,
    )
    try:
        result = runner._run_detect_with_state("qa.invalid", 1234, None, None)
        assert calls == [0.5, 7.0]
        assert runner.args.timeout == 0.5
        assert structured_timeout_seen(result.record) is None
        proof = result.record.extra["detect_retry_evidence"]
        assert proof["timeout_seen"] is False
        assert proof["observation_complete"] is False
        assert proof["counts"] == {"connection_failure": 2}
        assert proof["opaque_reasons"] == ["legacy_host_stage"]
    finally:
        runner._close_all_lifecycle_states()


def test_snapshot_merge_bounds_counters_and_drops_mutable_evidence_references():
    first = DetectFailureEvidence(
        "mongodb",
        Counter(timeout=2**31 - 1),
        Counter({f"first_{i}": 1 for i in range(8)}),
        {f"first_{i}" for i in range(8)},
    )
    second = DetectFailureEvidence(
        "mongodb", Counter(timeout=1), Counter({f"second_{i}": 1 for i in range(8)}), {f"second_{i}" for i in range(8)}
    )
    left, right = DetectFailureSnapshot.capture(first), DetectFailureSnapshot.capture(second)
    assert left is not None and right is not None
    result = left.merge(right)
    first.counts.clear()
    first.operations.clear()
    first.opaque_reasons.clear()
    assert dict(result.counts)["timeout"] == 2**31 - 1
    assert len(result.operations) == len(result.opaque_reasons) == 8
    assert dict(left.counts)["timeout"] == 2**31 - 1


def test_spray_preserves_fallback_proof_and_its_single_sync_attempt(monkeypatch):
    from redposture_core import spray_async_detect, stage_spray

    runner, calls = make_runner()
    monkeypatch.setattr(
        spray_async_detect.importlib,
        "import_module",
        lambda _name: SimpleNamespace(build_mongodb_spec=lambda _ns: runner.spec),
    )
    ns = SimpleNamespace(timeout=0.5, retries=0, debug=False)
    before = vars(ns).copy()
    target = ScanTargetSpec("qa.invalid", explicit_port=1234)
    job = ("mongodb", ns, "qa.invalid", 1234, target)
    prepared = asyncio.run(spray_async_detect.prepare_target(job, None))
    assert prepared is not None
    observed = []

    def operational(record):
        observed.append(structured_timeout_seen(record))
        return observed[-1] is True

    monkeypatch.setattr(stage_spray, "is_pre_detect_operational_failure", operational)
    token = stage_spray._PREFETCHED_SPRAY.set(prepared)
    try:
        assert stage_spray._run_target(*job, (), SimpleNamespace(), SimpleNamespace(), None) is False
    finally:
        stage_spray._PREFETCHED_SPRAY.reset(token)
        prepared[2]._close_all_lifecycle_states()
    assert observed == [True]
    assert calls == [("native", 0.5), ("sync", 0.5)]
    assert vars(ns) == before
