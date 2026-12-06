"""The accuracy gate consumes real native fallback proof without relabeling cases."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.async_http_detect import AsyncHttpFallback
from redposture_core.detect_failures import note_detection_failure, structured_timeout_seen
from redposture_core.detect_fallback import DetectFallback
from redposture_core.stage_runtime import AuditCommandRunner, ModuleAuditSpec
from scripts import detection_accuracy as gate


@pytest.mark.parametrize("detected", [False, True])
def test_accuracy_native_fallback_passes_real_seed_to_original_sync_continuation(monkeypatch, detected):
    seeds = []
    continuations = []
    final_records = []
    sync_timeouts = []
    runners = []

    def sync_detect(ctx):
        sync_timeouts.append(ctx.args.timeout)
        return AuditRecord(
            host=ctx.host,
            port=ctx.port,
            module="clickhouse",
            service="clickhouse",
            status="auth_required" if detected else "fail",
            auth_required=True if detected else None,
            extra={"is_clickhouse": detected},
        )

    async def native_detect(_ctx, _http):
        note_detection_failure(TimeoutError("localized deadline"), operation="native_probe")
        raise AsyncHttpFallback("original codec required")

    spec = ModuleAuditSpec(
        module="clickhouse",
        label="CLICKHOUSE",
        default_port=9000,
        detect=sync_detect,
        detect_async=native_detect,
        async_detect_sync_hook=sync_detect,
        is_detected=lambda record: record.extra.get("is_clickhouse") is True,
    )

    class ObservedRunner(AuditCommandRunner):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            runners.append(self)

        async def _run_async_detect_with_state(self, host, port, target, debug_emit):
            value = await super()._run_async_detect_with_state(host, port, target, debug_emit)
            assert isinstance(value, DetectFallback)
            assert value.matches("clickhouse", host, port, target)
            seeds.append(value)
            return value

        def _run_detect_with_state(self, host, port, target, debug_emit, *, failure_seed=None):
            continuations.append(failure_seed)
            result = super()._run_detect_with_state(host, port, target, debug_emit, failure_seed=failure_seed)
            final_records.append(result.record)
            return result

    stage = SimpleNamespace(build_clickhouse_spec=lambda _args: spec)
    # Replace only the gate's module loader; no socket or global import patch.
    monkeypatch.setattr(gate, "importlib", SimpleNamespace(import_module=lambda _name: stage))
    monkeypatch.setattr(gate, "AuditCommandRunner", ObservedRunner)

    rows = [
        {"id": "fallback-control", "mode": mode, "expected": detected, **gate.detect("clickhouse", 49123, mode)}
        for mode in ("sync", "async")
    ]

    assert len(seeds) == 1
    assert continuations[0] is None and continuations[1] is seeds[0]
    assert dict(seeds[0].failures.counts) == {"timeout": 1}
    assert structured_timeout_seen(final_records[0]) is None
    assert structured_timeout_seen(final_records[1]) is True
    assert sync_timeouts == ([0.5, 0.5] if detected else [0.5, 0.5, 7.0])
    assert all(runner.args.timeout == 0.5 and runner.args.retries == 0 for runner in runners)
    assert rows[0]["fallback"] is False and rows[1]["fallback"] is True
    assert all(row["detected"] is detected and row["expected"] is detected for row in rows)

    correct = gate.classify(rows)
    assert correct["status"] == "PASS" and correct["async_fallbacks"] == 1
    wrong_labels = [{**row, "expected": not detected} for row in rows]
    wrong = gate.classify(wrong_labels)
    assert wrong["status"] == "FAIL"
    assert wrong["fp" if detected else "fn"] == 2
    assert wrong["async_fallbacks"] == 1
