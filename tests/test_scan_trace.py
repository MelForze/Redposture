"""Bounded debug timings never affect scan admission or collect target data."""

from __future__ import annotations

import asyncio
import json
from contextvars import copy_context

import pytest

from redposture_core.scan_trace import ScanTraceCollector, scan_span


class Clock:
    def __init__(self):
        self.value = 0.0

    def __call__(self):
        return self.value

    def advance(self, value):
        self.value += value


def test_original_safety_retry_and_transport_timings_are_distinct_and_exact():
    clock = Clock()
    trace = ScanTraceCollector(clock=clock)
    with trace.job("grafana") as number:
        with scan_span("detect_original"):
            with scan_span("transport_setup"):
                clock.advance(0.1)
            with scan_span("headers"):
                clock.advance(0.3)
            with scan_span("body"):
                clock.advance(0.2)
        with scan_span("detect_safety_retry"):
            clock.advance(7)
        with scan_span("inspector_parse"):
            clock.advance(0.05)
        with scan_span("cleanup"):
            clock.advance(0.01)
    result = trace.snapshot()
    module = result["modules"]["grafana"]
    assert number == 1 and result["jobs"] == 1 and result["events"] == 8
    assert module["detect_original"]["seconds"] == pytest.approx(0.6)
    assert module["detect_safety_retry"]["seconds"] == 7
    assert module["transport_setup"]["seconds"] == 0.1
    assert module["job"]["max_seconds"] == pytest.approx(7.66)
    assert all(value["worst_job"] == 1 for value in module.values())


def test_disabled_and_closed_contexts_do_not_record_anything():
    trace = ScanTraceCollector()
    with scan_span("body"):
        pass
    with trace.job("redis"):
        stale = copy_context()
    before = trace.snapshot()
    stale.run(lambda: _one_span("headers"))
    assert trace.snapshot() == before


def _one_span(phase):
    with scan_span(phase):
        pass


def test_recent_events_and_unknown_module_labels_stay_bounded():
    trace = ScanTraceCollector(max_events=3, max_modules=2)
    for index in range(1000):
        with trace.job(f"product{index}"):
            _one_span("body")
    result = trace.snapshot()
    assert result["events"] == 2000 and result["dropped_events"] == 1997
    assert len(result["recent_events"]) == 3
    assert [event["sequence"] for event in result["recent_events"]] == [1998, 1999, 2000]
    assert set(result["modules"]) == {"product0", "_other"}
    assert result["modules"]["_other"]["job"]["count"] == 999


def test_async_jobs_and_copied_worker_contexts_keep_modules_separate():
    trace = ScanTraceCollector()

    async def job(module):
        with trace.job(module):
            with scan_span("detect_original"):
                await asyncio.sleep(0)
                await asyncio.to_thread(_one_span, "transport_setup")

    async def run():
        await asyncio.gather(job("postgres"), job("kafka"))

    asyncio.run(run())
    result = trace.snapshot()
    assert result["jobs"] == 2
    for module in ("postgres", "kafka"):
        assert result["modules"][module]["transport_setup"]["count"] == 1
        assert result["modules"][module]["detect_original"]["count"] == 1
        job_ids = {event["job"] for event in result["recent_events"] if event["module"] == module}
        assert len(job_ids) == 1


@pytest.mark.parametrize("error,outcome", [(TimeoutError("secret"), "timeout"), (ValueError("secret"), "error")])
def test_errors_are_propagated_but_payloads_never_enter_trace(error, outcome):
    trace = ScanTraceCollector()
    with pytest.raises(type(error)) as raised:
        with trace.job("kafka"):
            with scan_span("headers"):
                raise error
    assert raised.value is error
    result = trace.snapshot()
    assert result["modules"]["kafka"]["headers"]["outcomes"] == {outcome: 1}
    assert "secret" not in json.dumps(result)


def test_cancellation_records_cleanup_without_swallowing_cancel():
    trace = ScanTraceCollector()
    with pytest.raises(asyncio.CancelledError):
        with trace.job("minio"):
            try:
                with scan_span("body"):
                    raise asyncio.CancelledError
            finally:
                _one_span("cleanup")
    module = trace.snapshot()["modules"]["minio"]
    assert module["body"]["outcomes"] == {"cancelled": 1}
    assert module["cleanup"]["outcomes"] == {"ok": 1}
    assert module["job"]["outcomes"] == {"cancelled": 1}


def test_snapshot_is_independent_and_zero_event_retention_keeps_totals():
    trace = ScanTraceCollector(max_events=0)
    with trace.job("qdrant"):
        _one_span("body")
    first = trace.snapshot()
    first["modules"]["qdrant"]["body"]["outcomes"]["ok"] = -1
    result = trace.snapshot()
    assert result["recent_events"] == [] and result["dropped_events"] == 2
    assert result["modules"]["qdrant"]["body"]["outcomes"] == {"ok": 1}


@pytest.mark.parametrize("module", ["https://user:pass@host/", "secret password", "X-Auth: bearer", "x" * 100])
def test_job_scope_accepts_only_internal_module_identifiers(module):
    trace = ScanTraceCollector()
    with pytest.raises(ValueError):
        with trace.job(module):
            pytest.fail("must reject before collecting metadata")
    assert trace.snapshot()["jobs"] == 0


def test_arbitrary_sensitive_phase_labels_are_rejected():
    trace = ScanTraceCollector()
    with pytest.raises(ValueError):
        with trace.job("redis"):
            with scan_span("Authorization: secret"):
                pytest.fail("invalid phase")
    assert "Authorization" not in json.dumps(trace.snapshot())


@pytest.mark.parametrize(
    "status,error,truncated,outcome",
    [(0, None, False, "error"), (401, None, False, "ok"), (200, "secret", False, "error"), (200, None, True, "error")],
)
def test_returned_http_failure_cannot_be_recorded_as_success(status, error, truncated, outcome):
    from types import SimpleNamespace

    trace = ScanTraceCollector()
    with trace.job("zabbix"):
        with scan_span("http_exchange") as span:
            assert span is not None
            span.observe_response(SimpleNamespace(status=status, error=error, truncated=truncated))
    assert trace.snapshot()["modules"]["zabbix"]["http_exchange"]["outcomes"] == {outcome: 1}
    assert "secret" not in json.dumps(trace.snapshot())
