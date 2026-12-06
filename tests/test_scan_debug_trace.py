"""Debug-only probe identifiers connect bounded aggregate timings to rows."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from redposture_core import stage_scan as scan
from redposture_core.scan_trace import ScanTraceCollector, scan_span
from redposture_core.targeting import ScanTargetSpec


def test_debug_trace_links_native_fallback_and_sync_probe_without_target_maps(monkeypatch):
    collector = ScanTraceCollector()
    ns = SimpleNamespace(_scan_trace=collector)
    target = ScanTargetSpec("127.0.0.1", explicit_port=80)
    job = ("netbox", ns, target.host, 80, target)

    async def native(*_):
        with scan_span("detect_original"):
            return None

    monkeypatch.setattr(scan, "_async_stage_probe_inner", native)
    monkeypatch.setattr(scan, "_probe_inner", lambda *_: {"status": "unverified", "error": "opaque"})
    value = asyncio.run(scan._async_stage_probe(job, None))
    assert isinstance(value, scan._TraceFallback)
    row = scan._finish_native_probe(job, value, None)
    assert row["debug_probe_trace"] == [1, 2]
    data = collector.snapshot()
    assert data["jobs"] == 2
    assert {event["job"] for event in data["recent_events"]} == {1, 2}
    assert "127.0.0.1" not in repr(data)


def test_trace_is_absent_and_native_fallback_unchanged_without_debug(monkeypatch):
    job = ("netbox", SimpleNamespace(), "127.0.0.1", 80, ScanTargetSpec("127.0.0.1"))

    async def native(*_):
        return None

    monkeypatch.setattr(scan, "_async_stage_probe_inner", native)
    monkeypatch.setattr(scan, "_probe_inner", lambda *_: {"status": "not_detected"})
    assert asyncio.run(scan._async_stage_probe(job, None)) is None
    assert scan._finish_native_probe(job, None, None) == {"status": "not_detected"}
