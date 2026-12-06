"""Scan wiring: one FD allowance, admitted invalidation and job-boundary close."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core import stage_scan as scan
from redposture_core.audit_models import AuditRecord
from redposture_core.scheduler import run_paused_sync
from redposture_core.stage_runtime import ModuleAuditSpec
from redposture_core.targeting import ScanTargetSpec


def _capture_scan(
    monkeypatch,
    *,
    budget,
    workers=4,
    native=True,
    scenario=None,
    close_failure=None,
    audit_native=False,
    candidate=True,
):
    from redposture_core import async_detection, scan_admission, scan_http_reuse
    from redposture_core.clients import scan_audit_handoff

    state: dict[str, Any] = {"events": [], "owners": {}, "scheduler": None, "gate": None}
    events = state["events"]
    modules = ("grafana", "zabbix", "postgres")
    namespaces = {
        module: SimpleNamespace(
            _scan_target_count=100, _proxy_config=None, timeout=1, retries=0, _scan_audit_handoff_candidate=candidate
        )
        for module in modules
    }

    class Gate(scan_admission.OriginGate):
        def __init__(self):
            super().__init__()
            state["gate"] = self

        def close(self):
            events.append("gate.close")
            super().close()

    class NativeOwner:
        def __init__(self, **options):
            self.options = options
            state["owners"]["native"] = self

        async def close(self):
            events.append("native.close")
            if close_failure == "native":
                raise RuntimeError("native close failure")

        def invalidate_from_worker(self, endpoint):
            assert state["gate"].origin_count == 1
            events.append(("native.invalidate", endpoint))

    class AuditOwner:
        def __init__(self, **options):
            self.options = options
            state["owners"]["audit"] = self

        def invalidate(self, endpoint):
            assert state["gate"].origin_count == 1
            events.append(("audit.invalidate", endpoint))

        def close(self):
            events.append("audit.close")
            if close_failure == "audit":
                raise RuntimeError("audit close failure")

    class Jobs:
        def __iter__(self):
            return iter(())

        def close(self):
            events.append("jobs.close")

    class Scheduler:
        @classmethod
        def __class_getitem__(cls, _parameters):
            return cls

        def __init__(self, **options):
            state["scheduler"] = options

        def iter_completed(self, jobs, detect, finish, **options):
            try:
                if scenario is not None:
                    yield from scenario(state, namespaces, detect, finish, options)
            finally:
                cleanup = options.get("detect_cleanup")
                if cleanup is not None:
                    asyncio.run(cleanup())

    monkeypatch.setattr(scan_admission, "OriginGate", Gate)
    monkeypatch.setattr(async_detection, "AsyncDetectScheduler", Scheduler)
    monkeypatch.setattr(async_detection, "automatic_detect_concurrency", lambda *a, **k: 10)
    monkeypatch.setattr(async_detection, "fd_detect_budget", lambda *a, **k: budget)
    monkeypatch.setattr(scan_http_reuse, "ScanHttpReuse", NativeOwner)
    monkeypatch.setattr(scan_audit_handoff, "ScanAuditHandoff", AuditOwner)
    monkeypatch.setattr(
        scan,
        "_native_detection_eligibility",
        lambda module, *a: (native and (module == "zabbix" or audit_native and module == "grafana"), "test"),
    )
    monkeypatch.setattr(scan, "_mixed_jobs", lambda *a: Jobs())
    stream = scan._scan_results(modules, namespaces, None, None, None, workers, SimpleNamespace(debug=lambda _: None))
    return stream, state, namespaces


@pytest.mark.parametrize(
    "workers,budget,native",
    [
        (4, 10, True),
        (4, 11, True),
        (4, 100, True),
        (4, None, True),
        (1, 100, True),
        (4, 0, False),
        (4, 1, False),
        (4, None, False),
    ],
)
def test_native_and_audit_caches_share_only_spare_startup_fd_allowance(monkeypatch, workers, budget, native):
    stream, state, _ = _capture_scan(monkeypatch, budget=budget, workers=workers, native=native)
    assert list(stream) == []
    selected_limit = 10 if native else 0
    allowance = workers if budget is None else min(workers, max(0, 2 * (budget - selected_limit)))
    allocations = {name: owner.options["idle_fd_allowance"] for name, owner in state["owners"].items()}
    assert sum(allocations.values()) == allowance
    assert all(value > 0 for value in allocations.values())
    assert state["scheduler"] == {"detect_workers": selected_limit or workers, "deep_workers": workers}
    if native and allowance:
        assert allocations.get("audit", 0) == allowance // 2
        assert allocations["native"] == allowance - allowance // 2
    elif allowance:
        assert allocations == {"audit": allowance}
    assert state["gate"].closed and state["events"][-1] == "jobs.close"


def test_native_audit_paths_do_not_steal_unused_idle_allowance_from_native_api(monkeypatch):
    stream, state, _ = _capture_scan(monkeypatch, budget=100, audit_native=True)
    assert list(stream) == []
    assert set(state["owners"]) == {"native"}
    assert state["owners"]["native"].options["idle_fd_allowance"] == 4
    assert state["scheduler"]["detect_workers"] == 10


def test_standard_scan_keeps_cross_product_handoff_disabled(monkeypatch):
    stream, state, _ = _capture_scan(monkeypatch, budget=100, candidate=False)
    assert list(stream) == []
    assert set(state["owners"]) == {"native"}
    assert state["owners"]["native"].options["idle_fd_allowance"] == 4


def test_sdk_and_native_jobs_invalidate_the_other_http_owner_under_origin_gate(monkeypatch):
    endpoint = ("127.0.0.1", 8443)
    target = ScanTargetSpec(endpoint[0], explicit_port=endpoint[1])

    async def api(job, logger):
        state = current["state"]
        assert state["events"][-1] == ("audit.invalidate", endpoint)
        assert state["gate"].origin_count == 1
        state["events"].append("native.api")
        return {"status": "identified", "product": "zabbix", "auth_required": True}

    def sdk(job, logger):
        state = current["state"]
        assert state["gate"].origin_count == 1
        assert state["events"][-1] == ("audit.invalidate", endpoint)
        state["events"].append("sdk.probe")
        return {
            "module": "postgres",
            "host": endpoint[0],
            "port": endpoint[1],
            "status": "identified",
            "product": "postgres",
        }

    def scenario(state, namespaces, detect, finish, options):
        current["state"] = state
        native_job = ("zabbix", namespaces["zabbix"], *endpoint, target)
        row = asyncio.run(detect(native_job))
        assert row["status"] == "identified" and state["gate"].origin_count == 0
        sdk_job = ("postgres", namespaces["postgres"], *endpoint, target)
        sdk_row = run_paused_sync(options["finish_steps"](sdk_job, None))
        assert sdk_row["status"] == "identified" and state["gate"].origin_count == 0
        assert ("native.invalidate", endpoint) in state["events"]
        yield native_job, row
        yield sdk_job, sdk_row

    current: dict[str, Any] = {}
    monkeypatch.setattr(scan, "_async_stage_probe", api)
    monkeypatch.setattr(scan, "_probe", sdk)
    stream, state, _ = _capture_scan(monkeypatch, budget=100, scenario=scenario)
    assert len(list(stream)) == 2
    assert "native.close" in state["events"] and "audit.close" in state["events"]
    assert state["gate"].closed and state["events"][-1] == "jobs.close"


def test_inline_completed_native_row_does_not_invalidate_later_jobs_idle_audit_socket():
    def forbidden(endpoint):
        pytest.fail("a completed inline row has no origin lease and performs no I/O")

    target = ScanTargetSpec("127.0.0.1", explicit_port=443)
    ns = SimpleNamespace(_scan_audit_handoff=SimpleNamespace(invalidate=forbidden))
    row = scan._finish_native_probe(
        ("zabbix", ns, "127.0.0.1", 443, target), {"status": "identified", "product": "zabbix"}, None
    )
    assert row["status"] == "identified" and row["product"] == "zabbix"


def test_native_continuation_invalidates_audit_idle_socket_before_remaining_io(monkeypatch):
    from redposture_core.scan_admission import OriginGate

    events = []
    gate = OriginGate()
    endpoint = ("127.0.0.1", 8443)

    class Continuation:
        pass

    continuation = Continuation()

    def invalidate(actual):
        assert actual == endpoint and gate.origin_count == 1
        events.append("audit.invalidate")

    def api_read(module, ns, host, port, target, *, continuation):
        assert gate.origin_count == 1 and events == ["audit.invalidate"]
        events.append("api.remaining-read")
        return {"status": "identified", "product": "zabbix"}

    ns = SimpleNamespace(_scan_audit_handoff=SimpleNamespace(invalidate=invalidate))
    target = ScanTargetSpec(endpoint[0], explicit_port=endpoint[1])
    monkeypatch.setattr(scan, "ApiSyncContinuation", Continuation)
    monkeypatch.setattr(scan, "_api_probe", api_read)
    lease = gate.acquire(endpoint)
    try:
        lease.future.result()
        row = scan._finish_native_probe(("zabbix", ns, *endpoint, target), continuation, None)
        assert row["status"] == "identified" and events == ["audit.invalidate", "api.remaining-read"]
    finally:
        lease.close()
        gate.close()


@pytest.mark.parametrize("cancelled", [False, True])
def test_scope_publishes_before_lifecycle_close_and_aborts_on_cancel(monkeypatch, cancelled):
    from tests.test_scan import args

    events = []

    @contextmanager
    def scope(endpoint, *, mount):
        assert endpoint == ("127.0.0.1", 80) and mount == "/mounted"
        events.append("scope.enter")
        try:
            yield
        except BaseException:
            events.append("scope.abort")
            raise
        else:
            events.append("scope.publish")

    def original(ctx):
        pytest.fail("cooperative detect must not replay the original")

    def paused(ctx):
        events.append("detect.begin")
        yield 0.001
        events.append("detect.done")
        return AuditRecord(host=ctx.host, port=ctx.port, module="grafana", service="grafana", status="confirmed")

    spec = ModuleAuditSpec(
        module="grafana",
        label="GRAFANA",
        default_port=80,
        detect=original,
        async_detect_sync_hook=original,
        detect_paused=paused,
        lifecycle_state_factory=lambda ctx: object(),
        lifecycle_state_close=lambda state: events.append("lifecycle.close"),
        is_detected=lambda record: record.status == "confirmed",
    )
    monkeypatch.setattr(scan, "_stage_spec", lambda *a: spec)
    ns = args("--modules", "grafana")
    ns._scan_audit_handoff = SimpleNamespace(scope=scope)
    target = ScanTargetSpec("127.0.0.1", path="/mounted")
    steps = scan._finish_probe_steps(("grafana", ns, "127.0.0.1", 80, target), None, None)
    if cancelled:
        assert next(steps) == 0.001
        steps.close()
        assert events[:2] == ["scope.enter", "detect.begin"]
        # The nested runtime may close its state before outer scope aborts.
        # Both cleanups must occur exactly once and cancellation cannot publish.
        assert sorted(events[2:]) == ["lifecycle.close", "scope.abort"]
    else:
        assert run_paused_sync(steps)["status"] == "identified"
        assert events == ["scope.enter", "detect.begin", "detect.done", "scope.publish", "lifecycle.close"]


@pytest.mark.parametrize("failure", ["native", "audit"])
def test_cache_close_failure_still_closes_other_owner_gate_and_source(monkeypatch, failure):
    stream, state, _ = _capture_scan(monkeypatch, budget=100, close_failure=failure)
    with pytest.raises(RuntimeError, match=failure + " close failure"):
        list(stream)
    assert "native.close" in state["events"] and "audit.close" in state["events"]
    assert state["gate"].closed and state["events"][-1] == "jobs.close"
