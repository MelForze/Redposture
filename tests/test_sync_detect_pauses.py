"""Sync HTTP retries release workers only after proving transport closure."""

from __future__ import annotations

import http.client
from threading import local
from types import SimpleNamespace

import pytest

from redposture_core import detection_io
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.scheduler import BoundedScheduler, run_paused_sync


@pytest.mark.parametrize(
    "method,safe,partial",
    [("GET", None, False), ("HEAD", None, False), ("POST", None, False), ("POST", True, False), ("GET", None, True)],
)
def test_http_retry_pause_preserves_payload_attempts_and_replay_policy(monkeypatch, method, safe, partial):
    calls = []
    slept = []
    pool = HttpSessionPool(timeout=0.5, retries=1)

    def once(method, url, **options):
        calls.append((method, url, options))
        if len(calls) == 1:
            return (
                HttpResponse(0, b"prefix" if partial else b"", {}, error="connection reset"),
                ConnectionResetError(),
                False,
            )
        return HttpResponse(200, b"whole", {"X-Result": "exact"}), None, False

    monkeypatch.setattr(pool, "_request_once", once)
    monkeypatch.setattr("redposture_core.clients.http_session.time.sleep", slept.append)
    steps = pool.request_steps(
        method,
        "http://qa.invalid/path?q=1",
        headers={"X-Custom": "kept"},
        body=b"payload",
        replay_safe=safe,
        preserve_partial_body=partial,
        pause_allowed=lambda: True,
    )
    should_retry = (method in {"GET", "HEAD"} or safe is True) and not partial
    try:
        if should_retry:
            assert next(steps) == 0.2
            assert pool.socket_free() and len(calls) == 1
        with pytest.raises(StopIteration) as done:
            next(steps)
        response = done.value.value
        assert response.body == (b"whole" if should_retry else b"prefix" if partial else b"")
        assert response.status == (200 if should_retry else 0)
        assert len(calls) == (2 if should_retry else 1)
        assert all(
            m == method
            and url == "http://qa.invalid/path?q=1"
            and opts["body"] == b"payload"
            and opts["headers"]["X-Custom"] == "kept"
            for m, url, opts in calls
        )
        assert slept == []
    finally:
        steps.close()
        pool.close()


@pytest.mark.parametrize("barrier", ["deadline", "live_socket", "retained", "opaque_permission"])
def test_unproven_or_deadline_bound_http_pause_stays_in_original_worker(monkeypatch, barrier):
    pool = HttpSessionPool(timeout=1, retries=1)
    calls = []
    sleeps = []
    connection = http.client.HTTPConnection("qa.invalid")
    if barrier == "live_socket":
        connection.sock = SimpleNamespace(close=lambda: None)
        pool._connections.add(connection)
    if barrier == "retained":
        pool._retained_claims[connection] = lambda: None

    def once(*args, **kwargs):
        calls.append(kwargs)
        return (
            (HttpResponse(0, b"", {}, error="connection reset"), ConnectionResetError(), False)
            if len(calls) == 1
            else (HttpResponse(200, b"ok", {}), None, False)
        )

    monkeypatch.setattr(pool, "_request_once", once)
    monkeypatch.setattr("redposture_core.clients.http_session.time.sleep", sleeps.append)
    steps = pool.request_steps(
        "GET",
        "http://qa.invalid/",
        pause_allowed=lambda: barrier != "opaque_permission",
        **({"timeout": 1} if barrier == "deadline" else {}),
    )
    try:
        with pytest.raises(StopIteration) as done:
            next(steps)
        assert done.value.value.status == 200 and len(calls) == 2
        assert sleeps == [0.2]
    finally:
        pool._retained_claims.clear()
        pool.close()


@pytest.mark.parametrize("mode", ["success", "error", "cancel", "opaque"])
def test_sync_interpreter_restores_thread_locals_and_closes_on_every_exit(monkeypatch, mode):
    binding = local()
    binding.value = "outside"
    closed = []
    slept = []
    pool = HttpSessionPool(timeout=1)
    monkeypatch.setattr(pool, "_request_once", lambda *a, **k: (HttpResponse(200, b"ok", {}), None, False))
    monkeypatch.setattr(detection_io.time, "sleep", slept.append)

    def activate():
        binding.value = "inside"

    def child():
        try:
            assert binding.value == "inside"
            yield detection_io.HttpRead(pool, "GET", "http://qa.invalid/", {})
            if mode == "opaque":
                yield detection_io.DetectCall(lambda: None, (), {})
            yield detection_io.DetectDelay(0.2)
            assert binding.value == "inside"
            if mode == "error":
                raise ValueError("exact failure")
            return 42
        finally:
            assert binding.value == "inside"
            closed.append("child")

    def original():
        pytest.fail("registered helper must not be replayed")

    def root():
        try:
            return (yield detection_io.DetectCall(original, (), {}))
        finally:
            assert binding.value == "inside"
            closed.append("root")

    steps = detection_io.run_paused(root(), {original: child}, activate=activate, thread_locals=(binding,))
    try:
        if mode == "opaque":
            assert run_paused_sync(steps) == 42
            assert slept == [0.2]
        else:
            assert next(steps) == 0.2
            assert binding.value == "outside"
            if mode == "error":
                with pytest.raises(ValueError, match="exact failure"):
                    next(steps)
            elif mode == "success":
                with pytest.raises(StopIteration) as done:
                    next(steps)
                assert done.value.value == 42
            else:
                steps.close()
        assert binding.value == "outside" and closed == ["child", "root"]
    finally:
        steps.close()
        pool.close()


def test_socket_free_http_backoff_allows_next_job_with_one_worker(monkeypatch):
    events = []
    closed = []

    def work(job):
        pool = HttpSessionPool(timeout=1, retries=1)
        attempts = 0

        def once(*args, **kwargs):
            nonlocal attempts
            attempts += 1
            events.append((job, attempts))
            if attempts == 1:
                return HttpResponse(0, b"", {}, error="connection reset"), ConnectionResetError(), False
            return HttpResponse(200, str(job).encode(), {}), None, False

        monkeypatch.setattr(pool, "_request_once", once)
        try:
            response = yield from pool.request_steps("GET", "http://qa.invalid/", pause_allowed=lambda: True)
            return job, response.body
        finally:
            pool.close()
            closed.append(job)

    results = list(BoundedScheduler(max_workers=1, max_inflight=4).iter_paused(range(4), work))
    assert sorted(results) == [(i, (i, str(i).encode())) for i in range(4)]
    assert events[:4] == [(i, 1) for i in range(4)]
    assert sorted(closed) == list(range(4))


def test_scan_paused_dispatch_keeps_unknown_or_overridden_paths_original(monkeypatch):
    from redposture_core import stage_scan

    expected = {"status": "not_detected"}
    calls = []

    def finish(*args):
        calls.append(args)
        return expected

    monkeypatch.setattr(stage_scan, "_finish_native_probe", finish)
    job = ("grafana", SimpleNamespace(), "qa.invalid", 80, SimpleNamespace())
    assert run_paused_sync(stage_scan._finish_probe_steps(job, None, None)) is expected
    assert len(calls) == 1


def test_real_mixed_dispatch_releases_origin_without_replaying_prefix(monkeypatch, capsys):
    import json
    import threading

    from redposture_core import stage_scan
    from redposture_core.audit_models import AuditRecord
    from redposture_core.stage_runtime import ModuleAuditSpec
    from tests.test_scan import args

    events = []
    pools = []
    busy = peak = 0
    lock = threading.Lock()

    def spec(module, ns):
        def state_factory(ctx):
            pool = HttpSessionPool(timeout=1)
            pools.append(pool)

            def once(*a, **k):
                nonlocal busy, peak
                with lock:
                    busy += 1
                    peak = max(peak, busy)
                    events.append((module, "io"))
                    busy -= 1
                return HttpResponse(200, b"ok", {}), None, False

            monkeypatch.setattr(pool, "_request_once", once)
            return pool

        def root(ctx):
            yield detection_io.HttpRead(ctx.lifecycle_state, "GET", "http://qa.invalid/", {})
            yield detection_io.DetectDelay(0.05)
            events.append((module, "resumed"))
            yield detection_io.HttpRead(ctx.lifecycle_state, "GET", "http://qa.invalid/again", {})
            return {"host": ctx.host, "port": ctx.port, "status": "confirmed", "auth_required": False}

        def detect(ctx):
            return AuditRecord.from_mapping(detection_io.run_sync(root(ctx)), module=module, service=module)

        actions = SimpleNamespace(root=root, _ASYNC_DETECT_STEPS={root: root})
        return detection_io.with_async_io_detection(
            ModuleAuditSpec(
                module=module,
                label=module.upper(),
                default_port=80,
                detect=detect,
                lifecycle_state_factory=state_factory,
                lifecycle_state_close=lambda state: state.close(),
                is_detected=lambda record: record.status == "confirmed",
            ),
            actions=actions,
            root_name="root",
            options=None,
            api_prefixes=(),
        )

    monkeypatch.setattr(stage_scan, "_stage_spec", spec)
    value = args("-t", "qa.invalid:80", "--modules", "qdrant,grafana", "-w", "1", "-f", "json")
    assert stage_scan.run_scan_stage(value, None) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] and report["checks"] == report["identified"] == 2, report
    assert events[:2] == [("qdrant", "io"), ("grafana", "io")]
    assert events.count(("qdrant", "io")) == events.count(("grafana", "io")) == 2
    assert peak == 1 and busy == 0 and len(pools) == 2 and all(pool._closed for pool in pools)


def test_scan_cancellation_closes_a_parked_http_lifecycle_without_next_request(monkeypatch):
    from redposture_core import stage_scan
    from redposture_core.stage_runtime import ModuleAuditSpec
    from redposture_core.targeting import ScanTargetSpec
    from tests.test_scan import args

    pool = HttpSessionPool(timeout=1, retries=1)
    calls = []

    def once(*a, **k):
        calls.append("request")
        return HttpResponse(0, b"", {}, error="connection reset"), ConnectionResetError(), False

    monkeypatch.setattr(pool, "_request_once", once)

    def original(ctx):
        pytest.fail("original probe must not be replayed after pause")

    def paused(ctx):
        yield from pool.request_steps("GET", "http://qa.invalid/", pause_allowed=lambda: True)
        pytest.fail("cancelled continuation sent a second request")

    spec = ModuleAuditSpec(
        module="qdrant",
        label="QDRANT",
        default_port=80,
        detect=original,
        async_detect_sync_hook=original,
        detect_paused=paused,
        lifecycle_state_factory=lambda ctx: pool,
        lifecycle_state_close=lambda state: state.close(),
    )
    monkeypatch.setattr(stage_scan, "_stage_spec", lambda *a: spec)
    steps = stage_scan._finish_probe_steps(
        ("qdrant", args(), "qa.invalid", 80, ScanTargetSpec("qa.invalid")), None, None
    )
    assert next(steps) == 0.2
    assert not pool._closed and pool.socket_free() and calls == ["request"]
    steps.close()
    assert pool._closed and calls == ["request"]


def test_custom_pool_subclass_does_not_claim_knowledge_of_its_extra_transports(monkeypatch):
    sleeps = []

    class CustomPool(HttpSessionPool):
        # An extension may own extra sockets the base pool cannot inspect.
        pass

    pool = CustomPool(timeout=1, retries=1)
    calls = []

    def once(*a, **k):
        calls.append("request")
        return (
            (HttpResponse(0, b"", {}, error="connection reset"), ConnectionResetError(), False)
            if len(calls) == 1
            else (HttpResponse(200, b"ok", {}), None, False)
        )

    monkeypatch.setattr(pool, "_request_once", once)
    monkeypatch.setattr(detection_io.time, "sleep", sleeps.append)

    def steps():
        response = yield detection_io.HttpRead(pool, "GET", "http://qa.invalid/", {})
        return response.status

    try:
        paused = detection_io.run_paused(steps(), {})
        with pytest.raises(StopIteration) as done:
            next(paused)
        assert done.value.value == 200 and calls == ["request", "request"] and sleeps == [0.2]
    finally:
        pool.close()


@pytest.mark.parametrize("workers", [1, 2, 4])
@pytest.mark.parametrize("transport", ["direct", "proxy", "interposer", "disabled"])
def test_unknown_global_proxy_capacity_keeps_original_multiworker_pacing(monkeypatch, workers, transport):
    from redposture_core import stage_scan

    monkeypatch.delenv("DYLD_INSERT_LIBRARIES", raising=False)
    monkeypatch.delenv("LD_PRELOAD", raising=False)
    ns = SimpleNamespace(
        _proxy_config=object() if transport == "proxy" else None, _disable_async_detection=transport == "disabled"
    )
    if transport == "interposer":
        monkeypatch.setenv("LD_PRELOAD", "qa-interposer")
    assert stage_scan._sync_http_pauses_allowed(ns, workers) is (workers == 1 or transport == "direct")


def test_disabled_pause_path_uses_original_probe_without_extra_setup(monkeypatch):
    from redposture_core import stage_scan

    expected = {"status": "unverified", "error": "proxy capacity"}
    calls = []

    def finish(*args):
        calls.append("original")
        return expected

    monkeypatch.setattr(stage_scan, "_stage_spec", lambda *a: pytest.fail("must retain original dispatcher"))
    monkeypatch.setattr(stage_scan, "_finish_native_probe", finish)
    job = ("qdrant", SimpleNamespace(), "qa.invalid", 80, SimpleNamespace())
    assert run_paused_sync(stage_scan._finish_probe_steps(job, None, None, enabled=False)) is expected
    assert calls == ["original"]
