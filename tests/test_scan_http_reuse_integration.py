"""Root scheduler wiring for native reuse, sync barriers and cancellation."""

from __future__ import annotations

import asyncio
from concurrent.futures import CancelledError
from types import SimpleNamespace

import pytest

from redposture_core import async_detection, scan_http_reuse
from redposture_core import stage_scan as scan
from redposture_core.clients.scan_http_sessions import SessionReuseUnavailable
from redposture_core.scan_http_reuse import ScanHttpReuse
from redposture_core.targeting import ScanTargetSpec
from tests.test_scan_api_native import Native, response_for


def ns(**extra):
    values = dict(
        timeout=1, retries=0, _proxy_config=None, _scan_target_count=40, _scan_continuations=scan._ScanContinuations()
    )
    values.update(extra)
    return SimpleNamespace(**values)


def install_client(monkeypatch, events):
    clients = []

    class Client(Native):
        def __init__(self, **options):
            super().__init__(response_for("netbox", "http://service.test:8080"))
            self.ssl_context = options.get("ssl_context")
            clients.append(self)

        async def close(self):
            events.append("client-close")
            await super().close()

    monkeypatch.setattr(scan_http_reuse, "NativeApiHttp", Client)
    return clients


def test_worker_barrier_closes_idle_transport_before_sync_io_and_cleanup_on_original_loop(monkeypatch):
    async def run():
        events = []
        clients = install_client(monkeypatch, events)
        command = ns()
        reuse = ScanHttpReuse(args=command, workers=2, idle_fd_allowance=2)
        lease = await reuse.acquire(("http://service.test:8080",), command, None)
        await lease.release()
        assert clients[0].closed == 0

        def work():
            reuse.invalidate_from_worker(("service.test", 8080))
            assert clients[0].closed == 1
            events.append("sync-io")

        await asyncio.wait_for(asyncio.to_thread(work), 2)
        assert events == ["client-close", "sync-io"]
        assert reuse.loop is asyncio.get_running_loop()
        assert reuse.manager.stats()["idle"] == 0
        await reuse.close()
        assert not reuse._barriers

    asyncio.run(run())


def test_cleanup_cancels_worker_barrier_instead_of_stranding_or_starting_sync_io(monkeypatch):
    async def run():
        events = []
        clients = install_client(monkeypatch, events)
        command = ns()
        reuse = ScanHttpReuse(args=command, workers=1, idle_fd_allowance=1)
        lease = await reuse.acquire(("http://service.test:8080",), command, None)
        await lease.release()
        entered = asyncio.Event()
        never = asyncio.Event()

        async def blocked_invalidate(_endpoint):
            entered.set()
            await never.wait()

        monkeypatch.setattr(reuse, "invalidate", blocked_invalidate)

        def work():
            try:
                reuse.invalidate_from_worker(("service.test", 8080))
            except CancelledError:
                events.append("worker-cancelled")
                return
            pytest.fail("sync I/O must not start after cancelled invalidation")

        worker = asyncio.create_task(asyncio.to_thread(work))
        await asyncio.wait_for(entered.wait(), 1)
        await reuse.close()
        await asyncio.wait_for(worker, 2)
        assert clients[0].closed == 1 and "worker-cancelled" in events
        assert not reuse._barriers

    asyncio.run(run())


def test_closed_lazy_manager_cannot_create_new_transport(monkeypatch):
    async def run():
        clients = install_client(monkeypatch, [])
        command = ns()
        reuse = ScanHttpReuse(args=command, workers=1, idle_fd_allowance=1)
        await reuse.close()
        with pytest.raises(SessionReuseUnavailable):
            await reuse.acquire(("http://service.test:8080",), command, None)
        assert not clients

    asyncio.run(run())


def test_mixed_scan_uses_worker_invalidation_before_sync_fallback_and_loop_cleanup(monkeypatch):
    events = []
    clients = install_client(monkeypatch, events)
    target = ScanTargetSpec("service.test", scheme="http", explicit_port=8080)
    names = {name: ns() for name in ("netbox", "zabbix")}
    jobs = [(name, names[name], "service.test", 8080, target) for name in names]
    monkeypatch.setattr(scan, "_native_detection_eligibility", lambda module, *_: (module == "netbox", "fixture"))
    monkeypatch.setattr(scan, "_mixed_jobs", lambda *_: iter(jobs))
    monkeypatch.setattr(async_detection, "automatic_detect_concurrency", lambda *_a, **_k: 8)
    monkeypatch.setattr(async_detection, "fd_detect_budget", lambda *_: 100)

    def finish(job, value, _logger):
        if value is None:
            assert clients[0].closed == 1
            events.append("sync-fallback-io")
            return {"status": "not_detected", "module": job[0]}
        return value

    monkeypatch.setattr(scan, "_finish_native_probe", finish)

    class SequentialModel:
        def __class_getitem__(cls, _):
            return cls

        def __init__(self, **_):
            pass

        def iter_completed(self, items, detect, finish, **options):
            def finish_worker(job, value):
                steps = options["finish_steps"](job, value)
                while True:
                    try:
                        wait = next(steps)
                    except StopIteration as result:
                        return result.value
                    wait.result()

            async def run():
                result = []
                try:
                    for job in items:
                        value = await detect(job)
                        row = (
                            finish(job, value)
                            if options["inline_finish"](job, value)
                            else await asyncio.to_thread(finish_worker, job, value)
                        )
                        result.append((job, row))
                    return result
                finally:
                    await options["detect_cleanup"]()
                    events.append("loop-cleanup")

            yield from asyncio.run(run())

    monkeypatch.setattr(async_detection, "AsyncDetectScheduler", SequentialModel)
    console = SimpleNamespace(debug=lambda _: None)
    rows = list(scan._scan_results(tuple(names), names, None, None, None, 2, console))
    assert [row["status"] for _, row in rows] == ["identified", "not_detected"]
    assert events.index("client-close") < events.index("sync-fallback-io") < events.index("loop-cleanup")
    reuse = names["netbox"]._scan_http_reuse
    assert reuse._closed and not reuse._barriers and reuse.manager._closed


@pytest.mark.parametrize("fail", [False, True])
def test_scheduler_cleanup_is_called_once_after_detect_tasks_exit_on_their_loop(fail):
    observed = []

    async def detect(value):
        observed.append(("detect", asyncio.get_running_loop()))
        if fail:
            raise ValueError("fixture failure")
        return value

    async def cleanup():
        observed.append(("cleanup", asyncio.get_running_loop()))

    scheduler = async_detection.AsyncDetectScheduler(detect_workers=2, deep_workers=1)
    if fail:
        with pytest.raises(ValueError, match="fixture failure"):
            list(scheduler.iter_completed([1], detect, lambda _job, value: value, detect_cleanup=cleanup))
    else:
        assert list(scheduler.iter_completed([1], detect, lambda _job, value: value, detect_cleanup=cleanup)) == [
            (1, 1)
        ]
    assert [phase for phase, _ in observed] == ["detect", "cleanup"]
    assert observed[0][1] is observed[1][1]


@pytest.mark.parametrize("budget,selected,idle", [(None, 40, 2), (8, 8, 0), (40, 40, 0), (41, 40, 2), (0, 0, 0)])
def test_idle_reuse_uses_only_spare_startup_fds_without_lowering_detect_limit(monkeypatch, budget, selected, idle):
    names = {name: ns() for name in ("netbox", "zabbix")}
    monkeypatch.setattr(scan, "_native_detection_eligibility", lambda *_: (True, "fixture"))
    monkeypatch.setattr(scan, "_mixed_jobs", lambda *_: iter(()))
    monkeypatch.setattr(async_detection, "fd_detect_budget", lambda *_a, **_kw: budget)
    observed = []

    class EmptyScheduler:
        def __class_getitem__(cls, _):
            return cls

        def __init__(self, *, detect_workers, **_):
            observed.append(detect_workers)

        def iter_completed(self, *_a, **options):
            if options["detect_cleanup"] is not None:
                asyncio.run(options["detect_cleanup"]())
            yield from ()

    monkeypatch.setattr(async_detection, "AsyncDetectScheduler", EmptyScheduler)
    assert (
        list(scan._scan_results(tuple(names), names, None, None, None, 2, SimpleNamespace(debug=lambda _: None))) == []
    )
    assert observed == [selected or 2]
    for value in names.values():
        reuse = getattr(value, "_scan_http_reuse", None)
        assert (reuse.idle_fd_allowance if reuse is not None else 0) == idle
