"""QA proxy cancellation must retain origin ownership until SDK I/O ends."""

from __future__ import annotations

import asyncio
import importlib.util
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.mark.parametrize("repeat_cancel", [False, True])
@pytest.mark.parametrize("sdk_error", [False, True])
def test_cancelled_sdk_does_not_admit_same_origin_until_thread_finishes(monkeypatch, repeat_cancel, sdk_error):
    spec = importlib.util.spec_from_file_location(
        "owned_sdk_loader", Path(__file__).with_name("scan_proxy_candidate_loader.py")
    )
    assert spec is not None and spec.loader is not None
    loader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(loader)
    first_started, release_first, second_started = threading.Event(), threading.Event(), threading.Event()
    namespaces = {name: SimpleNamespace(_proxy_config=object()) for name in ("redis", "postgres")}
    jobs = [(name, namespaces[name], "same.invalid", 1234, SimpleNamespace()) for name in namespaces]

    def sync(job, _logger):
        if job[0] == "redis":
            first_started.set()
            assert release_first.wait(2), "test watchdog, not a network timeout"
            if sdk_error:
                raise OSError("SDK completed with an operational error after cancellation")
        else:
            second_started.set()
        return {"module": job[0], "status": "identified"}

    class Scheduler:
        def __init__(self, **options):
            assert options["detect_workers"] == options["deep_workers"] == 2

        def iter_completed(self, values, detect, *args, **kwargs):
            async def scenario():
                first = asyncio.create_task(detect(jobs[0]))
                second = None
                try:
                    while not first_started.is_set():
                        await asyncio.sleep(0.001)
                    second = asyncio.create_task(detect(jobs[1]))
                    await asyncio.sleep(0.01)
                    first.cancel()
                    await asyncio.sleep(0.02)
                    if repeat_cancel:
                        first.cancel()
                        await asyncio.sleep(0.01)
                    assert not second_started.is_set(), "origin released while underlying SDK thread still owns I/O"
                    release_first.set()
                    with pytest.raises(asyncio.CancelledError):
                        await first
                    assert await second == {"module": "postgres", "status": "identified"}
                finally:
                    release_first.set()
                    await asyncio.gather(
                        *(task for task in (first, second) if task is not None), return_exceptions=True
                    )

            asyncio.run(scenario())
            yield from ()

    monkeypatch.setattr(loader, "AsyncDetectScheduler", Scheduler)
    monkeypatch.setattr(loader.stage_scan, "_probe", sync)
    monkeypatch.setattr(loader.stage_scan, "_mixed_jobs", lambda *args: iter(jobs))
    assert list(loader.scan_results(tuple(namespaces), namespaces, None, None, None, 2, None)) == []
    assert second_started.is_set() and loader.META["active"] == 0
    assert loader.META["origin_count_after_close"] == 0
