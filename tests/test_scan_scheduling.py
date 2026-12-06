"""Fair, globally bounded scan scheduling without changing any detector."""

from __future__ import annotations

import asyncio
import json
import threading
import time

import pytest

from redposture_core import stage_scan as scan
from tests.test_scan import _successful_probe, args


def test_proxy_style_scan_rotates_modules_before_finishing_first_target_list(monkeypatch, tmp_path, capsys):
    targets = tmp_path / "targets"
    targets.write_text("".join(f"host{i}.invalid:16379\n" for i in range(12)))
    calls: list[tuple[str, str, int]] = []
    lock = threading.Lock()

    def probe(job, logger):
        with lock:
            calls.append((job[0], job[2], job[3]))
        time.sleep(0.002)
        return _successful_probe(job, logger)

    monkeypatch.setattr(scan, "_probe", probe)
    assert (
        scan.run_scan_stage(args("-t", str(targets), "--module", "redis,postgres", "-w", "2", "-f", "json"), None) == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] and report["checks"] == report["identified"] == 24
    assert len(calls) == len(set(calls)) == 24
    assert next(i for i, call in enumerate(calls) if call[0] == "postgres") < 4, calls


def test_mixed_scan_uses_one_global_worker_budget(monkeypatch, tmp_path, capsys):
    targets = tmp_path / "targets"
    targets.write_text("".join(f"host{i}.invalid:16379\n" for i in range(12)))
    lock = threading.Lock()
    busy, peak = 0, 0

    def probe(job, logger):
        nonlocal busy, peak
        with lock:
            busy += 1
            peak = max(peak, busy)
        try:
            time.sleep(0.002)
            return _successful_probe(job, logger)
        finally:
            with lock:
                busy -= 1

    monkeypatch.setattr(scan, "_probe", probe)
    assert (
        scan.run_scan_stage(
            args("-t", str(targets), "--module", "redis,postgres,grafana", "-w", "3", "-f", "json"), None
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["checks"] == 36
    assert 1 <= peak <= 3 and busy == 0


def test_slow_sync_module_cannot_prevent_native_module_from_starting(monkeypatch, tmp_path, capsys):
    targets = tmp_path / "targets"
    targets.write_text("".join(f"host{i}.invalid:16379\n" for i in range(32)))
    native_started = threading.Event()
    outcomes: list[bool] = []

    def probe(job, logger):
        outcomes.append(native_started.wait(0.2))
        return _successful_probe(job, logger)

    async def native(job, _logger):
        await asyncio.sleep(0)
        native_started.set()
        return {"status": "identified", "product": job[0]}

    monkeypatch.setattr(scan, "_native_detection_eligibility", lambda module, *_: (module == "redis", "test"))
    monkeypatch.setattr(scan, "_probe", probe)
    monkeypatch.setattr(scan, "_async_stage_probe", native)
    assert (
        scan.run_scan_stage(args("-t", str(targets), "--module", "postgres,redis", "-w", "2", "-f", "json"), None) == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert report["checks"] == report["identified"] == 64
    assert outcomes and all(outcomes), "sync module ran its whole target list before native detection could start"


def test_mixed_modules_never_burst_one_origin_or_block_other_origins(monkeypatch, tmp_path, capsys):
    targets = tmp_path / "targets"
    targets.write_text("".join(f"host{i}.invalid:16379\n" for i in range(4)))
    lock = threading.Lock()
    busy, peak = {}, {}
    global_busy, global_peak = 0, 0

    def probe(job, logger):
        nonlocal global_busy, global_peak
        key = job[2], job[3]
        with lock:
            busy[key] = busy.get(key, 0) + 1
            peak[key] = max(peak.get(key, 0), busy[key])
            global_busy += 1
            global_peak = max(global_peak, global_busy)
        try:
            time.sleep(0.005)
            return _successful_probe(job, logger)
        finally:
            with lock:
                busy[key] -= 1
                global_busy -= 1

    monkeypatch.setattr(scan, "_probe", probe)
    assert (
        scan.run_scan_stage(
            args("-t", str(targets), "--module", "redis,postgres,grafana,elastic", "-w", "8", "-f", "json"), None
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert report["checks"] == report["identified"] == 16
    assert all(value == 1 for value in peak.values()) and not any(busy.values())
    assert 2 <= global_peak <= 4, "one busy origin must not occupy workers parked on its waiters"


def test_cancel_signal_precedes_scheduler_close_and_late_probe(monkeypatch):
    from types import SimpleNamespace

    from redposture_core.targeting import ScanTargetSpec

    event = threading.Event()
    observed = []

    def source():
        try:
            yield 1
            yield 2
        finally:
            observed.append(event.is_set())

    stream = scan._cancel_before_close(source(), event)
    assert next(stream) == 1
    stream.close()
    assert event.is_set() and observed == [True]
    monkeypatch.setattr(scan, "_stage_probe", lambda *_: pytest.fail("cancelled job attempted network"))
    job = ("redis", SimpleNamespace(_scan_cancelled=event), "host.invalid", 6379, ScanTargetSpec("host.invalid"))
    assert scan._probe(job, None)["error"] == "cancelled"


def test_native_origin_waiters_do_not_consume_all_io_slots(monkeypatch, tmp_path, capsys):
    targets = tmp_path / "targets"
    targets.write_text("slow.invalid:16379\n" + "".join(f"fast{i}.invalid:16379\n" for i in range(3)))
    modules = ("redis", "postgres", "grafana", "elastic", "minio")
    release_slow = threading.Event()
    all_fast_started = threading.Event()
    lock = threading.Lock()
    fast_seen: set[tuple[str, str]] = set()
    slow_busy, slow_peak = 0, 0
    errors: list[BaseException] = []
    exit_codes: list[int] = []

    async def native(job, _logger):
        nonlocal slow_busy, slow_peak
        module, _ns, host, _port, _target = job
        if host == "slow.invalid":
            with lock:
                slow_busy += 1
                slow_peak = max(slow_peak, slow_busy)
            try:
                while not release_slow.is_set():
                    await asyncio.sleep(0.001)
            finally:
                with lock:
                    slow_busy -= 1
        else:
            with lock:
                fast_seen.add((module, host))
                if len(fast_seen) == len(modules) * 3:
                    all_fast_started.set()
        return {"status": "identified", "product": module}

    monkeypatch.setattr(scan, "_native_detection_eligibility", lambda *_: (True, "test"))
    monkeypatch.setattr("redposture_core.async_detection.automatic_detect_concurrency", lambda *a, **k: 4)
    monkeypatch.setattr(scan, "_async_stage_probe", native)
    namespace = args("-t", str(targets), "--module", ",".join(modules), "-w", "2", "-f", "json")

    def run():
        try:
            exit_codes.append(scan.run_scan_stage(namespace, None))
        except BaseException as error:
            errors.append(error)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        # With one hot owner plus three native gate waiters holding all four
        # network slots, later checks on independent fast origins cannot start.
        # Releasing the slots while awaiting origin admission must allow them.
        completed_before_slow_release = all_fast_started.wait(2)
    finally:
        release_slow.set()
        thread.join(timeout=5)
    assert not thread.is_alive(), "scan failed to drain after releasing the controlled slow origin"
    assert not errors, errors
    assert completed_before_slow_release, sorted(fast_seen)
    assert slow_peak == 1 and slow_busy == 0, "fix must not remove per-origin admission"
    assert exit_codes == [0]
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] is True
    assert report["checks"] == report["identified"] == len(modules) * 4
    assert len(report["results"]) == len(modules) * 4
