"""QA-only actual CLI Scan wiring; no production guard is changed on disk.

Run with the same Scan arguments, e.g. python proxy_scan_loader.py scan ...
Set SCAN_PROXY_CANDIDATE_META to a JSON path for admission/fallback counters.
Only small known HTTP backend paths use the candidate. All other jobs use the
original sync probe under the SAME global detect-worker budget C. Unsupported
native semantics after I/O are reported, never hidden with full-probe replay.
"""

from __future__ import annotations

import asyncio
import atexit
import copy
import json
import os
import runpy
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
from contextvars import ContextVar, copy_context
from dataclasses import replace
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SOURCE = Path(os.environ.get("SCAN_CANDIDATE_SOURCE", str(ROOT))).resolve()
sys.path.insert(0, str(SOURCE))

from redposture_core import detection_io, stage_scan  # noqa: E402 - selected snapshot must own imports
from redposture_core.async_detection import AsyncDetectScheduler  # noqa: E402
from redposture_core.clients import http_handoff  # noqa: E402
from redposture_core.clients.async_http_detect import AsyncHttpFallback  # noqa: E402
from redposture_core.clients.scan_proxy_async_candidate import (  # noqa: E402
    CandidateProxyHttp,
    proxy_candidate_supported,
)
from redposture_core.detect_backoff import current_detect_lease, current_detect_origin  # noqa: E402
from redposture_core.scan_admission import AsyncOriginAdmission, OriginGate  # noqa: E402
from redposture_core.scan_trace import scan_span  # noqa: E402
from redposture_core.stage_runtime import AuditCommandRunner, _record_noise_text  # noqa: E402

MODULES = frozenset({"qdrant", "grafana", "docker-registry", "harbor", "nexus"})
ORIGINAL_RESULTS = stage_scan._scan_results
ORIGINAL_READ_HTTP = detection_io.read_http
PROXY: ContextVar[Any] = ContextVar("qa_proxy", default=None)
CAPTURE: ContextVar[Any] = ContextVar("qa_proxy_clients", default=None)
META: dict[str, Any] = {
    "qa_only": True,
    "native_modules": sorted(MODULES),
    "probes": Counter(),
    "unsupported_after_io": 0,
    "pre_io_fallbacks": 0,
    "active": 0,
    "peak": 0,
    "configured_workers": None,
    "source": str(SOURCE),
}


def client_factory(*, budget, **options):
    client = CandidateProxyHttp(proxy=PROXY.get(), **options)
    clients = CAPTURE.get()
    if clients is not None:
        clients.append(client)
    return client


async def read_http(step, http, *, preserve_truncated=False):
    if not isinstance(http, CandidateProxyHttp):
        return await ORIGINAL_READ_HTTP(step, http, preserve_truncated=preserve_truncated)
    if step.pool.proxy != http.proxy:
        raise AsyncHttpFallback("QA proxy candidate pool/route mismatch")
    # Only the existing interpreter's proxy guard is bypassed. The physical
    # transport is still CandidateProxyHttp, bound to this exact explicit route.
    # TLS settings/headers/timeout/retries come from the original pool unchanged.
    shadow = copy.copy(step.pool)
    shadow.proxy = None
    return await ORIGINAL_READ_HTTP(replace(step, pool=shadow), http, preserve_truncated=preserve_truncated)


async def owned_sdk_call(executor, function, *args):
    # Cancelling an asyncio wrapper cannot stop an already running SDK thread.
    # Retain this probe's origin and global admission until its actual I/O ends.
    future = asyncio.get_running_loop().run_in_executor(executor, function, *args)
    cancelled = False
    while True:
        try:
            value = await asyncio.shield(future)
        except asyncio.CancelledError:
            if future.cancelled():
                raise
            cancelled = True
        except BaseException:
            if cancelled:
                raise asyncio.CancelledError from None
            raise
        else:
            if cancelled:
                raise asyncio.CancelledError
            return value


def safety_retry(runner, record, configured):
    if runner._is_detected(record) or configured >= 7:
        return False
    diagnostics = record.extra.get("detection_diagnostics")
    complete_foreign = (
        runner.spec.module in MODULES
        and isinstance(diagnostics, dict)
        and diagnostics.get("foreign_protocol_only") is True
        and bool(diagnostics.get("attempts"))
        and diagnostics.get("all_unavailable") is False
    )
    noise = "" if complete_foreign else _record_noise_text(record)
    return "timed out" in noise or "connection timeout" in noise


async def candidate_probe(job, logger):
    module, ns, host, port, target = job
    runner = AuditCommandRunner(
        args=ns, spec=stage_scan._stage_spec(module, ns), logger=logger, emit_line=lambda _: None
    )
    if getattr(ns, "_scan_cancelled", None) is not None:
        runner._audit_cancelled = ns._scan_cancelled
    clients = []
    proxy_token, capture_token = PROXY.set(ns._proxy_config), CAPTURE.set(clients)
    collector = getattr(ns, "_scan_trace", None)
    try:
        if runner.spec.detect_async is None or runner.spec.detect is not runner.spec.async_detect_sync_hook:
            return None
        with collector.job(module) if collector is not None else nullcontext() as number:
            with scan_span("detect_original"):
                outcome = await runner._run_async_detect_attempt(
                    host, port, target, None, ns, sync_timeout_fallback=False
                )
            if outcome is None:
                if any(c.network_attempts or c.stats()["requests"] for c in clients):
                    META["unsupported_after_io"] += 1
                    return {
                        "module": module,
                        "host": host,
                        "port": port,
                        "target": target.normalized_key or target.raw or host,
                        "status": "unverified",
                        "product": None,
                        "version": None,
                        "auth_required": None,
                        "error": "QA unsupported after I/O; no replay",
                    }
                return None
            if safety_retry(runner, outcome.record, float(getattr(ns, "timeout", 3))):
                runner._close_lifecycle_state(outcome.lifecycle_state)
                retry_args = copy.copy(ns)
                retry_args.timeout = 7.0
                with scan_span("detect_safety_retry"):
                    outcome = await runner._run_async_detect_attempt(
                        host, port, target, None, retry_args, sync_timeout_fallback=False
                    )
                if outcome is None:
                    META["unsupported_after_io"] += 1
                    return {
                        "module": module,
                        "host": host,
                        "port": port,
                        "target": target.normalized_key or target.raw or host,
                        "status": "unverified",
                        "product": None,
                        "version": None,
                        "auth_required": None,
                        "error": "QA unsupported safety suffix; no replay",
                    }
            row = {"module": module, "host": host, "port": port, "target": target.normalized_key or target.raw or host}
            row.update(stage_scan._stage_probe_result(module, host, port, target, runner, outcome))
            if collector is not None:
                row["debug_probe_trace"] = [number]
            return stage_scan._normalize_probe_row(row)
    finally:
        PROXY.reset(proxy_token)
        CAPTURE.reset(capture_token)
        runner._close_all_lifecycle_states()


def scan_results(modules, namespaces, plan, database, logger, workers, console):
    if os.environ.get("SCAN_AUDIT_HANDOFF_CANDIDATE") == "1":
        for ns in namespaces.values():
            ns._scan_audit_handoff_candidate = True
    if len(modules) < 2 or not any(getattr(ns, "_proxy_config", None) for ns in namespaces.values()):
        return ORIGINAL_RESULTS(modules, namespaces, plan, database, logger, workers, console)
    META["configured_workers"] = workers
    gate = OriginGate()
    jobs = stage_scan._mixed_jobs(modules, namespaces, plan, database, {m: workers for m in modules})
    executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="qa-proxy-sdk")

    async def detect(job):
        admission = AsyncOriginAdmission(gate, (job[2], job[3]))
        await admission.acquire()
        # Preserve current proxy pacing: with multiple workers a whole probe
        # retains the old worker-sized budget, including backoff. At workers=1
        # production already permits proven socket-free retry handoffs.
        retain_whole_probe = workers > 1
        lease_token = current_detect_lease.set(None) if retain_whole_probe else None
        origin_token = current_detect_origin.set(None if retain_whole_probe else admission)
        META["active"] += 1
        META["peak"] = max(META["peak"], META["active"])
        META["probes"][job[0]] += 1
        try:
            ns = job[1]
            proxy = getattr(ns, "_proxy_config", None)
            if job[0] in MODULES and proxy is not None and proxy_candidate_supported(proxy):
                try:
                    row = await candidate_probe(job, logger)
                except AsyncHttpFallback:
                    row = None  # Constructor/preflight declines before I/O.
                if row is not None:
                    return row
                META["pre_io_fallbacks"] += 1
            context = copy_context()
            return await owned_sdk_call(executor, context.run, stage_scan._probe, job, logger)
        finally:
            META["active"] -= 1
            current_detect_origin.reset(origin_token)
            if lease_token is not None:
                current_detect_lease.reset(lease_token)
            admission.release()

    scheduler = AsyncDetectScheduler(detect_workers=workers, deep_workers=workers, max_inflight=workers * 4)

    def completed():
        original_read = detection_io.read_http
        original_factory = http_handoff.RetainedDetectionHttp
        detection_io.read_http = read_http
        vars(http_handoff)["RetainedDetectionHttp"] = client_factory
        try:
            values: Any = scheduler.iter_completed(
                jobs, detect, lambda job, row: row, inline_finish=lambda *a: True, children=stage_scan._followup_jobs
            )
            with closing(values):
                yield from values
        finally:
            gate.close()
            close = getattr(jobs, "close", None)
            if close is not None:
                close()
            try:
                executor.shutdown(wait=True, cancel_futures=True)
            finally:
                detection_io.read_http = original_read
                vars(http_handoff)["RetainedDetectionHttp"] = original_factory
            META["origin_count_after_close"] = gate.origin_count

    return completed()


@atexit.register
def save_meta():
    path = os.environ.get("SCAN_PROXY_CANDIDATE_META")
    if path:
        Path(path).write_text(json.dumps(META, indent=2))


if __name__ == "__main__":
    stage_scan._scan_results = scan_results
    sys.argv[0] = str(SOURCE / "redposture.py")
    runpy.run_path(str(SOURCE / "redposture.py"), run_name="__main__")
