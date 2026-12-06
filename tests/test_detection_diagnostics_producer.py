"""Real registered detector steps must produce their own bounded proof.

No AuditRecord diagnostic fields are injected. The transport boundary alone
returns scripted HTTP responses; all production module decision steps execute.
Runtime execution is coordinated by the root agent.
"""

from __future__ import annotations

import asyncio
import importlib
from dataclasses import replace
from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.clients.async_http_detect import AsyncDetectionHttp
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.detection_io import DetectCall, HttpRead, run_sync, with_async_io_detection
from redposture_core.scheduler import run_paused_sync
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun, ModuleAuditSpec
from redposture_core.targeting import ScanTargetSpec


def test_class_level_native_transport_override_cannot_claim_original_provenance(monkeypatch):
    from redposture_core.detection_io import _known_native_http

    client = AsyncDetectionHttp(timeout=0.5, retries=0, max_bytes=1024)
    assert _known_native_http(client)

    async def overridden_request(*args, **kwargs):
        raise AssertionError("opaque transport must not be used by this proof")

    monkeypatch.setattr(AsyncDetectionHttp, "request", overridden_request)
    assert not _known_native_http(client)


MODULES = ("grafana", "qdrant", "docker-registry", "harbor", "nexus")
MODES = ("sync", "paused", "native")


def _foreign():
    return HttpResponse(
        0, b"", {}, error="-ERR unknown command 'GET timed out'", foreign_protocol="resp_unknown_command"
    )


async def _no_delay(*args, **kwargs):
    pass


def _script_transport(monkeypatch, calls, *, timeout_first=False):
    def once(pool, method, url, **options):
        calls.append(url)
        if timeout_first and len(calls) == 1:
            return HttpResponse(0, b"", {}, error="connection timed out"), TimeoutError("timed out"), False, False
        return _foreign(), ValueError("foreign protocol"), False, False

    async def native_once(self, url, timeout, headers, **options):
        calls.append(url)
        if timeout_first and len(calls) == 1:
            raise TimeoutError("timed out")
        return _foreign()

    monkeypatch.setattr(HttpSessionPool, "_request_attempt", once)
    monkeypatch.setattr(AsyncDetectionHttp, "_once", native_once)
    monkeypatch.setattr("redposture_core.clients.http_session.time.sleep", lambda _: None)
    monkeypatch.setattr("redposture_core.clients.async_http_detect.detect_backoff", _no_delay)


def _execute(spec, ctx, mode):
    if mode == "sync":
        return spec.detect(ctx)
    if mode == "paused":
        return run_paused_sync(spec.detect_paused(ctx))

    async def invoke():
        http = AsyncDetectionHttp(timeout=0.5, retries=0, max_bytes=256 * 1024)
        try:
            return await spec.detect_async(ctx, http)
        finally:
            await http.close()

    return asyncio.run(invoke())


@pytest.mark.parametrize("module", MODULES)
@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("internal_retry", [False, True])
def test_real_module_adapter_produces_complete_or_explicitly_incomplete_http_evidence(
    monkeypatch, module, mode, internal_retry
):
    calls = []
    _script_transport(monkeypatch, calls, timeout_first=internal_retry)
    args = parse_args([module, "-t", "127.0.0.1:9999", "--timeout", "0.5", "--retries", "0"])
    stage = importlib.import_module(f"redposture_core.modules.{module.replace('-', '_')}.stage")
    spec = getattr(stage, f"build_{module.replace('-', '_')}_spec")(args)
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _: None)
    target = ScanTargetSpec("127.0.0.1", explicit_port=9999, surface_hint="backend")
    base = runner._ctx(
        "127.0.0.1",
        9999,
        target,
        AuditCredentialRun(source="anonymous"),
        phase="detect",
        run_deep_checks=False,
        debug_emit=None,
    )
    state = spec.lifecycle_state_factory(base)
    runner._register_lifecycle_state(state)
    state.http.default_retries = 1 if internal_retry else 0
    ctx = replace(base, lifecycle_state=state)
    try:
        record = _execute(spec, ctx, mode)
        assert not runner._is_detected(record)
        assert calls
        evidence = record.extra.get("detection_diagnostics")
        assert isinstance(evidence, dict), "actual registered detector result had no producer evidence"
        assert evidence["observation_kind"] == "registered_http_reads"
        assert evidence["observation_complete"] is (not internal_retry)
        assert evidence["foreign_protocol_only"] is (not internal_retry)
        if internal_retry:
            assert "possible_internal_retries" in evidence["opaque_reasons"]
            assert len(calls) > evidence["attempts"], "fixture did not exercise a hidden physical retry"
        else:
            assert evidence["attempts"] == len(calls)
            assert evidence["opaque_reasons"] == []
    finally:
        runner._close_all_lifecycle_states()


@pytest.mark.parametrize("mode", ["sync", "paused"])
def test_opaque_helper_cannot_turn_partial_registered_evidence_into_terminal_proof(monkeypatch, mode):
    calls = []
    _script_transport(monkeypatch, calls)
    pool = HttpSessionPool(timeout=0.5)

    def unknown():
        return pool.request("GET", "http://127.0.0.1:9999/hidden")

    def steps(ctx):
        yield HttpRead(pool, "GET", "http://127.0.0.1:9999/known", {})
        yield DetectCall(unknown, (), {})
        return {"host": ctx.host, "port": ctx.port, "status": "fail", "error": "timed out"}

    def original(ctx):
        return AuditRecord.from_mapping(run_sync(steps(ctx)), module="qdrant", service="qdrant")

    spec = with_async_io_detection(
        ModuleAuditSpec(module="qdrant", label="QDRANT", default_port=9999, detect=original),
        SimpleNamespace(root=steps, _ASYNC_DETECT_STEPS={steps: steps}),
        root_name="root",
        options=None,
        api_prefixes=(),
    )
    ctx = SimpleNamespace(host="127.0.0.1", port=9999, target=None, lifecycle_state=pool)
    try:
        record = _execute(spec, ctx, mode)
        evidence = record.extra["detection_diagnostics"]
        assert evidence["observation_complete"] is False and evidence["foreign_protocol_only"] is False
        assert "opaque_helper" in evidence["opaque_reasons"]
        assert evidence["attempts"] == 1 and len(calls) == 2
    finally:
        pool.close()


@pytest.mark.parametrize("module", ["elastic", "kubeapi", "minio"])
@pytest.mark.parametrize("mode", MODES)
def test_hybrid_adapter_does_not_attach_backend_only_terminal_proof(monkeypatch, module, mode):
    calls = []
    _script_transport(monkeypatch, calls)
    pool = HttpSessionPool(timeout=0.5)

    def steps(ctx):
        yield HttpRead(pool, "GET", "http://127.0.0.1:9999/backend", {})
        return {"host": ctx.host, "port": ctx.port, "status": "fail", "error": "timed out"}

    def original(ctx):
        return AuditRecord.from_mapping(run_sync(steps(ctx)), module=module, service=module)

    spec = with_async_io_detection(
        ModuleAuditSpec(module=module, label=module.upper(), default_port=9999, detect=original),
        SimpleNamespace(root=steps, _ASYNC_DETECT_STEPS={steps: steps}),
        root_name="root",
        options=None,
        api_prefixes=(),
    )
    ctx = SimpleNamespace(host="127.0.0.1", port=9999, target=None, lifecycle_state=pool)
    try:
        record = _execute(spec, ctx, mode)
        assert "detection_diagnostics" not in record.extra
        assert len(calls) == 1
    finally:
        pool.close()
