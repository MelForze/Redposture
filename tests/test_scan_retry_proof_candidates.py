"""Read-only retry candidate contracts; genuine timeout recovery stays intact.

No sockets or clocks are shortened here. These tests are submitted to the
coordinating agent for sequential execution with the remaining Scan checks.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.http_api import HttpResponse
from redposture_core.detect_diagnostics import HttpDetectionDiagnostics
from redposture_core.stage_runtime import AuditCommandRunner, ModuleAuditSpec
from redposture_core.targeting import ScanTargetSpec

HTTP_ONLY = ("grafana", "qdrant", "docker-registry", "harbor", "nexus")
NATIVE_RECOVERY = ("grafana", "qdrant", "docker-registry")


def _transcript(alternative: str) -> dict[str, Any]:
    diagnostics = HttpDetectionDiagnostics()
    diagnostics.observe(
        "http://memory.invalid/",
        HttpResponse(
            0,
            b"",
            {},
            error="-ERR unknown command 'GET timed out'",
            foreign_protocol="resp_unknown_command",
        ),
    )
    if alternative == "bound_foreign":
        response = HttpResponse(0, b"", {}, foreign_protocol="resp_unknown_command")
    elif alternative == "protocol_mismatch":
        response = HttpResponse(0, b"", {}, error="[SSL: WRONG_VERSION_NUMBER] wrong version number")
    elif alternative == "timeout":
        response = HttpResponse(0, b"", {}, error="connection timed out")
    elif alternative == "proxy_denied":
        response = HttpResponse(407, b"", {}, error="proxy authentication required")
    elif alternative == "access_denied":
        response = HttpResponse(401, b"", {})
    elif alternative == "rate_limited":
        response = HttpResponse(429, b"", {})
    elif alternative == "truncated":
        response = HttpResponse(200, b"incomplete", {}, error="response interrupted", truncated=True)
    else:
        raise AssertionError(alternative)
    diagnostics.observe("https://memory.invalid/", response)
    return diagnostics.payload()


def _record(module: str, *, diagnostics: dict[str, Any], confirmed: bool = False) -> AuditRecord:
    return AuditRecord(
        host="memory.invalid",
        port=9999,
        module=module,
        service=module,
        status="confirmed" if confirmed else "fail",
        auth_required=True if confirmed else None,
        extra={
            "error": None if confirmed else "-ERR unknown command 'GET timed out'",
            "detection_diagnostics": diagnostics,
        },
    )


@pytest.mark.parametrize("module", HTTP_ONLY)
def test_native_complete_foreign_echo_needs_neither_escalation_nor_sync_replay(module):
    """RED candidate: sync already has this proof, native currently ignores it."""
    calls = []
    states = []
    closed = []
    args = SimpleNamespace(timeout=0.5, retries=0)
    record = _record(module, diagnostics=_transcript("bound_foreign"))

    def factory(ctx):
        state = object()
        states.append(state)
        return state

    async def native(ctx, http):
        calls.append(ctx.args.timeout)
        return record

    def original(ctx):
        pytest.fail("completed foreign transcript must not replay via a sync reader")

    spec = ModuleAuditSpec(
        module=module,
        label=module.upper(),
        default_port=9999,
        detect=original,
        detect_async=native,
        async_detect_sync_hook=original,
        is_detected=lambda value: value.status == "confirmed",
        lifecycle_state_factory=factory,
        lifecycle_state_close=closed.append,
    )
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _: None)
    try:
        target = ScanTargetSpec("memory.invalid", explicit_port=9999, surface_hint="backend")
        outcome = asyncio.run(runner._run_async_detect_with_state("memory.invalid", 9999, target, None))
        assert outcome is not None, "proved terminal mismatch fell back to the full sync reader"
        assert outcome.record.status == "fail" and not runner._is_detected(outcome.record)
        assert calls == [0.5]
        assert args.timeout == 0.5 and args.retries == 0
    finally:
        runner._close_all_lifecycle_states()
    assert len(states) == len(closed) == 1 and states == closed


@pytest.mark.parametrize("module", NATIVE_RECOVERY)
@pytest.mark.parametrize("alternative", ["timeout", "protocol_mismatch"])
def test_plaintext_foreign_proof_does_not_remove_later_tls_recovery(module, alternative):
    """Counterexample to caching a plaintext negative for the physical port."""
    calls = []
    states = []
    closed = []
    args = SimpleNamespace(timeout=0.5, retries=0)
    diagnostic = _transcript(alternative)

    def factory(ctx):
        state = object()
        states.append(state)
        return state

    async def native(ctx, http):
        calls.append(ctx.args.timeout)
        return _record(module, diagnostics=diagnostic, confirmed=len(calls) == 3)

    def original(ctx):
        pytest.fail("a supported native retry must keep its original execution path")

    spec = ModuleAuditSpec(
        module=module,
        label=module.upper(),
        default_port=9999,
        detect=original,
        detect_async=native,
        async_detect_sync_hook=original,
        is_detected=lambda value: value.status == "confirmed",
        lifecycle_state_factory=factory,
        lifecycle_state_close=closed.append,
    )
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _: None)
    try:
        target = ScanTargetSpec("memory.invalid", explicit_port=9999, surface_hint="backend")
        outcome = asyncio.run(runner._run_async_detect_with_state("memory.invalid", 9999, target, None))
        assert outcome is not None and runner._is_detected(outcome.record)
        assert calls == [0.5, 0.5, 7.0]
        assert args.timeout == 0.5 and args.retries == 0
    finally:
        runner._close_all_lifecycle_states()
    assert len(states) == len(closed) == 3
    assert len({id(state) for state in states}) == 3 and set(states) == set(closed)


@pytest.mark.parametrize("module", ["rabbitmq", "postgres", "mongodb", "keeper"])
def test_http_transcript_cannot_remove_a_hybrid_native_recovery(module):
    calls = []
    args = SimpleNamespace(timeout=0.5, retries=0)

    async def native(ctx, http):
        calls.append(ctx.args.timeout)
        return _record(module, diagnostics=_transcript("protocol_mismatch"), confirmed=len(calls) == 3)

    def original(ctx):
        pytest.fail("supported native recovery must not switch to a synchronous helper")

    spec = ModuleAuditSpec(
        module=module,
        label=module.upper(),
        default_port=9999,
        detect=original,
        detect_async=native,
        async_detect_sync_hook=original,
        is_detected=lambda value: value.status == "confirmed",
    )
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _: None)
    try:
        target = ScanTargetSpec("memory.invalid", explicit_port=9999, surface_hint="backend")
        outcome = asyncio.run(runner._run_async_detect_with_state("memory.invalid", 9999, target, None))
        assert outcome is not None and runner._is_detected(outcome.record)
        assert calls == [0.5, 0.5, 7.0]
    finally:
        runner._close_all_lifecycle_states()


@pytest.mark.parametrize(
    "alternative", ["timeout", "protocol_mismatch", "proxy_denied", "access_denied", "rate_limited", "truncated"]
)
def test_a_mixed_transcript_never_establishes_a_complete_foreign_negative(alternative):
    assert _transcript(alternative)["foreign_protocol_only"] is False
