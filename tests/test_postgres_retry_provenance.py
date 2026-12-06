"""PostgreSQL detection retains typed failures before rendering diagnostics."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from redposture_core import detect_failures
from redposture_core.audit_models import AuditRecord
from redposture_core.clients.async_http_detect import AsyncHttpFallback
from redposture_core.modules.postgres import actions, async_detect, stage


@pytest.fixture
def postgres_capture(monkeypatch):
    # Isolate producer coverage from the runtime's module opt-in configuration.
    monkeypatch.setattr(detect_failures, "_MODULES", detect_failures._MODULES | {"postgres"})
    monkeypatch.setattr(stage.time, "sleep", lambda _: None)
    monkeypatch.setattr(actions, "_retry_delay", lambda _: 0)
    return detect_failures.detect_failure_scope


def context(*, retained=False, retries=0):
    return SimpleNamespace(
        host="127.0.0.1",
        port=16432,
        args=SimpleNamespace(timeout=0.5, retries=retries, database="app", sslmode="disable"),
        lifecycle_state=stage._PostgresLifecycleState(),
        credential_runs=(),
        reuse_http=retained,
    )


def detect_failures_with(monkeypatch, path, failures, *, retries=0):
    """Use the production detect loops with deterministic connection failures."""
    calls = []
    errors = iter(failures)

    @contextmanager
    def sync_probe(host, port, timeout, **kwargs):
        calls.append((host, port, timeout, kwargs["database"], kwargs["username"], kwargs["password"]))
        raise next(errors)
        yield  # pragma: no cover - contextmanager protocol

    async def native_probe(host, port, timeout, config, database, *cache):
        calls.append((host, port, timeout, database, "postgres", None))
        raise next(errors)

    ctx = context(retained=path == "retained", retries=retries)
    if path == "sync":
        monkeypatch.setattr(stage, "session_scope", sync_probe)
        record = stage._postgres_detect(ctx)
    else:
        monkeypatch.setattr(async_detect, "_probe_retained" if path == "retained" else "_probe", native_probe)
        record = asyncio.run(async_detect.detect(ctx, None))
    assert ctx.lifecycle_state.detect_record is record
    assert calls == [("127.0.0.1", 16432, 0.5, "app", "postgres", None)] * (retries + 1)
    assert ctx.args.timeout == 0.5 and ctx.args.retries == retries
    return record


@pytest.mark.parametrize("path", ["sync", "native", "retained"])
def test_earlier_timeout_survives_a_different_final_retry_failure(monkeypatch, postgres_capture, path):
    with postgres_capture("postgres") as capture:
        record = detect_failures_with(
            monkeypatch,
            path,
            [TimeoutError("localized deadline"), ConnectionResetError("last connection reset")],
            retries=1,
        )
        record = capture.attach(record)
    proof = record.extra["detect_retry_evidence"]
    assert record.extra["error"] == "last connection reset"
    assert record.extra["is_postgres"] is False
    assert proof["timeout_seen"] is True
    assert proof["counts"] == {"timeout": 1, "connection_failure": 1}
    assert proof["operations"] == {"postgres_startup": 2}
    assert detect_failures.structured_timeout_seen(record) is True


@pytest.mark.parametrize("path", ["sync", "native", "retained"])
def test_reset_diagnostic_words_cannot_invent_a_timeout(monkeypatch, postgres_capture, path):
    with postgres_capture("postgres") as capture:
        record = detect_failures_with(monkeypatch, path, [ConnectionResetError("peer echoed timed out")])
        record = capture.attach(record)
    proof = record.extra["detect_retry_evidence"]
    assert proof["timeout_seen"] is False and proof["observation_complete"] is True
    assert proof["counts"] == {"connection_failure": 1}
    assert detect_failures.structured_timeout_seen(record) is False


@pytest.mark.parametrize("path", ["sync", "native", "retained"])
def test_startup_wrapping_preserves_timeout_cause_and_auth_evidence(monkeypatch, postgres_capture, path):
    error = actions._PgAuditError(
        "startup unavailable",
        detected=True,
        auth_required=None,
        error_kind="transport_error",
        failure_phase="startup",
        server_version="16.4",
        startup_username="postgres",
        startup_database="app",
    )
    error.__cause__ = TimeoutError("localized deadline")
    with postgres_capture("postgres") as capture:
        record = detect_failures_with(monkeypatch, path, [error])
        record = capture.attach(record)
    assert record.extra["detect_retry_evidence"]["timeout_seen"] is True
    assert record.status == "unknown_auth" and record.extra["is_postgres"] is True
    assert record.extra["server_version"] == "16.4"
    assert record.extra["password_sent"] is False and record.extra["credential_verified"] is None
    assert record.extra["startup_username"] == "postgres" and record.extra["startup_database"] == "app"


@pytest.mark.parametrize("path", ["sync", "native", "retained"])
@pytest.mark.parametrize("error_type", [ValueError, actions._PgAuditError])
def test_opaque_internal_or_protocol_failures_keep_conservative_fallback(
    monkeypatch, postgres_capture, path, error_type
):
    with postgres_capture("postgres") as capture:
        record = detect_failures_with(monkeypatch, path, [error_type("unverified timed out diagnostic")])
        record = capture.attach(record)
    proof = record.extra["detect_retry_evidence"]
    assert proof["timeout_seen"] is False and proof["observation_complete"] is False
    assert proof["counts"] == {"opaque": 1}
    assert detect_failures.structured_timeout_seen(record) is None


def test_replaced_host_stage_does_not_claim_observed_transport(monkeypatch, postgres_capture):
    custom = AuditRecord(
        host="127.0.0.1", port=16432, module="postgres", service="postgres", status="fail", extra={"error": "timed out"}
    )
    monkeypatch.setattr(stage, "_postgres_host_stage_is_replaced", lambda: True)
    monkeypatch.setattr(stage, "_postgres_run_host_stage", lambda *args, **kwargs: custom)
    with postgres_capture("postgres") as capture:
        assert stage._postgres_detect(context()) is custom
        record = capture.attach(custom)
    assert "detect_retry_evidence" not in record.extra
    assert detect_failures.structured_timeout_seen(record) is None


def test_native_compatibility_fallback_does_not_become_a_transport_failure(monkeypatch, postgres_capture):
    monkeypatch.setattr(stage, "_postgres_host_stage_is_replaced", lambda: True)
    with postgres_capture("postgres") as capture, pytest.raises(AsyncHttpFallback):
        asyncio.run(async_detect.detect(context(), None))
    assert not capture.counts
