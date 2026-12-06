"""Retry decisions use typed transport facts when fully observed."""

from __future__ import annotations

import http.client
import ssl
from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.stage_runtime import AuditCommandRunner, ModuleAuditSpec


@pytest.mark.parametrize("module", ["docker", "zookeeper", "keeper"])
@pytest.mark.parametrize("case", ["hidden_timeout", "false_timeout_words", "mixed_timeout_then_foreign", "opaque"])
def test_retry_uses_typed_facts_without_losing_real_or_opaque_recovery(module, case):
    from redposture_core.clients.foreign_protocol import TargetTlsForeignResponse
    from redposture_core.detect_failures import note_detection_failure

    calls = []

    def detect(ctx):
        calls.append(ctx.args.timeout)
        if case in {"hidden_timeout", "mixed_timeout_then_foreign"}:
            note_detection_failure(TimeoutError("localized deadline"), operation="plaintext")
        if case == "false_timeout_words":
            note_detection_failure(ConnectionResetError("peer echoed timed out"), operation="plaintext")
        if case == "opaque":
            note_detection_failure(RuntimeError("unknown custom transport"), operation="plaintext")
        if case == "mixed_timeout_then_foreign":
            prefix = b"\x16\x03\x01\x01"
            note_detection_failure(
                TargetTlsForeignResponse(
                    b"-ERR unknown command '" + prefix + b"', with args beginning with: \r\n", prefix
                ),
                operation="tls",
            )
        error = "timed out" if case in {"false_timeout_words", "opaque"} else "protocol unavailable"
        return AuditRecord(
            host=ctx.host, port=ctx.port, module=module, service=module, status="fail", extra={"error": error}
        )

    runner = AuditCommandRunner(
        args=SimpleNamespace(timeout=0.5),
        spec=ModuleAuditSpec(module=module, label=module.upper(), default_port=1234, detect=detect),
        logger=None,
        emit_line=lambda _: None,
    )
    try:
        result = runner._run_detect_with_state("qa.invalid", 1234, None, None)
        assert calls == ([0.5] if case == "false_timeout_words" else [0.5, 7.0])
        proof = result.record.extra["detect_retry_evidence"]
        assert proof["timeout_seen"] is (case in {"hidden_timeout", "mixed_timeout_then_foreign"})
        assert proof["observation_complete"] is (case != "opaque")
    finally:
        runner._close_all_lifecycle_states()


def test_known_timeout_remains_operational_even_if_last_error_has_other_text():
    from redposture_core.detect_failures import detect_failure_scope, note_detection_failure
    from redposture_core.stage_runtime import is_pre_detect_operational_failure

    with detect_failure_scope("docker") as capture:
        note_detection_failure(TimeoutError("localized deadline"), operation="plaintext")
        result = capture.attach(
            AuditRecord(
                host="qa.invalid",
                port=1234,
                module="docker",
                service="docker",
                status="fail",
                extra={"error": "foreign protocol response"},
            )
        )
    assert is_pre_detect_operational_failure(result)


@pytest.mark.parametrize("module", ["zookeeper", "keeper"])
@pytest.mark.parametrize("timeout", [False, True])
def test_native_retry_uses_the_same_typed_policy_and_original_attempt_budgets(module, timeout):
    import asyncio

    from redposture_core.detect_failures import note_detection_failure

    calls = []

    async def detect(ctx, http):
        calls.append(ctx.args.timeout)
        note_detection_failure(
            TimeoutError("localized deadline") if timeout else ConnectionResetError("timed out"), operation="plaintext"
        )
        return AuditRecord(
            host=ctx.host,
            port=ctx.port,
            module=module,
            service=module,
            status="fail",
            extra={"error": "protocol unavailable" if timeout else "timed out"},
        )

    spec = ModuleAuditSpec(
        module=module,
        label=module.upper(),
        default_port=1234,
        detect=lambda _: AuditRecord(host="qa.invalid", port=1234, module=module, service=module, status="fail"),
        detect_async=detect,
    )
    runner = AuditCommandRunner(
        args=SimpleNamespace(timeout=0.5, retries=0), spec=spec, logger=None, emit_line=lambda _: None
    )
    try:
        result = asyncio.run(runner._run_async_detect_with_state("127.0.0.1", 1234, None, None))
        assert result is not None
        assert calls == ([0.5, 0.5, 7.0] if timeout else [0.5])
    finally:
        runner._close_all_lifecycle_states()


def test_scopes_are_task_local_nested_and_restored_on_cancellation():
    import asyncio

    from redposture_core.clients.scan_tls import scan_tls_enabled, scan_tls_scope
    from redposture_core.detect_failures import detect_failure_scope, note_detection_failure

    async def run():
        ready = asyncio.Event()

        async def first():
            with (
                scan_tls_scope(SimpleNamespace(_scan_target_count=32), "zookeeper"),
                detect_failure_scope("zookeeper"),
            ):
                assert scan_tls_enabled()
                note_detection_failure(TimeoutError("deadline"), operation="plaintext")
                ready.set()
                await asyncio.Future()

        task = asyncio.create_task(first())
        await ready.wait()
        assert not scan_tls_enabled()
        with detect_failure_scope("docker") as captured:
            note_detection_failure(ConnectionResetError("reset"), operation="plaintext")
            assert captured.counts == {"connection_failure": 1}
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not scan_tls_enabled()
        with detect_failure_scope("keeper") as captured:
            assert not captured.counts

    asyncio.run(run())


@pytest.mark.parametrize(
    "error",
    [
        ConnectionResetError("closed"),
        http.client.RemoteDisconnected("closed"),
        ssl.SSLCertVerificationError("certificate"),
    ],
)
def test_other_typed_transport_failures_are_not_mistaken_for_service_absence(error):
    from redposture_core.detect_failures import detect_failure_scope, note_detection_failure
    from redposture_core.stage_runtime import is_pre_detect_operational_failure

    with detect_failure_scope("docker") as capture:
        note_detection_failure(error, operation="plaintext")
        record = capture.attach(
            AuditRecord(
                host="qa.invalid",
                port=1234,
                module="docker",
                service="docker",
                status="fail",
                extra={"error": "foreign protocol response"},
            )
        )
    assert is_pre_detect_operational_failure(record)


def test_exact_foreign_proof_outranks_the_ssl_error_it_explains():
    import ssl

    from redposture_core.clients.foreign_protocol import TargetTlsForeignResponse
    from redposture_core.detect_failures import detect_failure_scope, note_detection_failure

    prefix = b"\x16\x03\x01\x01"
    proof = TargetTlsForeignResponse(b"-ERR unknown command '" + prefix + b"', with args beginning with: \r\n", prefix)
    proof.__cause__ = ssl.SSLError("WRONG_VERSION_NUMBER")
    with detect_failure_scope("docker") as capture:
        note_detection_failure(proof, operation="tls")
    assert capture.counts == {"foreign_protocol": 1}


@pytest.mark.parametrize("status", [408, 504, 403])
def test_http_status_recovery_keeps_gateway_timeouts_and_legacy_opaque_semantics(status):
    from redposture_core.clients.docker_engine import DockerEngineHTTPError
    from redposture_core.detect_failures import note_detection_failure

    calls = []

    def detect(ctx):
        calls.append(ctx.args.timeout)
        note_detection_failure(
            DockerEngineHTTPError(status, "localized response"), operation="plaintext", http_response=True
        )
        return AuditRecord(
            host=ctx.host,
            port=ctx.port,
            module="docker",
            service="docker",
            status="fail",
            extra={"error": "protocol unavailable" if status in {408, 504} else "timed out"},
        )

    runner = AuditCommandRunner(
        args=SimpleNamespace(timeout=0.5),
        spec=ModuleAuditSpec(module="docker", label="DOCKER", default_port=1234, detect=detect),
        logger=None,
        emit_line=lambda _: None,
    )
    try:
        result = runner._run_detect_with_state("qa.invalid", 1234, None, None)
        assert calls == [0.5, 7.0]
        if status == 403:
            assert result.record.extra["detect_retry_evidence"]["observation_complete"] is False
    finally:
        runner._close_all_lifecycle_states()
