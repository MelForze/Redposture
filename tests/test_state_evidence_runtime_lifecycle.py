"""Real module specs: fallback, cancellation and target isolation contracts.

Only transport unavailability/cancellation is injected. Positive and foreign
responses are served over loopback to the unchanged production detectors.
These are protocol emulations, not real-product authorization certifications.
"""

from __future__ import annotations

import asyncio
import importlib
import json
from dataclasses import replace

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.clients.async_http_detect import AsyncHttpFallback
from redposture_core.module_registry import AUDIT_MODULE_NAMES
from redposture_core.stage_runtime import AuditCommandRunner
from redposture_core.targeting import ScanTargetSpec
from scripts.detection_accuracy import state_evidence
from tests.test_network_fingerprint_matrix import _product_server


def make_runner(module, port):
    extra = {
        "clickhouse": ["--protocol", "native"],
        "grpc": ["--plaintext"],
        "oracle": ["--service", "FREEPDB1", "--protocol", "tcp"],
    }.get(module, [])
    args = parse_args(
        [
            module,
            "-t",
            f"http://127.0.0.1:{port}",
            "--port",
            str(port),
            "--timeout",
            "0.5",
            "--retries",
            "0",
            "--no-color",
            *extra,
        ]
    )
    package = module.replace("-", "_")
    stage = importlib.import_module(f"redposture_core.modules.{package}.stage")
    spec = getattr(stage, f"build_{package}_spec")(args)
    return AuditCommandRunner(args=args, spec=spec, emit_line=lambda _: None)


def target(port):
    return ScanTargetSpec(host="127.0.0.1", explicit_port=port, scheme="http", surface_hint="backend")


def decision(runner, outcome):
    record = outcome.record.to_dict()
    return {"detected": runner._is_detected(outcome.record), "states": state_evidence(record)}


@pytest.mark.parametrize("module", AUDIT_MODULE_NAMES)
@pytest.mark.parametrize("positive", [True, False])
def test_unsupported_native_fallback_keeps_real_sync_decisions(module, positive, record_property):
    product = module if positive else ("grafana" if module != "grafana" else "postgres")
    with _product_server(product) as (port, _requests):
        runner = make_runner(module, port)
        calls = []
        states = []
        events = []
        original_detect = runner._detect
        original_close = runner._close_lifecycle_state

        async def unsupported(ctx, _http):
            calls.append("native-unsupported")
            states.append(ctx.lifecycle_state)
            raise AsyncHttpFallback("controlled unsupported native policy before network I/O")

        def sync(ctx):
            calls.append("sync")
            assert ctx.lifecycle_state is None or all(ctx.lifecycle_state is not state for state in states)
            return original_detect(ctx)

        closed = []

        def close(state):
            closed.append(state)
            original_close(state)

        try:
            runner._detect = sync
            expected = decision(runner, runner._run_detect_with_state("127.0.0.1", port, target(port), None))
            assert expected["detected"] is positive
            baseline_sync_calls = calls.count("sync")
            assert baseline_sync_calls >= 1
            calls.clear()
            runner._close_all_lifecycle_states()
            runner.spec = replace(runner.spec, detect_async=unsupported)
            runner._close_lifecycle_state = close
            result = asyncio.run(runner._run_async_detect_with_state("127.0.0.1", port, target(port), events.append))
            assert result is None
            assert calls == ["native-unsupported"]
            assert any("controlled unsupported native policy" in event for event in events)
            assert states[0] is None or any(state is states[0] for state in closed)
            got = runner._run_detect_with_state("127.0.0.1", port, target(port), None)
            assert calls == ["native-unsupported"] + ["sync"] * baseline_sync_calls
            assert json.dumps(decision(runner, got), sort_keys=True) == json.dumps(expected, sort_keys=True)
            record_property("baseline_sync_calls", baseline_sync_calls)
            record_property("matched_decision", json.dumps(expected, sort_keys=True))
        finally:
            runner._close_all_lifecycle_states()


@pytest.mark.parametrize("module", AUDIT_MODULE_NAMES)
def test_cancelled_native_attempt_closes_state_without_sync_or_auth(module):
    runner = make_runner(module, 49123)
    calls = []
    states = []
    closed = []
    original_close = runner._close_lifecycle_state

    async def run():
        started = asyncio.Event()

        async def pending(ctx, _http):
            states.append(ctx.lifecycle_state)
            started.set()
            await asyncio.Future()

        def forbidden(*_args):
            calls.append("unexpected sync/auth")
            pytest.fail("cancellation started a new phase")

        def close(state):
            closed.append(state)
            original_close(state)

        runner._detect = forbidden
        runner.spec = replace(runner.spec, detect_async=pending, auth=forbidden)
        runner._close_lifecycle_state = close
        task = asyncio.create_task(runner._run_async_detect_with_state("127.0.0.1", 49123, target(49123), None))
        await asyncio.wait_for(started.wait(), 3)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not calls
        assert len(states) == 1
        assert states[0] is None or any(state is states[0] for state in closed)

    try:
        asyncio.run(run())
    finally:
        runner._close_all_lifecycle_states()


@pytest.mark.parametrize("module", AUDIT_MODULE_NAMES)
def test_concurrent_target_ports_do_not_borrow_product_or_auth_state(module, record_property):
    foreign = "grafana" if module != "grafana" else "postgres"
    with _product_server(module) as (good_port, _good_requests), _product_server(foreign) as (bad_port, _bad_requests):
        runner = make_runner(module, good_port)
        expected = {}
        try:
            for port, detected in ((good_port, True), (bad_port, False)):
                outcome = runner._run_detect_with_state("127.0.0.1", port, target(port), None)
                expected[port] = decision(runner, outcome)
                assert expected[port]["detected"] is detected
            runner._close_all_lifecycle_states()

            async def run():
                modes = []

                async def one(port):
                    outcome = await runner._run_async_detect_with_state("127.0.0.1", port, target(port), None)
                    modes.append("fallback" if outcome is None else "native")
                    if outcome is None:
                        outcome = await asyncio.to_thread(
                            runner._run_detect_with_state, "127.0.0.1", port, target(port), None
                        )
                    assert json.dumps(decision(runner, outcome), sort_keys=True) == json.dumps(
                        expected[port], sort_keys=True
                    )

                await asyncio.gather(*(one(port) for port in (good_port, bad_port, bad_port, good_port)))
                assert len(modes) == 4
                record_property("native_results", modes.count("native"))
                record_property("fallback_results", modes.count("fallback"))

            asyncio.run(run())
        finally:
            runner._close_all_lifecycle_states()
