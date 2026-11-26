"""Prepared only: raw diagnostics must not change Mongo machine/retry reasons."""

from __future__ import annotations

import asyncio
import importlib
import json
from types import SimpleNamespace

import pytest
from pymongo.errors import ServerSelectionTimeoutError

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.mongodb import normalize_mongodb_error
from redposture_core.clients.transport import classify_failure_reason
from redposture_core.modules.mongodb import actions, async_detect, render
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.stage_runtime import (
    AuditCommandRunner,
    ModuleAuditSpec,
    _record_noise_text,
    render_record_with_module,
)

HELLO = {"ok": 1, "minWireVersion": 0, "maxWireVersion": 21, "isWritablePrimary": True}


def cause(kind):
    detail = {
        "tls": "SSL handshake failed: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to get local issuer certificate (_ssl.c:1000)",
        "timeout": "[Errno 110] timed out waiting for peer",
        "refused": "[Errno 111] Connect call failed ('127.0.0.1', 27017)",
    }[kind]
    return ServerSelectionTimeoutError(
        detail + " (configured timeouts: socketTimeoutMS: 5000.0ms, connectTimeoutMS: 5000.0ms), "
        "Timeout: 5.0s, Topology Description: <TopologyDescription server_type: Unknown>\n"
        + "full detail Ж " * 32
        + "RAW-DETAIL-END"
    )


def install_clients(monkeypatch, route, error, *, recover=False, cancelled_on_close=False):
    calls, peers, backoffs = [], [], []
    state = {"cancelled": False}

    class Sync:
        def __init__(self):
            self.ordinal = len(peers)
            self.closed = 0
            peers.append(self)
            self.client = self

        def hello(self):
            calls.append((self.ordinal, "hello"))
            if not recover or self.ordinal == 0:
                raise error
            return dict(HELLO)

        def server_info(self):
            calls.append((self.ordinal, "server_info"))
            return {"version": "7.0.43"}

        def list_database_names(self):
            calls.append((self.ordinal, "list_database_names"))
            return []

        def close(self):
            calls.append((self.ordinal, "close"))
            self.closed += 1
            if cancelled_on_close:
                state["cancelled"] = True

    class Async(Sync):
        async def hello(self):
            return super().hello()

        async def server_info(self):
            return super().server_info()

        async def list_database_names(self):
            return super().list_database_names()

        async def close(self):
            super().close()

    def factory(*args, **options):
        calls.append(("open", args, options))
        return Async() if route == "async" else Sync()

    if route == "async":
        monkeypatch.setattr(async_detect, "open_client", factory)

        async def backoff(delay):
            backoffs.append(delay)

        monkeypatch.setattr(importlib.import_module("redposture_core.detect_backoff"), "detect_backoff", backoff)
    else:
        monkeypatch.setattr(actions, "_open_client", factory)
        monkeypatch.setattr(actions.time, "sleep", lambda delay: backoffs.append(delay))
    return calls, peers, backoffs, state


def produce(route, *, debug, retries, logs, state):
    ctx = SimpleNamespace(
        host="127.0.0.1",
        port=27017,
        args=SimpleNamespace(timeout=5, retries=retries, debug=debug, tls=True, tls_ca="/owned/wrong-ca.crt"),
        lifecycle_state=None,
        debug_emit=logs.append,
        cancelled=lambda: state["cancelled"],
    )
    if route == "async":
        return asyncio.run(async_detect.detect(ctx, None))
    payload = actions._audit_mongodb_host_stage(
        host=ctx.host,
        port=ctx.port,
        timeout=5,
        retries=retries,
        credential_candidates=[],
        auth_db="admin",
        database=None,
        show_databases=False,
        show_collections=False,
        show_indexes=False,
        collection_targets=[],
        collection_targets_by_database={},
        dump_documents=False,
        dump_limit=None,
        query_filter=None,
        projection=None,
        run_deep_checks=False,
        debug=debug,
        debug_emit=logs.append,
        tls=True,
        tls_ca="/owned/wrong-ca.crt",
        tls_insecure=False,
        audit_ctx=ctx,
    )
    return AuditRecord.from_mapping(payload, module="mongodb", service="mongodb")


@pytest.mark.parametrize("route", ["sync", "async"])
@pytest.mark.parametrize("debug", [False, True])
@pytest.mark.parametrize("retries", [0, 1])
@pytest.mark.parametrize("kind", ["tls", "timeout", "refused"])
def test_raw_failure_detail_survives_typed_json_debug_without_machine_change(monkeypatch, route, debug, retries, kind):
    error, logs = cause(kind), []
    calls, peers, backoffs, state = install_clients(monkeypatch, route, error)
    model = produce(route, debug=debug, retries=retries, logs=logs, state=state)
    saved = json.loads(actions._format_record(model.to_dict(), "json"))
    assert saved["error_detail"] == str(error)
    assert saved["error"] == normalize_mongodb_error(error)
    assert saved["error"] == (
        "connection refused (service is not listening on target port)" if kind == "refused" else "connection timeout"
    )
    assert saved["is_mongodb"] is False and saved["auth_required"] is None
    assert not saved.get("credential_attempts")
    without_detail = AuditRecord.from_mapping(
        {k: v for k, v in saved.items() if k != "error_detail"}, module="mongodb", service="mongodb"
    )
    assert _record_noise_text(model) == _record_noise_text(without_detail)
    assert classify_failure_reason(_record_noise_text(model)) == ("refused" if kind == "refused" else "timeout")
    assert all("RAW-DETAIL-END" not in event for event in model.extra.get("debug_events", []))
    assert all("RAW-DETAIL-END" not in (stage.error or "") for stage in model.stages)
    text = "\n".join(render_record_with_module(render, model, "txt"))
    assert text == "\n".join(render_record_with_module(render, without_detail, "txt"))
    assert "RAW-DETAIL-END" not in text and "\x1b" not in text
    detail_lines = [line for line in logs if line.startswith("mongodb_error_detail ")]
    assert len(detail_lines) == int(debug)
    if debug:
        assert json.loads(detail_lines[0].split(" detail=", 1)[1]) == str(error)
    opens = [row for row in calls if row[0] == "open"]
    assert len(opens) == len(peers) == retries + 1
    assert all(peer.closed == 1 for peer in peers)
    assert backoffs == ([0.2] if retries else [])
    for row in opens:
        options = row[2]
        assert (
            options["tls"] is True and options["tls_ca"] == "/owned/wrong-ca.crt" and options["tls_insecure"] is False
        )
        assert options["auth_db"] == "admin"
        assert (
            (row[1] == ("127.0.0.1", 27017, 5))
            if route == "sync"
            else (row[1] == ("127.0.0.1", 27017) and options["timeout"] == 5)
        )
    assert [(row[0], row[1]) for row in calls if row[0] != "open"] == [
        (i, op) for i in range(retries + 1) for op in ("hello", "close")
    ]


@pytest.mark.parametrize("route", ["sync", "async"])
@pytest.mark.parametrize("debug", [False, True])
def test_successful_retry_does_not_carry_stale_prior_failure_detail(monkeypatch, route, debug):
    logs = []
    calls, peers, backoffs, state = install_clients(monkeypatch, route, cause("tls"), recover=True)
    model = produce(route, debug=debug, retries=1, logs=logs, state=state)
    assert model.status == "open_no_auth" and model.extra["is_mongodb"] is True
    assert model.extra.get("error") is None and model.extra.get("error_detail") is None
    assert not [line for line in logs if line.startswith("mongodb_error_detail ")]
    assert len(peers) == 2 and all(peer.closed == 1 for peer in peers)
    assert backoffs == [0.2]
    assert [row[1] for row in calls if row[0] != "open"] == [
        "hello",
        "close",
        "hello",
        "server_info",
        "list_database_names",
        "close",
    ]


@pytest.mark.parametrize("route", ["sync", "async"])
def test_cancellation_is_not_converted_to_transport_detail_or_retried(monkeypatch, route):
    logs = []
    error = (
        NestedSchedulerCancelled("owned cancelled") if route == "sync" else asyncio.CancelledError("owned cancelled")
    )
    calls, peers, backoffs, state = install_clients(monkeypatch, route, error)
    with pytest.raises(type(error)):
        produce(route, debug=True, retries=1, logs=logs, state=state)
    assert len(peers) == 1 and peers[0].closed == 1 and backoffs == []
    assert [row[1] for row in calls if row[0] != "open"] == ["hello", "close"]
    assert not [line for line in logs if line.startswith("mongodb_error_detail ")]


@pytest.mark.parametrize("route", ["sync", "async"])
def test_cancelled_owner_does_not_receive_late_diagnostic_callback(monkeypatch, route):
    logs = []
    calls, peers, backoffs, state = install_clients(monkeypatch, route, cause("tls"), cancelled_on_close=True)
    model = produce(route, debug=True, retries=0, logs=logs, state=state)
    assert model.extra["error"] == "connection timeout" and model.extra["error_detail"] == str(cause("tls"))
    assert state["cancelled"] and len(peers) == 1 and peers[0].closed == 1 and backoffs == []
    assert not [line for line in logs if line.startswith("mongodb_error_detail ")]
    assert [row[1] for row in calls if row[0] != "open"] == ["hello", "close"]


@pytest.mark.parametrize("route", ["sync", "async"])
@pytest.mark.parametrize("debug", [False, True])
def test_actual_shared_detect_timeout_tiers_keep_existing_attempts_with_raw_detail(monkeypatch, route, debug):
    logs = []
    calls, peers, _backoffs, _state = install_clients(monkeypatch, route, cause("tls"))
    # Preserve the legacy no-CA transport policy here. The controlled factory
    # injects an SDK error; this is not a TLS stand or a certificate-policy test.
    args = SimpleNamespace(timeout=5, retries=0, debug=debug, tls=True, tls_ca=None, auth_db="admin")

    def sync_detect(ctx):
        payload = actions._audit_mongodb_host_stage(
            host=ctx.host,
            port=ctx.port,
            timeout=ctx.args.timeout,
            retries=ctx.args.retries,
            credential_candidates=[],
            auth_db="admin",
            database=None,
            show_databases=False,
            show_collections=False,
            show_indexes=False,
            collection_targets=[],
            collection_targets_by_database={},
            dump_documents=False,
            dump_limit=None,
            query_filter=None,
            projection=None,
            run_deep_checks=False,
            debug=ctx.args.debug,
            debug_emit=ctx.debug_emit,
            tls=True,
            tls_insecure=True,
            audit_ctx=ctx,
        )
        return AuditRecord.from_mapping(payload, module="mongodb", service="mongodb")

    spec = ModuleAuditSpec(
        module="mongodb",
        label="MONGODB",
        default_port=27017,
        detect=sync_detect,
        detect_async=async_detect.detect,
        is_detected=lambda record: record.extra.get("is_mongodb") is True,
    )
    runner = AuditCommandRunner(args=args, spec=spec, emit_line=lambda _line: None)
    try:
        if route == "async":
            result = asyncio.run(runner._run_async_detect_with_state("127.0.0.1", 27017, None, logs.append))
        else:
            result = runner._run_detect_with_state("127.0.0.1", 27017, None, logs.append)
        assert result is not None and result.record.extra["error"] == "connection timeout"
        assert result.record.extra["error_detail"] == str(cause("tls"))
    finally:
        runner._close_all_lifecycle_states()
    opens = [row for row in calls if row[0] == "open"]
    assert [row[2]["timeout"] if route == "async" else row[1][2] for row in opens] == (
        [5, 5, 7] if route == "async" else [5, 7]
    )
    assert len(peers) == len(opens) and all(peer.closed == 1 for peer in peers)
    assert args.timeout == 5 and args.retries == 0
    assert all(row[1][:2] == ("127.0.0.1", 27017) for row in opens)
    assert len([line for line in logs if line.startswith("mongodb_error_detail ")]) == (len(opens) if debug else 0)
