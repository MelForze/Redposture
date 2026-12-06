"""Detect-only proxy fingerprints release the session without changing work phases."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace
from typing import Any, cast

import pytest

from redposture_core.clients.zookeeper import (
    ZkFourLetterResult,
    ZkImplementationFingerprint,
    ZkKeeperVirtualProbe,
    ZkTransportConfig,
)
from redposture_core.modules.zookeeper import engine
from redposture_core.modules.zookeeper.types import ZooKeeperFingerprintCache
from redposture_core.stage_runtime import AuditCredentialRun, AuditHookContext


def _case(monkeypatch, *, unknown=False, reconnect_error=False, virtual_error=False, scan=False, proxy=True):
    events = []
    args = SimpleNamespace(timeout=0.5, retries=0, username=None, password=None, defcreds=False, discover=False)
    if proxy:
        args._proxy_config = object()
    if scan:
        args._scan_target_count = 32
    selected = ZkTransportConfig(mode="tls", insecure=False, ca_file="qa-ca.pem")
    state = engine.ZooKeeperImplementationLifecycleState(requested_config=selected)

    class Client:
        connected = False
        connects = 0

        def connect(self):
            self.connects += 1
            events.append(("connect", args.timeout))
            if reconnect_error and self.connects > 1:
                raise TimeoutError("bounded virtual reconnect")
            self.connected = True

        def close(self):
            if self.connected:
                events.append(("close",))
                self.connected = False

        def probe_keeper_virtual_nodes(self):
            assert self.connected
            events.append(("virtual",))
            if virtual_error:
                raise TimeoutError("bounded virtual probe")
            return ZkKeeperVirtualProbe(unknown, api_version=2 if unknown else None, reason="no Keeper markers")

    client = Client()

    def detect(ctx, _options):
        assert ctx.lifecycle_state is state.zookeeper_state
        client.connect()
        events.append(("root",))
        inner = ctx.lifecycle_state
        inner.anonymous_client = cast(Any, client)
        inner.selected_transport_config = selected
        inner.selected_transport = "tls"
        inner.root_children = ["zookeeper"]
        inner.root_err = 0
        inner.auth_required = False
        inner.auth_inference_source = "root_ok"
        inner.auth_probe_trace = ["/:ok"]
        return {
            "host": ctx.host,
            "port": ctx.port,
            "is_zookeeper": True,
            "status": "open_no_auth",
            "auth_required": False,
            "auth_inference_source": "root_ok",
            "auth_probe_trace": ["/:ok"],
            "attempts": 1,
        }

    def fingerprint(host, port, timeout, *, transport, config):
        assert (host, port, timeout, transport, config) == ("qa.invalid", 2281, 0.5, "tls", selected)
        events.append(("fingerprint",))
        # A retained session occupies the only proxy slot, so independent
        # four-letter connections cannot produce implementation evidence.
        if client.connected:
            return ZkImplementationFingerprint(
                "zookeeper-compatible",
                None,
                "unconfirmed",
                responses={"srvr": ZkFourLetterResult("srvr", error="proxy capacity reset")},
            )
        if unknown:
            return ZkImplementationFingerprint("zookeeper-compatible", None, "unconfirmed")
        return ZkImplementationFingerprint("apache-zookeeper", False, "confirmed", version="3.9.5")

    monkeypatch.setattr(engine.zookeeper_actions, "detect_zookeeper", detect)
    monkeypatch.setattr(engine, "fingerprint_zookeeper_implementation", fingerprint)
    options = {
        "show_znodes": False,
        "dump": False,
        "query_znode": None,
        "probe_write": False,
        "fingerprint_cache": ZooKeeperFingerprintCache(),
    }
    ctx = AuditHookContext(
        args=args,
        logger=None,
        host="qa.invalid",
        port=2281,
        credential=AuditCredentialRun(source="anonymous"),
        phase="detect",
        run_deep_checks=False,
        lifecycle_state=state,
    )
    return ctx, options, state, client, events


@pytest.mark.parametrize("enum_cve", [False, True])
def test_ordinary_proxy_detect_releases_before_fingerprint_and_preserves_cached_evidence(monkeypatch, enum_cve):
    ctx, options, state, client, events = _case(monkeypatch)
    ctx.args.enum_cve = enum_cve
    # Installed orchestration infrastructure does not itself request data.
    ctx = replace(ctx, nested_scheduler=object(), live_emit=lambda _lines: None)

    result = engine.detect_zookeeper_implementation(ctx, options)

    assert events == [("connect", 0.5), ("root",), ("close",), ("fingerprint",)]
    assert result["version"] == "3.9.5"
    assert result["is_keeper"] is False
    assert result["auth_required"] is False
    assert result["auth_inference_source"] == "root_ok"
    assert result["auth_probe_trace"] == ["/:ok"]
    assert result["attempts"] == 1
    assert ctx.args.timeout == 0.5 and ctx.args.retries == 0
    assert client.connects == 1 and not client.connected
    assert state.zookeeper_state.anonymous_client is client
    assert state.zookeeper_state.root_children == ["zookeeper"]
    assert state.zookeeper_state.root_err == 0
    assert state.zookeeper_state.auth_required is False
    assert state.zookeeper_state.selected_transport_config is state.requested_config


@pytest.mark.parametrize(
    "work",
    [
        "username",
        "password",
        "defcreds",
        "discover",
        "show_znodes",
        "dump",
        "query_znode",
        "probe_write",
        "ctx_username",
        "ctx_password",
        "planned_credentials",
        "credential_client",
        "data_phase",
        "deep_checks",
    ],
)
def test_requested_auth_or_data_keeps_the_original_session_for_handoff(monkeypatch, work):
    ctx, options, state, client, events = _case(monkeypatch)
    if work in {"username", "password"}:
        setattr(ctx.args, work, "provided")
    elif work in {"defcreds", "discover"}:
        setattr(ctx.args, work, True)
    elif work in {"show_znodes", "dump", "query_znode", "probe_write"}:
        options[work] = "/selected" if work == "query_znode" else True
    elif work in {"ctx_username", "ctx_password"}:
        ctx = replace(ctx, credential=AuditCredentialRun(**{work.removeprefix("ctx_"): "provided"}))
    elif work == "planned_credentials":
        ctx = replace(ctx, credential_runs=(AuditCredentialRun(username="provided", password="secret"),))
    elif work == "credential_client":
        state.zookeeper_state.credential_clients[("provided", "secret", "provided")] = cast(Any, object())
    elif work == "data_phase":
        ctx = replace(ctx, phase="data")
    else:
        ctx = replace(ctx, run_deep_checks=True)

    result = engine.detect_zookeeper_implementation(ctx, options)

    assert events == [("connect", 0.5), ("root",), ("fingerprint",), ("virtual",)]
    assert state.zookeeper_state.anonymous_client is client
    assert client.connected and client.connects == 1
    assert result["is_keeper"] is None and result["version"] is None
    assert result["auth_required"] is False
    assert result["fingerprint_errors"] == {"srvr": "proxy capacity reset"}


def test_direct_detect_retains_existing_session_behavior(monkeypatch):
    ctx, options, _state, client, events = _case(monkeypatch, proxy=False)
    engine.detect_zookeeper_implementation(ctx, options)
    assert events == [("connect", 0.5), ("root",), ("fingerprint",), ("virtual",)]
    assert client.connected and client.connects == 1


def test_existing_scan_release_is_unchanged_even_when_context_has_work_fields(monkeypatch):
    ctx, options, _state, client, events = _case(monkeypatch, scan=True)
    ctx.args.username = "ignored_by_scan"
    options["show_znodes"] = True
    result = engine.detect_zookeeper_implementation(ctx, options)
    assert events == [("connect", 0.5), ("root",), ("close",), ("fingerprint",)]
    assert result["version"] == "3.9.5"
    assert client.connects == 1 and not client.connected


@pytest.mark.parametrize("failure", [None, "reconnect", "virtual"])
def test_unknown_keeper_fallback_reconnects_once_without_new_retry_budget(monkeypatch, failure):
    ctx, options, state, client, events = _case(
        monkeypatch, unknown=True, reconnect_error=failure == "reconnect", virtual_error=failure == "virtual"
    )

    result = engine.detect_zookeeper_implementation(ctx, options)

    expected = [("connect", 0.5), ("root",), ("close",), ("fingerprint",), ("connect", 0.5)]
    if failure != "reconnect":
        expected.append(("virtual",))
    assert events == expected
    assert client.connects == 2
    assert result["auth_required"] is False and result["attempts"] == 1
    assert result["version"] is None  # The virtual probe cannot invent a version.
    assert result["is_keeper"] is (True if failure is None else None)
    assert result["keeper_virtual_probe"]["confirmed"] is (failure is None)
    assert state.zookeeper_state.root_children == ["zookeeper"]
    assert ctx.args.timeout == 0.5 and ctx.args.retries == 0


def test_native_registry_uses_the_same_release_continuation():
    assert (
        engine._ASYNC_RETAINED_STEPS[engine.detect_zookeeper_implementation]
        is engine._detect_zookeeper_implementation_detect_steps
    )
