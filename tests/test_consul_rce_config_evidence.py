"""Consul's actual lifecycle must not substitute missing config for a denial."""

import itertools
import re
from types import SimpleNamespace

import pytest

from redposture_core.cli_args import parse_args
from redposture_core.modules.consul import actions
from redposture_core.modules.consul.stage import build_consul_spec
from redposture_core.stage_runtime import AuditCredentialRun
from redposture_core.targeting import ScanTargetSpec


@pytest.mark.parametrize("local,remote", list(itertools.product((True, False, None), repeat=2)))
@pytest.mark.parametrize("response", ["complete", "foreign", "failed_exit", "denied"])
def test_missing_configuration_leaves_actual_probe_available(monkeypatch, local, remote, response):
    monkeypatch.setattr(
        actions, "_probe_consul_scheme", lambda *_a, **_k: (True, "http", False, False, "127.0.0.1:8300", None)
    )
    monkeypatch.setattr(
        actions,
        "_consul_access_matrix",
        lambda *_a, **_k: {
            name: {"ok": True, "count": 0, "status": 200, "error": None} for name in ("kv", "services", "agents")
        },
    )
    monkeypatch.setattr(
        actions,
        "_agent_self_probe",
        lambda *_a, **_k: {
            "ok": local is not None or remote is not None,
            "error": "configuration unreadable" if local is remote is None else None,
            "version": "1.17.3",
            "local_script_checks": local,
            "remote_script_checks": remote,
        },
    )
    registrations = []
    cleanups = []

    def register(*args, **kwargs):
        registrations.append(args[4])
        return (403, None, None) if response == "denied" else (200, None, None)

    def checks(*args, **kwargs):
        payload = registrations[-1]
        command = payload["Args"][2]
        completion = re.search(r"RP_EXEC_END_[0-9a-f]+", command).group()
        marker = re.search(r"REDPOSTURE_RCE_[0-9a-f]+", command).group()
        code = 7 if response == "failed_exit" else 0
        stdout = "foreign-marker" if response == "foreign" else marker
        return 200, {payload["ID"]: {"Output": f"{stdout}\n{completion}:{code}:0\n", "Status": "passing"}}, None

    monkeypatch.setattr(actions, "_consul_put_json", register)
    monkeypatch.setattr(actions, "_consul_get_checks", checks)
    monkeypatch.setattr(actions, "_consul_put_no_body", lambda *_a, **_k: cleanups.append(_a[2]) or (204, None))
    args = parse_args(["consul", "-t", "http://127.0.0.1:8500", "--timeout", "1", "--no-color"])
    spec = build_consul_spec(args)
    ctx = SimpleNamespace(
        args=args,
        host="127.0.0.1",
        port=8500,
        target=ScanTargetSpec(host="127.0.0.1", scheme="http"),
        credential=AuditCredentialRun(source="anonymous"),
        phase="detect",
        debug_emit=None,
    )
    state_factory = spec.lifecycle_state_factory
    detect_hook = spec.detect
    rce_probe_hook = spec.rce_probe
    close_hook = spec.lifecycle_state_close
    assert callable(state_factory) and callable(detect_hook)
    assert callable(rce_probe_hook) and callable(close_hook)
    state = state_factory(ctx)
    ctx.lifecycle_state = state
    try:
        record = detect_hook(ctx)
        potential = False if local is False or remote is False else True if local is remote is True else None
        assert record.extra["rce"] is (False if potential is False else None)
        result = rce_probe_hook(ctx, record)
        expected = False if potential is False or response == "denied" else True if response == "complete" else None
        assert result.extra["rce"] is expected
        assert result.extra["rce_probe_performed"] is (potential is not False)
        assert len(registrations) == int(potential is not False)
        assert len(cleanups) == int(potential is not False and response != "denied")
        if cleanups:
            assert cleanups == ["/v1/agent/check/deregister/" + registrations[0]["ID"]]
        assert getattr(state, "execution", None) is None
        assert args.execute is None
    finally:
        close_hook(state)
