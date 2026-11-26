"""Shared probe state must not reuse commands or leak between audit contexts."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.modules.rce_probe import probe_execution


@pytest.mark.parametrize("stateful", [True, False])
def test_unique_probe_commands_keep_arguments_and_execution_cache_isolated(stateful):
    original = {"executed": True, "exit_code": 0, "stdout": "prior command output"}
    state = SimpleNamespace(execution=original, ui_execution=original) if stateful else None
    args = SimpleNamespace(execute="user command", execute_timeout=30, execute_max_bytes=4096)
    commands = []

    def execute(ctx, record, current):
        command = ctx.args.execute
        commands.append(command)
        assert record["host"] == ctx.host
        if stateful:
            assert current is not state
            assert current.execution is None and current.ui_execution is None
            current.execution = {"executed": False, "error": "local cached state"}
        return {"execution": {"executed": True, "exit_code": 0, "stdout": command[5:] + "\n"}}

    for host, password, surface in (
        ("one.invalid", "first:password", "backend"),
        ("two.invalid", "second:password", "ui"),
    ):
        ctx = SimpleNamespace(args=args, host=host, credential=SimpleNamespace(username="qa", password=password))
        record = AuditRecord(
            host=host, port=443, module="demo", service="demo", status="open_no_auth", extra={"surface": surface}
        )
        result = probe_execution(ctx, record, state, execute, stateful=stateful)
        assert result.extra["rce"] is True and result.extra["surface"] == surface
        assert ctx.credential.password == password and args.execute == "user command"
    assert len(set(commands)) == 2
    if stateful:
        assert state.execution is original and state.ui_execution is original


def test_concurrent_target_and_identity_proofs_keep_their_own_marker_and_reason():
    args = SimpleNamespace(execute=None, execute_timeout=30, execute_max_bytes=4096)

    def probe(index):
        host = f"target-{index}.invalid"
        password = f"password:{index}"
        ctx = SimpleNamespace(args=args, host=host, credential=SimpleNamespace(username="qa", password=password))
        record = AuditRecord(host=host, port=443, module="demo", service="demo", status="open_no_auth")

        def execute(current, previous, state):
            assert current.host == previous["host"] == host
            assert current.credential.password == password
            assert current.args is not args and state.execution is None
            if index % 3 == 0:
                return {"execution": {"executed": True, "exit_code": 0, "stdout": current.args.execute[5:] + "\n"}}
            if index % 3 == 1:
                return {"execution": {"status": "denied", "error": "HTTP 403 for " + host}}
            return {"execution": {"error": "HTTP 503 for " + host + " " + "x" * 400}}

        result = probe_execution(
            ctx, record, SimpleNamespace(execution={"stdout": "cached from other context"}), execute
        )
        assert result.host == host
        assert result.extra["rce"] is (True if index % 3 == 0 else False if index % 3 == 1 else None)
        if index % 3:
            assert result.extra["rce_probe_error"].startswith(f"HTTP {403 if index % 3 == 1 else 503} for {host}")
        return result

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(probe, range(48)))
    assert len({row.host for row in results}) == 48
    assert args.execute is None


def test_previous_negative_capability_is_scoped_to_the_supplied_record():
    calls = []
    ctx = SimpleNamespace(args=SimpleNamespace(execute=None, execute_timeout=30, execute_max_bytes=4096))

    def execute(current, *_):
        calls.append(current.args.execute)
        return {"executed": True, "exit_code": 0, "stdout": current.args.execute[5:] + "\n"}

    denied = AuditRecord(host="one.invalid", port=1, service="demo", status="open_no_auth", extra={"rce": False})
    other = AuditRecord(host="two.invalid", port=1, service="demo", status="open_no_auth")
    assert probe_execution(ctx, denied, None, execute, stateful=False).extra["rce"] is False
    assert probe_execution(ctx, other, None, execute, stateful=False).extra["rce"] is True
    assert len(calls) == 1
