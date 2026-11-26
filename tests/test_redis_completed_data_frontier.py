"""Completed ordinary Redis reads survive later failed operations/retries.

Controlled command-specific RESP outcomes only; no network or native/API claim.
"""

from __future__ import annotations

import json
import time
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.modules.redis import actions
from redposture_core.scheduler import NestedSchedulerCancelled


class FrontierSocket:
    def __init__(self, *, retry: bool = False, mode: str = "dump_query", cancel: type[BaseException] | None = None):
        self.retry = retry
        self.mode = mode
        self.cancel = cancel
        self.calls: list[tuple[Any, ...]] = []
        self.closed = False
        self.broken = False

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()

    def close(self):
        self.closed = True

    def command(self, *parts):
        self.calls.append(parts)
        if parts == ("PING",):
            return "error", "NOAUTH Authentication required."
        if parts == ("DBSIZE",):
            if self.retry:
                raise ConnectionResetError("later DBSIZE reply unavailable")
            return "integer", 6
        if self.broken:
            raise ConnectionError("query after broken stream: " + "full-cause-" * 80 + "reason-tail")
        if parts[0] == "SCAN":
            return "array", ["0", [b"a:complete", b"b:partial"]]
        if parts[0] == "TYPE":
            return "simple", "string"
        if parts == ("GET", b"a:complete"):
            return "bulk", b"complete-value"
        if parts[0] == "GET":
            if self.cancel:
                raise self.cancel("cancel during next RESP bulk")
            self.broken = True
            raise ConnectionResetError("unfinished value RESP bulk")
        raise AssertionError(parts)


def _context(sock: FrontierSocket, *, retries: int, mode: str):
    state = actions.RedisAuditLifecycleState(
        "qa.invalid",
        6379,
        1,
        retries,
        False,
        None,
        time.monotonic(),
        sock=sock,
        is_redis=True,
        auth_required=True,
        status="valid_credentials",
        provided_credentials=True,
        provided_username="reader",
        provided_password="own-secret",
        provided_credentials_ok=True,
        active_username="reader",
        active_password="own-secret",
        active_source="provided",
    )
    args = SimpleNamespace(
        show_keys=False, dump=mode == "dump_query", key="selected", defcreds=False, dump_batch=1, dump_delay=0
    )
    ctx = SimpleNamespace(lifecycle_state=state, args=args)
    return ctx, state


@pytest.mark.parametrize("route", ["lifecycle", "legacy"])
@pytest.mark.parametrize("mode", ["dump_query", "query_only"])
@pytest.mark.parametrize("retries", [0, 1])
def test_completed_dump_and_dbsize_survive_later_query_and_retry_fault(
    monkeypatch: Any, route: str, mode: str, retries: int
):
    sockets, actors, delays = [], [], []

    def open_socket(*_args, **_kwargs):
        sock = FrontierSocket(retry=bool(sockets), mode=mode)
        sockets.append(sock)
        return sock

    def authenticate(sock, username, password, **_kwargs):
        actors.append((username, password))
        return True, None

    monkeypatch.setattr(actions, "_open_redis_socket", open_socket)
    monkeypatch.setattr(actions, "_send_cmd", lambda sock, *parts: sock.command(*parts))
    monkeypatch.setattr(actions, "_check_provided_credentials", authenticate)
    monkeypatch.setattr(actions.time, "sleep", delays.append)
    if route == "lifecycle":
        ctx, state = _context(open_socket(), retries=retries, mode=mode)
        try:
            record = actions.redis_data_hook(ctx, actions._redis_lifecycle_record(state, include_data=False)).to_dict()
            assert state.data_attempts_used == retries + 1
        finally:
            actions.close_redis_lifecycle_state(state)
    else:
        record = actions._audit_redis_host(
            "qa.invalid",
            6379,
            1,
            retries,
            "reader",
            "own-secret",
            False,
            False,
            mode == "dump_query",
            "selected",
            dump_batch=1,
            dump_delay=0,
        )
    assert record["is_redis"] is True and record["auth_required"] is True
    assert record["provided_credentials_ok"] is True
    assert record["status"] == "valid_credentials"
    assert record["effective_username"] == "reader"
    assert record["key_count"] == 6 and record["key_count_error"] is None
    assert record["query_key_entry"] is None and record["query_key_value"] is None
    if mode == "dump_query":
        entries = record["key_value_entries"]
        assert entries[0] == {"key": "a:complete", "value": "complete-value", "error": None}
        assert any(item["key"] == "b:partial" and item["value"] is None and item["error"] for item in entries)
        assert "a:complete:complete-value" in record["key_values"]
        assert record["dump_error"]
        saved = json.loads(actions._format_record(record, "json"))
        assert saved["key_value_entries"] == entries
    assert record["error"]
    assert all(sock.closed for sock in sockets) and len(sockets) == retries + 1
    assert actors == [("reader", "own-secret")] * (retries if route == "lifecycle" else retries + 1)
    assert delays == [actions._retry_delay(index) for index in range(retries)]


@pytest.mark.parametrize("outcome", [None, False])
def test_late_reauth_cannot_erase_completed_data_or_run_new_reader(monkeypatch: Any, outcome: bool | None):
    first, second = FrontierSocket(), FrontierSocket(retry=True)
    ctx, state = _context(first, retries=1, mode="dump_query")
    monkeypatch.setattr(actions, "_send_cmd", lambda sock, *parts: sock.command(*parts))
    monkeypatch.setattr(actions, "_open_redis_socket", lambda *_args, **_kwargs: second)
    calls = []
    monkeypatch.setattr(
        actions,
        "_check_provided_credentials",
        lambda sock, user, password: (
            calls.append((sock, user, password))
            or (outcome, "late own-actor AUTH denial" if outcome is False else "late AUTH response unavailable")
        ),
    )
    monkeypatch.setattr(actions.time, "sleep", lambda _delay: None)
    try:
        record = actions.redis_data_hook(ctx, actions._redis_lifecycle_record(state, include_data=False)).to_dict()
    finally:
        actions.close_redis_lifecycle_state(state)
    assert record["key_count"] == 6
    assert record["key_value_entries"][0]["value"] == "complete-value"
    assert record["effective_username"] == "reader"
    assert record["provided_credentials_ok"] is True  # Earlier completed AUTH remains historical evidence.
    assert calls == [(second, "reader", "own-secret")]
    assert second.calls == []  # AUTH helper returned a verdict; data cannot follow.
    assert record["status"] == "valid_credentials"
    assert ("denial" if outcome is False else "unavailable") in record["error"]
    assert "[+] reader:own-secret" in actions._format_record(record, "txt")
    assert first.closed and second.closed


@pytest.mark.parametrize("cancel", [KeyboardInterrupt, NestedSchedulerCancelled])
def test_ordinary_dump_cancellation_propagates_and_owned_lifecycle_closes(
    monkeypatch: Any, cancel: type[BaseException]
):
    sock = FrontierSocket(cancel=cancel)
    ctx, state = _context(sock, retries=2, mode="dump_query")
    monkeypatch.setattr(actions, "_send_cmd", lambda current, *parts: current.command(*parts))
    monkeypatch.setattr(
        actions, "_open_redis_socket", lambda *_args, **_kwargs: pytest.fail("cancellation must not reconnect")
    )
    try:
        with pytest.raises(cancel):
            actions.redis_data_hook(ctx, actions._redis_lifecycle_record(state, include_data=False))
        assert state.data_attempts_used == 1
    finally:
        actions.close_redis_lifecycle_state(state)
    assert sock.closed


class RecoveredSocket(FrontierSocket):
    def command(self, *parts):
        self.calls.append(parts)
        if parts == ("PING",):
            return "error", "NOAUTH Authentication required."
        if parts == ("DBSIZE",):
            return "integer", 2
        if parts[0] == "SCAN":
            return "array", ["0", [b"new:only"]]
        if parts[0] == "TYPE":
            return "simple", "string"
        if parts == ("GET", b"new:only"):
            return "bulk", "fresh-retry-value"
        if parts == ("GET", "selected"):
            return "bulk", "fresh-query-value"
        raise AssertionError(parts)


@pytest.mark.parametrize("route", ["lifecycle", "legacy"])
def test_successful_retry_replaces_completed_prefix_instead_of_mixing_old_values(monkeypatch: Any, route: str):
    sockets = []

    def open_socket(*_args, **_kwargs):
        sock = RecoveredSocket() if sockets else FrontierSocket()
        sockets.append(sock)
        return sock

    monkeypatch.setattr(actions, "_open_redis_socket", open_socket)
    monkeypatch.setattr(actions, "_send_cmd", lambda sock, *parts: sock.command(*parts))
    monkeypatch.setattr(actions, "_check_provided_credentials", lambda *_args, **_kwargs: (True, None))
    monkeypatch.setattr(actions.time, "sleep", lambda _delay: None)
    if route == "lifecycle":
        ctx, state = _context(open_socket(), retries=1, mode="dump_query")
        try:
            record = actions.redis_data_hook(ctx, actions._redis_lifecycle_record(state, include_data=False)).to_dict()
        finally:
            actions.close_redis_lifecycle_state(state)
    else:
        record = actions._audit_redis_host(
            "qa.invalid", 6379, 1, 1, "reader", "own-secret", False, False, True, "selected", dump_batch=1, dump_delay=0
        )
    assert record["status"] == "valid_credentials" and record["provided_credentials_ok"] is True
    assert record["key_count"] == 2 and record["error"] is None
    assert record["key_value_entries"] == [{"key": "new:only", "value": "fresh-retry-value", "error": None}]
    assert record["keys"] == ["new:only"]
    assert record["query_key_entry"] == {"key": "selected", "value": "fresh-query-value", "error": None}
    assert all(sock.closed for sock in sockets)


@pytest.mark.parametrize("route", ["lifecycle", "legacy"])
def test_failed_reread_does_not_replace_completed_value_with_an_error(monkeypatch: Any, route: str):
    class FailedReread(FrontierSocket):
        def command(self, *parts):
            if parts == ("GET", b"a:complete"):
                self.calls.append(parts)
                self.broken = True
                raise ConnectionResetError("reread of previously completed value failed")
            return super().command(*parts)

    sockets = []

    def open_socket(*_args, **_kwargs):
        sock = FailedReread() if sockets else FrontierSocket()
        sockets.append(sock)
        return sock

    monkeypatch.setattr(actions, "_open_redis_socket", open_socket)
    monkeypatch.setattr(actions, "_send_cmd", lambda sock, *parts: sock.command(*parts))
    monkeypatch.setattr(actions, "_check_provided_credentials", lambda *_args, **_kwargs: (True, None))
    monkeypatch.setattr(actions.time, "sleep", lambda _delay: None)
    if route == "lifecycle":
        ctx, state = _context(open_socket(), retries=1, mode="dump_query")
        try:
            record = actions.redis_data_hook(ctx, actions._redis_lifecycle_record(state, include_data=False)).to_dict()
        finally:
            actions.close_redis_lifecycle_state(state)
    else:
        record = actions._audit_redis_host(
            "qa.invalid", 6379, 1, 1, "reader", "own-secret", False, False, True, "selected", dump_batch=1, dump_delay=0
        )
    assert record["key_value_entries"][0] == {"key": "a:complete", "value": "complete-value", "error": None}
    assert len({item["key"] for item in record["key_value_entries"]}) == len(record["key_value_entries"])
    assert "reread of previously completed value failed" in record["error"]
    assert "reason-tail" in record["error"]
    assert record["provided_credentials_ok"] is True
    assert all(sock.closed for sock in sockets)


@pytest.mark.parametrize("outcome", [None, False])
def test_legacy_single_actor_late_auth_preserves_earlier_completed_proof(monkeypatch: Any, outcome: bool | None):
    sockets = []

    def open_socket(*_args, **_kwargs):
        sock = FrontierSocket()
        sockets.append(sock)
        return sock

    calls = []

    def authenticate(sock, username, password, **_kwargs):
        calls.append((sock, username, password))
        return (True, None) if sock is sockets[0] else (outcome, "late own-actor AUTH unavailable or rejected")

    monkeypatch.setattr(actions, "_open_redis_socket", open_socket)
    monkeypatch.setattr(actions, "_send_cmd", lambda sock, *parts: sock.command(*parts))
    monkeypatch.setattr(actions, "_check_provided_credentials", authenticate)
    monkeypatch.setattr(actions.time, "sleep", lambda _delay: None)
    record = actions._audit_redis_host(
        "qa.invalid", 6379, 1, 1, "reader", "own-secret", False, False, True, "selected", dump_batch=1, dump_delay=0
    )
    assert record["status"] == "valid_credentials" and record["provided_credentials_ok"] is True
    assert record["key_count"] == 6 and record["key_value_entries"][0]["value"] == "complete-value"
    assert "late own-actor AUTH unavailable or rejected" in record["error"]
    assert sockets[1].calls == [("PING",)]
    assert all(sock.closed for sock in sockets) and len(calls) == 2


def test_legacy_retry_never_borrows_completed_values_from_a_different_actor(monkeypatch: Any):
    class OtherActorSocket(FrontierSocket):
        def command(self, *parts):
            if parts[0] == "SCAN":
                self.calls.append(parts)
                return "array", ["0", [b"other:complete", b"b:partial"]]
            if parts == ("GET", b"other:complete"):
                self.calls.append(parts)
                return "bulk", "other-actor-value"
            return super().command(*parts)

    sockets = []

    def open_socket(*_args, **_kwargs):
        sock = OtherActorSocket() if sockets else FrontierSocket()
        sockets.append(sock)
        return sock

    def authenticate(sock, username, _password, **_kwargs):
        return (username == ("reader" if sock is sockets[0] else "other")), "WRONGPASS"

    monkeypatch.setattr(actions, "_open_redis_socket", open_socket)
    monkeypatch.setattr(actions, "_send_cmd", lambda sock, *parts: sock.command(*parts))
    monkeypatch.setattr(actions, "_check_provided_credentials", authenticate)
    monkeypatch.setattr(actions.time, "sleep", lambda _delay: None)
    record = actions._audit_redis_host(
        "qa.invalid",
        6379,
        1,
        1,
        None,
        None,
        False,
        False,
        True,
        "selected",
        dump_batch=1,
        dump_delay=0,
        credential_candidates=[{"username": "reader", "password": "one"}, {"username": "other", "password": "two"}],
    )
    assert record["provided_credentials_ok"] is True and record["effective_username"] == "other"
    assert record["provided_username"] == "other" and record["provided_password"] == "two"
    assert all(item["key"] != "a:complete" for item in record["key_value_entries"])
    assert any(
        item["key"] == "other:complete" and item["value"] == "other-actor-value" for item in record["key_value_entries"]
    )
    assert all(sock.closed for sock in sockets)


def test_legacy_data_error_telemetry_is_separate_from_completed_auth(monkeypatch: Any):
    monkeypatch.setattr(actions, "_open_redis_socket", lambda *_args, **_kwargs: FrontierSocket())
    monkeypatch.setattr(actions, "_send_cmd", lambda sock, *parts: sock.command(*parts))
    monkeypatch.setattr(actions, "_check_provided_credentials", lambda *_args, **_kwargs: (True, None))
    record = actions._call_audit_redis_host_with_stage_debug(
        "qa.invalid",
        6379,
        1,
        0,
        "reader",
        "own-secret",
        False,
        False,
        True,
        "selected",
        dump_batch=1,
        dump_delay=0,
        run_deep_checks=True,
        debug=True,
        debug_emit=None,
    )
    stages = {row["stage_name"]: row for row in record["stages"]}
    assert stages["auth_inference_credentials"]["result"] == "ok"
    assert stages["data"]["result"] == "error"
    assert stages["data"]["error"] == record["error"]
    assert "reason-tail" in stages["data"]["error"]


@pytest.mark.parametrize("no_color", [False, True])
def test_retained_read_proof_uses_confirmed_palette_and_plain_saved_forms(
    monkeypatch: Any, capsys: Any, no_color: bool
):
    from redposture_core.console import Console

    sock = FrontierSocket()
    ctx, state = _context(sock, retries=0, mode="dump_query")
    monkeypatch.setattr(actions, "_send_cmd", lambda current, *parts: current.command(*parts))
    try:
        record = actions.redis_data_hook(ctx, actions._redis_lifecycle_record(state, include_data=False)).to_dict()
    finally:
        actions.close_redis_lifecycle_state(state)
    line = actions._format_record(record, "txt")
    assert "[+] reader:own-secret (keys:6)" in line
    assert actions._render_colored_redis_line(Console(no_color=no_color), line)
    output = capsys.readouterr().out
    if no_color:
        assert "\x1b" not in output
    else:
        assert "\x1b[1;92m[+]" in output
        assert "\x1b[1;38;5;196mreader:own-secret" in output
        assert "\x1b[1;38;5;196mkeys:6" in output
    txt = [line, *actions._format_keys_detail_records(record, "txt")]
    encoded = actions._format_record(record, "json")
    assert all("\x1b" not in part for part in txt)
    saved = json.loads(encoded)
    assert saved["provided_credentials_ok"] is True and "reason-tail" in saved["error"]
    assert saved["key_value_entries"][0]["value"] == "complete-value"
