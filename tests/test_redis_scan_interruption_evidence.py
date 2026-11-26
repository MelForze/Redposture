"""Completed SCAN pages survive transport faults without reducing retries."""

from __future__ import annotations

import time
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.modules.redis import actions


class ScriptedSocket:
    def __init__(self, ending: str, *, recovered: bool = False) -> None:
        self.ending = ending
        self.recovered = recovered
        self.closed = False
        self.scan_calls = 0
        self.calls: list[tuple[Any, ...]] = []

    def __enter__(self) -> ScriptedSocket:
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()

    def close(self) -> None:
        self.closed = True

    def command(self, *parts: Any) -> tuple[str, Any]:
        self.calls.append(parts)
        if parts == ("PING",):
            return "simple", "PONG"
        if parts == ("DBSIZE",):
            return "integer", 6
        if parts[0] == "SCAN":
            self.scan_calls += 1
            if self.scan_calls == 1:
                return "array", ["17", [b"qa:first", "данные", b"qa:first"]]
            if self.recovered:
                return "array", ["0", [b"qa:first", b"qa:last"]]
            if self.ending == "timeout":
                raise TimeoutError("SCAN next page timed out")
            if self.ending == "reset":
                raise ConnectionResetError("SCAN connection reset")
            if self.ending == "malformed":
                raise ValueError("invalid RESP bulk terminator")
            if self.ending == "cancel":
                raise KeyboardInterrupt("cancelled")
            raise ConnectionError("unexpected EOF in SCAN bulk")
        pytest.fail(f"unexpected command: {parts!r}")


@pytest.mark.parametrize("ending", ["eof", "timeout", "reset", "malformed"])
def test_scan_transport_exception_carries_only_completed_pages(monkeypatch: Any, ending: str) -> None:
    sock = ScriptedSocket(ending)
    monkeypatch.setattr(actions, "_send_cmd", lambda s, *parts: s.command(*parts))
    with pytest.raises((OSError, ValueError)) as caught:
        actions._scan_redis_keys(sock)
    assert getattr(caught.value, "keys", None) == ["qa:first", "данные"]
    assert sock.scan_calls == 2
    assert ("SCAN", "17", "COUNT", "500") in sock.calls


@pytest.mark.parametrize("route", ["lifecycle", "legacy"])
@pytest.mark.parametrize("ending", ["eof", "timeout", "reset", "malformed"])
@pytest.mark.parametrize("retries", [0, 1, 2])
def test_scan_fault_preserves_read_proofs_and_configured_attempts(
    monkeypatch: Any, route: str, ending: str, retries: int
) -> None:
    sockets: list[ScriptedSocket] = []
    delays: list[float] = []

    def open_socket(*_args: Any, **_kwargs: Any) -> ScriptedSocket:
        sock = ScriptedSocket(ending)
        sockets.append(sock)
        return sock

    monkeypatch.setattr(actions, "_open_redis_socket", open_socket)
    monkeypatch.setattr(actions, "_send_cmd", lambda s, *parts: s.command(*parts))
    monkeypatch.setattr(actions.time, "sleep", delays.append)
    if route == "lifecycle":
        state = actions.RedisAuditLifecycleState(
            "qa.invalid",
            6379,
            1,
            retries,
            False,
            None,
            time.monotonic(),
            sock=open_socket(),
            is_redis=True,
            auth_required=False,
            status="open_no_auth",
        )
        ctx = SimpleNamespace(lifecycle_state=state, args=SimpleNamespace(show_keys=True, dump=False, defcreds=False))
        record = actions.redis_data_hook(ctx, AuditRecord.from_mapping({"status": "open_no_auth"})).to_dict()
        assert state.data_attempts_used == retries + 1
        actions.close_redis_lifecycle_state(state)
    else:
        record = actions._audit_redis_host("qa.invalid", 6379, 1, retries, None, None, False, True, False, None)
    assert record["is_redis"] is True and record["auth_required"] is False
    assert record["keys"] == ["qa:first", "данные"]
    assert record["key_count"] == 6 and record["key_count_error"] is None
    assert record["status"] == "open_no_auth" and record["error"]
    assert record["keys_error"] and record["keys_error"] in record["error"]
    assert len(sockets) == retries + 1 and all(s.scan_calls == 2 and s.closed for s in sockets)
    assert delays == [actions._retry_delay(n) for n in range(retries)]


@pytest.mark.parametrize("route", ["lifecycle", "legacy"])
def test_retry_completed_catalogue_replaces_partial_without_duplicates(monkeypatch: Any, route: str) -> None:
    sockets: list[ScriptedSocket] = []

    def open_socket(*_args: Any, **_kwargs: Any) -> ScriptedSocket:
        sock = ScriptedSocket("eof", recovered=bool(sockets))
        sockets.append(sock)
        return sock

    monkeypatch.setattr(actions, "_open_redis_socket", open_socket)
    monkeypatch.setattr(actions, "_send_cmd", lambda s, *parts: s.command(*parts))
    monkeypatch.setattr(actions.time, "sleep", lambda _delay: None)
    if route == "lifecycle":
        state = actions.RedisAuditLifecycleState(
            "qa.invalid",
            6379,
            1,
            1,
            False,
            None,
            time.monotonic(),
            sock=open_socket(),
            is_redis=True,
            auth_required=False,
            status="open_no_auth",
        )
        ctx = SimpleNamespace(lifecycle_state=state, args=SimpleNamespace(show_keys=True, dump=False, defcreds=False))
        record = actions.redis_data_hook(ctx, AuditRecord.from_mapping({"status": "open_no_auth"})).to_dict()
        actions.close_redis_lifecycle_state(state)
    else:
        record = actions._audit_redis_host("qa.invalid", 6379, 1, 1, None, None, False, True, False, None)
    assert record["status"] == "open_no_auth" and record["error"] is None
    assert record["keys"] == ["qa:first", "данные", "qa:last"]
    assert record["key_count"] == 6 and len(sockets) == 2
    assert all(s.closed for s in sockets)


def test_scan_does_not_swallow_cancellation(monkeypatch: Any) -> None:
    sock = ScriptedSocket("cancel")
    monkeypatch.setattr(actions, "_send_cmd", lambda s, *parts: s.command(*parts))
    with pytest.raises(KeyboardInterrupt):
        actions._scan_redis_keys(sock)
    assert sock.scan_calls == 2


def test_real_resp_partial_next_bulk_never_becomes_a_key() -> None:
    class WireSocket:
        data = b"*2\r\n$2\r\n17\r\n*1\r\n$8\r\nqa:first\r\n*2\r\n$1\r\n0\r\n*1\r\n$100\r\nunfinished"

        def recv(self, size: int) -> bytes:
            chunk, self.data = self.data[:size], self.data[size:]
            return chunk

        def sendall(self, _data: bytes) -> None:
            pass

    with pytest.raises((OSError, ValueError)) as caught:
        actions._scan_redis_keys(WireSocket())
    assert getattr(caught.value, "keys", None) == ["qa:first"]
    assert "unfinished" not in str(getattr(caught.value, "keys", None))


@pytest.mark.parametrize("route", ["lifecycle", "legacy"])
@pytest.mark.parametrize("completed_page", [False, True])
@pytest.mark.parametrize("count_denied", [False, True])
def test_unread_and_completed_empty_pages_are_distinct_with_full_failure_reason(
    monkeypatch: Any, route: str, completed_page: bool, count_denied: bool
) -> None:
    sock = ScriptedSocket("eof")
    scan_calls = 0

    def send(_sock: Any, *parts: Any) -> tuple[str, Any]:
        nonlocal scan_calls
        if parts[0] == "SCAN":
            scan_calls += 1
            if completed_page and scan_calls == 1:
                return "array", ["17", []]
            raise ConnectionError("full SCAN transport reason " + "x" * 500)
        if parts == ("DBSIZE",) and count_denied:
            return "error", "NOPERM DBSIZE is denied"
        return sock.command(*parts)

    monkeypatch.setattr(actions, "_open_redis_socket", lambda *_a, **_k: sock)
    monkeypatch.setattr(actions, "_send_cmd", send)
    if route == "lifecycle":
        state = actions.RedisAuditLifecycleState(
            "qa.invalid",
            6379,
            1,
            0,
            False,
            None,
            time.monotonic(),
            sock=sock,
            is_redis=True,
            auth_required=False,
            status="open_no_auth",
        )
        ctx = SimpleNamespace(lifecycle_state=state, args=SimpleNamespace(show_keys=True, dump=False, defcreds=False))
        record = actions.redis_data_hook(ctx, AuditRecord.from_mapping({"status": "open_no_auth"})).to_dict()
        actions.close_redis_lifecycle_state(state)
    else:
        record = actions._audit_redis_host("qa.invalid", 6379, 1, 0, None, None, False, True, False, None)
    assert record["keys"] == ([] if completed_page else None)
    assert record["key_count"] == (None if count_denied else 6)
    assert record["key_count_error"] == ("NOPERM DBSIZE is denied" if count_denied else None)
    assert "x" * 500 in str(record["error"])
    if count_denied:
        assert "NOPERM" in str(record["error"])


def test_successful_retry_uses_latest_catalogue_without_stale_keys(monkeypatch: Any) -> None:
    state = actions.RedisAuditLifecycleState(
        "qa.invalid",
        6379,
        1,
        1,
        False,
        None,
        time.monotonic(),
        sock=ScriptedSocket("eof"),
        is_redis=True,
        auth_required=False,
        status="open_no_auth",
    )
    new_sock = ScriptedSocket("eof")

    def send(sock: Any, *parts: Any) -> tuple[str, Any]:
        if sock is new_sock and parts[0] == "SCAN":
            return "array", ["0", [b"qa:new"]]
        return sock.command(*parts)

    monkeypatch.setattr(actions, "_open_redis_socket", lambda *_a, **_k: new_sock)
    monkeypatch.setattr(actions, "_send_cmd", send)
    monkeypatch.setattr(actions.time, "sleep", lambda _delay: None)
    ctx = SimpleNamespace(lifecycle_state=state, args=SimpleNamespace(show_keys=True, dump=False, defcreds=False))
    record = actions.redis_data_hook(ctx, AuditRecord.from_mapping({"status": "open_no_auth"})).to_dict()
    assert record["keys"] == ["qa:new"] and record["error"] is None
    actions.close_redis_lifecycle_state(state)


def test_scan_retry_restores_actor_and_does_not_share_completed_keys(monkeypatch: Any) -> None:
    actors = []
    monkeypatch.setattr(actions, "_check_provided_credentials", lambda s, u, p: (actors.append((u, p)) or True, None))
    monkeypatch.setattr(actions, "_send_cmd", lambda s, *parts: s.command(*parts))
    monkeypatch.setattr(actions.time, "sleep", lambda _delay: None)
    monkeypatch.setattr(actions, "_open_redis_socket", lambda *_a, **_k: ScriptedSocket("eof"))
    records = []
    for host, user in [("first.invalid", "reader"), ("second.invalid", "other")]:
        state = actions.RedisAuditLifecycleState(
            host,
            6379,
            1,
            1,
            False,
            None,
            time.monotonic(),
            sock=ScriptedSocket("eof"),
            is_redis=True,
            auth_required=True,
            status="valid_credentials",
            active_username=user,
            active_password="secret",
            active_source="provided",
            provided_credentials=True,
            provided_username=user,
            provided_password="secret",
            provided_credentials_ok=True,
        )
        ctx = SimpleNamespace(lifecycle_state=state, args=SimpleNamespace(show_keys=True, dump=False, defcreds=False))
        records.append(
            actions.redis_data_hook(ctx, AuditRecord.from_mapping({"status": "valid_credentials"})).to_dict()
        )
        actions.close_redis_lifecycle_state(state)
    assert actors == [("reader", "secret"), ("other", "secret")]
    assert records[0]["host"] != records[1]["host"]
    assert [r["provided_username"] for r in records] == ["reader", "other"]
    assert all(r["provided_credentials_ok"] is True and r["keys"] == ["qa:first", "данные"] for r in records)


def test_explicit_key_limit_does_not_fetch_the_faulting_next_page(monkeypatch: Any) -> None:
    sock = ScriptedSocket("eof")
    monkeypatch.setattr(actions, "_send_cmd", lambda s, *parts: s.command(*parts))
    assert actions._scan_redis_keys(sock, limit=1) == (["qa:first"], None)
    assert sock.scan_calls == 1


def test_partial_scan_txt_keeps_confirmed_auth_and_marks_incomplete_keys() -> None:
    record = {
        "host": "qa.invalid",
        "port": 6379,
        "is_redis": True,
        "status": "valid_credentials",
        "auth_required": True,
        "provided_credentials": True,
        "provided_credentials_ok": True,
        "provided_username": "reader",
        "provided_password": "secret",
        "key_count": 6,
        "show_keys": True,
        "keys": ["qa:first"],
        "keys_error": "unexpected EOF",
        "error": "unexpected EOF",
    }
    assert "[+] reader:secret (keys:6)" in actions._format_record(record, "txt")
    lines = actions._format_keys_detail_records(record, "txt")
    assert any("Keys Enumeration (status:partial)" in line for line in lines)
    assert any(line.endswith(" qa:first") for line in lines)
    assert "unexpected EOF" not in "\n".join(lines)


@pytest.mark.parametrize("keys", [None, []])
def test_partial_scan_without_keys_still_has_partial_heading(keys: Any) -> None:
    lines = actions._format_keys_detail_records(
        {"host": "qa.invalid", "port": 6379, "show_keys": True, "keys": keys, "keys_error": "EOF"}, "txt"
    )
    assert len(lines) == 1 and "Keys Enumeration (status:partial)" in lines[0]


def test_partial_scan_heading_uses_airflow_unknown_palette(capsys: Any) -> None:
    from redposture_core.console import Console

    line = "REDIS\tqa.invalid\t6379\t [*] Keys Enumeration (status:partial)"
    console = Console(no_color=False)
    assert actions._render_colored_redis_line(console, line)
    rendered = capsys.readouterr().out
    assert "\x1b[1;38;5;208mstatus:partial" in rendered
    assert "\x1b[1;97mKeys Enumeration" in rendered

    assert actions._render_colored_redis_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out


@pytest.mark.parametrize("keys", [None, []])
def test_legacy_json_details_preserve_unread_vs_empty_partial(keys: Any) -> None:
    import json

    record = {"host": "qa.invalid", "port": 6379, "show_keys": True, "keys": keys, "keys_error": "EOF"}
    lines = actions._format_keys_detail_records(record, "json")
    assert len(lines) == 1
    detail = json.loads(lines[0])
    assert detail["keys"] == keys and detail["keys_error"] == "EOF" and detail["status"] == "partial"
    assert "\x1b" not in lines[0]
