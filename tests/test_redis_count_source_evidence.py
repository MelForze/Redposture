"""A limited/partial listing is not a replacement for a denied DB total."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from redposture_core.modules.redis import actions


@pytest.mark.parametrize("route", ["lifecycle", "legacy"])
@pytest.mark.parametrize("reader", ["scan", "dump"])
@pytest.mark.parametrize("ending", ["limited", "partial"])
def test_limited_or_partial_listing_cannot_supply_a_denied_dbsize(
    monkeypatch: Any, route: str, reader: str, ending: str
) -> None:
    class Socket:
        def __enter__(self) -> Any:
            return self

        def __exit__(self, *_a: Any) -> None:
            pass

    denied = "NOPERM this user has no permissions to run DBSIZE"
    failure = "listing interrupted after one object" if ending == "partial" else None
    monkeypatch.setattr(actions, "_open_redis_socket", lambda *_a, **_k: Socket())
    monkeypatch.setattr(actions, "_send_cmd", lambda *_a: ("error", "NOAUTH Authentication required."))
    monkeypatch.setattr(actions, "_check_provided_credentials", lambda *_a, **_k: (True, None))
    monkeypatch.setattr(actions, "_count_redis_keys", lambda *_a: (None, denied))
    monkeypatch.setattr(actions, "_scan_redis_keys", lambda *_a, **_k: (["qa:one"], failure))
    monkeypatch.setattr(
        actions,
        "_stream_dump_redis_keys",
        lambda *_a, **_k: ([{"key": "qa:one", "value": "one", "error": None}], failure),
    )
    limit = 1 if ending == "limited" else None
    if route == "lifecycle":
        state = actions.RedisAuditLifecycleState(
            "qa.invalid",
            6379,
            1,
            0,
            False,
            None,
            time.monotonic(),
            sock=Socket(),
            is_redis=True,
            auth_required=True,
            status="valid_credentials",
            show_keys=reader == "scan",
            show_keys_limit=limit,
            dump_keys=reader == "dump",
            dump_keys_limit=limit,
        )
        actions._redis_collect_lifecycle_data_once(state, dump_batch=1, dump_delay=0)
        assert state.keys == ["qa:one"]
        assert state.key_count_error == denied
        assert state.key_count is None
    else:
        record = actions._audit_redis_host(
            "qa.invalid",
            6379,
            1,
            0,
            "reader",
            "secret",
            False,
            reader == "scan",
            reader == "dump",
            None,
            show_keys_limit=limit,
            dump_keys_limit=limit,
            dump_batch=1,
            dump_delay=0,
        )
        assert record["status"] == "valid_credentials" and record["provided_credentials_ok"] is True
        assert record["keys"] == ["qa:one"] and denied in record["error"]
        assert record["key_count"] is None


@pytest.mark.parametrize("value", [0, 3, -1])
def test_dbsize_wire_integer_requires_a_nonnegative_count(value: int) -> None:
    class Socket:
        payload = f":{value}\r\n".encode()

        def sendall(self, _data: bytes) -> None:
            pass

        def recv(self, count: int) -> bytes:
            data, self.payload = self.payload[:count], self.payload[count:]
            return data

    count, error = actions._count_redis_keys(Socket())
    if value >= 0:
        assert count == value and error is None
    else:
        assert count is None and str(value) in str(error)


@pytest.mark.parametrize("route", ["lifecycle", "legacy"])
@pytest.mark.parametrize("reader", ["scan", "dump"])
@pytest.mark.parametrize("total", [0, 6])
def test_completed_dbsize_is_preserved_independently_of_listing_length(
    monkeypatch: Any, route: str, reader: str, total: int
) -> None:
    class Socket:
        def __enter__(self) -> Any:
            return self

        def __exit__(self, *_a: Any) -> None:
            pass

    keys = ["qa:one"] if total else []
    entries = [{"key": "qa:one", "value": "one", "error": None}] if total else []
    monkeypatch.setattr(actions, "_open_redis_socket", lambda *_a, **_k: Socket())
    monkeypatch.setattr(actions, "_send_cmd", lambda *_a: ("error", "NOAUTH Authentication required."))
    monkeypatch.setattr(actions, "_check_provided_credentials", lambda *_a, **_k: (True, None))
    monkeypatch.setattr(actions, "_count_redis_keys", lambda *_a: (total, None))
    monkeypatch.setattr(actions, "_scan_redis_keys", lambda *_a, **_k: (keys, "listing interrupted"))
    monkeypatch.setattr(actions, "_stream_dump_redis_keys", lambda *_a, **_k: (entries, "listing interrupted"))
    if route == "lifecycle":
        state = actions.RedisAuditLifecycleState(
            "qa.invalid",
            6379,
            1,
            0,
            False,
            None,
            time.monotonic(),
            sock=Socket(),
            is_redis=True,
            auth_required=True,
            status="valid_credentials",
            show_keys=reader == "scan",
            show_keys_limit=1,
            dump_keys=reader == "dump",
            dump_keys_limit=1,
        )
        actions._redis_collect_lifecycle_data_once(state, dump_batch=1, dump_delay=0)
        assert state.key_count == total and state.key_count_error is None
        assert state.keys == keys and "listing interrupted" in str(state.error)
    else:
        record = actions._audit_redis_host(
            "qa.invalid",
            6379,
            1,
            0,
            "reader",
            "secret",
            False,
            reader == "scan",
            reader == "dump",
            None,
            show_keys_limit=1,
            dump_keys_limit=1,
            dump_batch=1,
            dump_delay=0,
        )
        assert record["key_count"] == total and record["key_count_error"] is None
        assert record["keys"] == keys and "listing interrupted" in str(record["error"])


@pytest.mark.parametrize("fmt", ["txt", "json"])
@pytest.mark.parametrize("reader", ["scan", "dump"])
def test_cli_unknown_total_keeps_requested_listing_and_count_cause(
    monkeypatch: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str], fmt: str, reader: str
) -> None:
    from redposture_core import cli
    from tests.test_authenticated_implementations import REDIS

    class Socket:
        closed = False

        def close(self) -> None:
            self.closed = True

        def gettimeout(self) -> float:
            return 1

        def settimeout(self, _value: float) -> None:
            pass

    sockets = []

    def connect(*_a: Any, **_k: Any) -> Any:
        sock = Socket()
        sockets.append(sock)
        return sock

    reason = "NOPERM DBSIZE unavailable " + "x" * 700

    def send(_sock: Any, *parts: Any) -> Any:
        if parts == ("PING",):
            return "error", "NOAUTH Authentication required."
        if parts[0] == "AUTH":
            return "simple", "OK"
        if parts == ("INFO", "SERVER"):
            return "bulk", REDIS
        if parts == ("DBSIZE",):
            return "error", reason
        if parts[0] == "SCAN":
            return "array", [b"0", [b"qa:one", b"qa:two"]]
        if parts[0] == "TYPE":
            return "simple", "string"
        if parts[0] == "GET":
            return "bulk", b"full value"
        raise AssertionError(parts)

    monkeypatch.setattr(actions, "_open_redis_socket", connect)
    monkeypatch.setattr(actions, "_send_cmd", send)
    output = tmp_path / (reader + "." + fmt)
    flag = "--show-keys" if reader == "scan" else "--dump"
    assert (
        cli.main(
            [
                "redis",
                "-t",
                "127.0.0.1:16379",
                "-u",
                "reader",
                "-p",
                "secret",
                flag,
                "1",
                "-r",
                "0",
                "-w",
                "1",
                "--no-color",
                "--debug",
                "-f",
                fmt,
                "-o",
                str(output),
            ]
        )
        == 0
    )
    saved = output.read_text()
    stdout = capsys.readouterr().out
    assert "\x1b" not in saved + stdout and reason in stdout
    assert all(sock.closed for sock in sockets)
    if fmt == "json":
        record = json.loads(saved)
        assert record["provided_credentials_ok"] is True and record["key_count"] is None
        assert record["key_count_error"] == reason and record["keys"] == ["qa:one"]
        if reader == "dump":
            assert record["key_value_entries"][0]["value"] == "full value"
    else:
        assert "[+] reader:secret (keys:unknown)" in saved and "qa:one" in saved
        assert "(keys:1)" not in saved


def test_unknown_total_and_dbsize_reason_palette(capsys: pytest.CaptureFixture[str]) -> None:
    from redposture_core.console import Console

    record = {
        "host": "qa.invalid",
        "port": 6379,
        "status": "valid_credentials",
        "provided_username": "reader",
        "provided_password": "secret",
        "key_count": None,
        "key_count_error": "NOPERM DBSIZE denied",
    }
    record["attempted_credentials"] = [
        {
            "username": "reader",
            "password": "secret",
            "status": "valid_credentials",
            "key_count": None,
            "key_count_error": "NOPERM DBSIZE denied",
        },
        {"username": "reader", "password": "wrong", "status": "auth_required"},
    ]
    line = actions._format_credential_attempts_records(record, "txt")[0]
    assert actions._render_colored_redis_line(Console(no_color=False), line)
    coloured = capsys.readouterr().out
    assert "\x1b[1;38;5;208mkeys:unknown" in coloured
    assert "\x1b[1;38;5;208mDBSIZE:NOPERM DBSIZE denied" in coloured
    assert actions._render_colored_redis_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out + actions._format_record(record, "json")
