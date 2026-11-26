"""AUTH command errors are not evidence that a submitted secret is invalid."""

from __future__ import annotations

import json
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.modules.redis import actions
from redposture_core.stage_runtime import AuditCredentialRun


@pytest.mark.parametrize("with_username", [False, True])
@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        (("simple", "OK"), True),
        (("error", "WRONGPASS invalid username-password pair or user is disabled."), False),
        (("error", "ERR invalid password"), False),
        (("error", "NOPERM this user has no permissions to run the 'auth' command"), None),
        (("error", "LOADING Redis is loading the dataset in memory"), None),
        (("error", "ERR AUTH called without any password configured"), None),
        (("error", "ERR unknown command 'AUTH'"), None),
        (("integer", 1), None),
        (("bulk", b"OK"), None),
    ],
)
def test_auth_requires_a_complete_command_specific_verdict(
    monkeypatch: Any, with_username: bool, reply: tuple[str, Any], expected: bool | None
) -> None:
    calls = []

    def send(_sock: Any, *parts: Any) -> tuple[str, Any]:
        calls.append(parts)
        return reply

    monkeypatch.setattr(actions, "_send_cmd", send)
    result, reason = (
        actions._auth_with_user_password(object(), "reader", "secret")
        if with_username
        else actions._auth_with_password(object(), "secret")
    )
    assert result is expected
    assert calls == [("AUTH", "reader", "secret") if with_username else ("AUTH", "secret")]
    if expected is not True:
        assert str(reply[1]) in str(reason)


@pytest.mark.parametrize("source", ["provided", "default"])
def test_native_auth_unknown_keeps_detected_service_and_full_reason(monkeypatch: Any, source: str) -> None:
    reason = "NOPERM AUTH verifier unavailable " + "x" * 700
    state = actions.RedisAuditLifecycleState(
        "qa.invalid",
        6379,
        1,
        0,
        False,
        None,
        time.monotonic(),
        sock=object(),
        is_redis=True,
        auth_required=True,
        status="auth_required",
    )
    for name in ["_check_provided_credentials", "_check_default_credentials"]:
        monkeypatch.setattr(actions, name, lambda *_a, **_k: (None, reason))
    monkeypatch.setattr(
        actions,
        "_capture_authenticated_redis_identity",
        lambda *_a, **_k: pytest.fail("unknown secret cannot collect authenticated metadata"),
    )
    monkeypatch.setattr(actions, "_count_redis_keys", lambda *_a, **_k: pytest.fail("unknown secret cannot query data"))
    ctx = SimpleNamespace(
        lifecycle_state=state,
        args=SimpleNamespace(defcreds=True),
        credential=AuditCredentialRun(username="reader", password="secret", source=source),
    )
    detected = AuditRecord(
        host="qa.invalid",
        port=6379,
        module="redis",
        service="redis",
        status="auth_required",
        auth_required=True,
        extra={"is_redis": True},
    )
    record = actions.redis_auth_hook(ctx, detected)
    payload = record.to_dict()
    assert payload["is_redis"] is True and payload["auth_required"] is True
    assert payload["default_credentials" if source == "default" else "provided_credentials_ok"] is None
    assert payload["credential_verification_status"] == "unverified"
    assert payload["credential_verification_reason"] == reason
    assert "x" * 700 in json.dumps(payload)
    assert state.active_source == "anonymous"


@pytest.mark.parametrize("status", ["fail", "verification_unavailable", "skipped"])
def test_attempt_unknown_is_not_rendered_as_wrong_password(status: str) -> None:
    record = {
        "host": "qa.invalid",
        "port": 6379,
        "attempted_credentials": [
            {
                "username": "reader",
                "password": "secret",
                "status": status,
                "credential_verification_status": "unverified",
            },
            {
                "username": "reader",
                "password": "wrong",
                "status": "auth_required",
                "credential_verification_status": "rejected",
            },
        ],
    }
    lines = actions._format_credential_attempts_records(record, "txt")
    assert "[*] reader:secret" in lines[0] and "unverified" in lines[0]
    assert "[-] reader:secret" not in lines[0] and "[-] reader:wrong" in lines[1]


def test_auth_transport_failure_does_not_skip_the_next_candidate(monkeypatch: Any) -> None:
    state = actions.RedisAuditLifecycleState(
        "qa.invalid",
        6379,
        1,
        0,
        False,
        None,
        time.monotonic(),
        sock=object(),
        is_redis=True,
        auth_required=True,
        status="auth_required",
    )
    calls = []

    def authenticate(_sock: Any, username: str, *_a: Any, **_k: Any) -> Any:
        calls.append(username)
        if username == "first":
            raise TimeoutError("AUTH timed out before a verdict")
        return False, "WRONGPASS invalid username-password pair"

    monkeypatch.setattr(actions, "_check_provided_credentials", authenticate)
    monkeypatch.setattr(actions, "_open_redis_lifecycle_socket", lambda s: setattr(s, "sock", object()))
    detected = AuditRecord.from_mapping({"host": "qa.invalid", "port": 6379, "is_redis": True, "auth_required": True})
    records = []
    for username in ["first", "second"]:
        ctx = SimpleNamespace(
            lifecycle_state=state,
            args=SimpleNamespace(defcreds=True),
            credential=AuditCredentialRun(username=username, password="secret", source="provided"),
        )
        records.append(actions.redis_auth_hook(ctx, detected).to_dict())
    assert calls == ["first", "second"]
    assert records[0]["provided_credentials_ok"] is None
    assert records[0]["credential_verification_status"] == "unverified"
    assert records[1]["provided_credentials_ok"] is False
    assert records[1].get("credential_verification_status") != "unverified"
    assert all(r["is_redis"] is True for r in records)


@pytest.mark.parametrize("source", ["provided", "default"])
@pytest.mark.parametrize("open_service", [False, True])
@pytest.mark.parametrize("transport_error", [False, True])
def test_legacy_auth_unknown_is_not_false_and_cannot_read_data(
    monkeypatch: Any, source: str, open_service: bool, transport_error: bool
) -> None:
    class Socket:
        def __enter__(self) -> Any:
            return self

        def __exit__(self, *_a: Any) -> None:
            pass

    monkeypatch.setattr(actions, "_open_redis_socket", lambda *_a, **_k: Socket())
    monkeypatch.setattr(
        actions,
        "_send_cmd",
        lambda *_a: ("simple", "PONG") if open_service else ("error", "NOAUTH Authentication required."),
    )

    def unavailable(*_a: Any, **_k: Any) -> Any:
        if transport_error:
            raise TimeoutError("ERR AUTH unavailable")
        return None, "ERR AUTH unavailable"

    for name in ["_check_provided_credentials", "_check_default_credentials"]:
        monkeypatch.setattr(actions, name, unavailable)
    monkeypatch.setattr(actions, "_count_redis_keys", lambda *_a: pytest.fail("unverified actor cannot count keys"))
    record = actions._audit_redis_host(
        "qa.invalid",
        6379,
        1,
        0,
        None,
        None,
        False,
        False,
        False,
        None,
        credential_candidates=[{"username": "reader", "password": "secret", "source": source}],
    )
    assert record["is_redis"] is True and record["auth_required"] is (not open_service)
    assert record["default_credentials" if source == "default" else "provided_credentials_ok"] is None
    assert record["credential_verification_status"] == "unverified"
    assert "[*]" in actions._format_record(record, "txt")
    assert "[-]" not in actions._format_record(record, "txt")


def test_selected_success_does_not_inherit_later_unverified_auth(monkeypatch: Any) -> None:
    state = actions.RedisAuditLifecycleState(
        "qa.invalid",
        6379,
        1,
        0,
        False,
        None,
        time.monotonic(),
        sock=object(),
        is_redis=True,
        auth_required=True,
        status="auth_required",
    )
    monkeypatch.setattr(actions, "_open_redis_lifecycle_socket", lambda s: setattr(s, "sock", object()))
    monkeypatch.setattr(
        actions,
        "_check_provided_credentials",
        lambda _s, user, *_a, **_k: (True, None) if user == "reader" else (None, "unavailable for second actor"),
    )
    monkeypatch.setattr(actions, "_count_redis_keys", lambda *_a: (4, None))
    owners = []

    def collect(s: Any, **_kw: Any) -> None:
        owners.append(s.active_username)
        s.key_count = 4

    monkeypatch.setattr(actions, "_redis_collect_lifecycle_data_once", collect)
    detected = AuditRecord.from_mapping({"host": "qa.invalid", "port": 6379, "is_redis": True, "auth_required": True})
    args = SimpleNamespace(defcreds=True)
    ctx = SimpleNamespace(
        lifecycle_state=state,
        args=args,
        credential=AuditCredentialRun(username="reader", password="secret", source="provided"),
    )
    first = actions.redis_auth_hook(ctx, detected)
    second_ctx = SimpleNamespace(
        lifecycle_state=state,
        args=args,
        credential=AuditCredentialRun(username="other", password="other", source="provided"),
    )
    second = actions.redis_auth_hook(second_ctx, detected)
    assert second.extra["credential_verification_status"] == "unverified"
    data = actions.redis_data_hook(ctx, first).to_dict()
    assert data["provided_credentials_ok"] is True and data["key_count"] == 4
    assert data.get("credential_verification_status") != "unverified"
    assert owners == ["reader"] and "[+] reader:secret" in actions._format_record(data, "txt")


@pytest.mark.parametrize("source", ["provided", "default"])
def test_unavailable_reauthentication_is_not_explicit_rejection(monkeypatch: Any, source: str) -> None:
    state = actions.RedisAuditLifecycleState("qa.invalid", 6379, 1, 0, False, None, time.monotonic())
    state.active_source, state.active_username, state.active_password = source, "reader", "secret"
    for name in ["_check_provided_credentials", "_check_default_credentials"]:
        monkeypatch.setattr(actions, name, lambda *_a, **_k: (None, "AUTH retry incomplete"))
    with pytest.raises(ConnectionError, match="AUTH retry incomplete"):
        actions._redis_reauthenticate_lifecycle_state(state)


def test_unverified_pair_palette_and_saved_forms(capsys: pytest.CaptureFixture[str]) -> None:
    from redposture_core.console import Console

    record = {
        "host": "qa.invalid",
        "port": 6379,
        "status": "verification_unavailable",
        "provided_username": "reader",
        "provided_password": "secret",
        "credential_verification_status": "unverified",
        "credential_verification_reason": "full reason " + "x" * 700,
    }
    line = actions._format_record(record, "txt")
    assert "[*] reader:secret (unverified: auth unavailable)" in line
    assert actions._render_colored_redis_line(Console(no_color=False), line)
    assert "\x1b[1;38;5;208munverified: auth unavailable" in capsys.readouterr().out
    assert actions._render_colored_redis_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out + actions._format_record(record, "json")
    assert "x" * 700 in actions._format_record(record, "json")


@pytest.mark.parametrize("fmt", ["txt", "json"])
@pytest.mark.parametrize("fault", ["timeout", "unavailable"])
def test_cli_exhaustive_sweep_keeps_each_pair_after_early_auth_failure(
    monkeypatch: Any, tmp_path: Path, capsys: pytest.CaptureFixture[str], fmt: str, fault: str
) -> None:
    from redposture_core import cli
    from tests.test_authenticated_implementations import REDIS

    class Socket:
        user: str | None = None
        closed = False

        def close(self) -> None:
            self.closed = True

        def gettimeout(self) -> float:
            return 1

        def settimeout(self, _value: float) -> None:
            pass

    sockets = []

    def connect(*_a: Any, **_k: Any) -> Socket:
        sock = Socket()
        sockets.append(sock)
        return sock

    expected = sorted(actions._REDIS_DEFAULT_CREDENTIALS)
    first = expected[0]
    calls = []
    reason = "AUTH verifier incomplete " + "x" * 700

    def send(sock: Any, *parts: Any) -> tuple[str, Any]:
        sock = getattr(sock, "sock", sock)
        if parts == ("PING",):
            return "error", "NOAUTH Authentication required."
        if parts[0] == "AUTH":
            pair = tuple(parts[1:])
            calls.append(pair)
            if pair == first:
                if fault == "timeout":
                    raise TimeoutError(reason)
                return "error", reason
            if pair in {("default", "password"), ("dev", "dev")}:
                sock.user = pair[0]
                return "simple", "OK"
            return "error", "WRONGPASS invalid username-password pair or user is disabled."
        if parts == ("INFO", "SERVER"):
            return ("bulk", REDIS) if sock.user == "default" else ("error", "NOPERM INFO denied")
        if parts == ("DBSIZE",):
            return ("integer", 3) if sock.user == "default" else ("error", "NOPERM DBSIZE denied")
        raise AssertionError(parts)

    monkeypatch.setattr(actions, "_open_redis_socket", connect)
    monkeypatch.setattr(actions, "_send_cmd", send)
    output = tmp_path / ("sweep." + fmt)
    assert (
        cli.main(
            [
                "redis",
                "-t",
                "127.0.0.1:16379",
                "--defcreds",
                "--timeout",
                "1",
                "-r",
                "0",
                "-w",
                "1",
                "--debug",
                "--no-color",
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
    assert calls == expected and all(sock.closed for sock in sockets)
    assert "\x1b" not in saved + stdout
    assert reason in stdout
    if fmt == "json":
        record = json.loads(saved)
        attempts = record["attempted_credentials"]
        assert [(r["username"], r["password"]) for r in attempts] == expected
        assert attempts[0]["credential_verification_status"] == "unverified"
        assert attempts[0]["credential_verification_reason"] == reason
        for pair in [("default", "password"), ("dev", "dev")]:
            row = attempts[expected.index(pair)]
            assert row["status"] == "weak_default_creds" and row.get("credential_verification_status") != "unverified"
            assert row["key_count"] == (3 if pair[0] == "default" else None)
        assert record["effective_username"] == "default" and record["key_count"] == 3
        assert record.get("credential_verification_status") != "unverified"
    else:
        assert f"[*] {first[0]}:{first[1]} (unverified: auth unavailable)" in saved
        assert "[+] default:password (keys:3)" in saved and "[+] dev:dev (keys:unknown)" in saved


def test_default_actor_data_does_not_claim_a_provided_pair_was_verified(monkeypatch: Any) -> None:
    state = actions.RedisAuditLifecycleState(
        "qa.invalid",
        6379,
        1,
        0,
        False,
        None,
        time.monotonic(),
        sock=object(),
        selected_sock=object(),
        is_redis=True,
        auth_required=True,
        status="weak_default_creds",
        default_credentials=True,
    )
    ctx = SimpleNamespace(
        lifecycle_state=state,
        args=SimpleNamespace(defcreds=True),
        credential=AuditCredentialRun(username="default", password="password", source="default"),
    )
    authenticated = actions._redis_lifecycle_record(state, include_data=False)
    monkeypatch.setattr(actions, "_redis_collect_lifecycle_data_once", lambda *_a, **_k: None)
    payload = actions.redis_data_hook(ctx, authenticated).to_dict()
    assert payload["default_credentials"] is True and payload["provided_credentials"] is False
    assert payload["provided_credentials_ok"] is None


def test_wrong_pair_on_open_server_is_not_a_connection_failure() -> None:
    record = {
        "host": "qa.invalid",
        "port": 6379,
        "status": "invalid_credentials_anonymous",
        "auth_required": False,
        "provided_credentials": True,
        "provided_username": "missing",
        "provided_password": "wrong",
        "provided_credentials_ok": False,
        "key_count": 3,
    }
    line = actions._format_record(record, "txt")
    assert "[-] missing:wrong" in line and "connection failed" not in line
    assert "keys:" not in line, "anonymous DBSIZE is not a rejected pair's capability"
