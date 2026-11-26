"""A failed database listing is neither public access nor a rejected identity."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any

import pytest
from pymongo.errors import OperationFailure

from redposture_core.console import Console
from redposture_core.modules.mongodb import actions, async_detect

HELLO = {"ok": 1, "isWritablePrimary": True, "minWireVersion": 0, "maxWireVersion": 21}
OUTCOMES = ["empty", "visible", "denied", "timeout", "reset", "coded_timeout"]


def _listing(outcome: str) -> list[str]:
    if outcome == "denied":
        raise OperationFailure("request rejected", code=13)
    if outcome == "timeout":
        raise TimeoutError("timed out reading listDatabases")
    if outcome == "reset":
        raise ConnectionResetError("metadata connection reset")
    if outcome == "coded_timeout":
        # The structured code wins over misleading words in the message.
        raise OperationFailure("not authorized until the timeout ends", code=50)
    return [] if outcome == "empty" else ["app"]


def _expected(outcome: str) -> tuple[bool | None, bool | None, int | None]:
    if outcome in {"empty", "visible"}:
        return False, True, 0 if outcome == "empty" else 1
    if outcome == "denied":
        return True, False, None
    return None, None, None


def _sync(monkeypatch: Any, anonymous: str, candidate: str | None = None, *, rejected: bool = False):
    calls: list[tuple[str | None, str]] = []
    closed: list[str | None] = []

    class Client:
        def __init__(self, username: str | None) -> None:
            self.username = username
            self.client = self

        def hello(self) -> dict[str, Any]:
            calls.append((self.username, "hello"))
            return HELLO

        def server_info(self) -> dict[str, str]:
            calls.append((self.username, "buildInfo"))
            return {"version": "7.0.43"}

        def list_database_names(self) -> list[str]:
            calls.append((self.username, "listDatabases"))
            return _listing(anonymous if self.username is None else str(candidate))

        def count_collection_names(self, database: str) -> int:
            assert self.username == "reader" and database == "app"
            calls.append((self.username, "listCollections"))
            return 2

        def run_command(self, database: str, command: dict[str, int]) -> dict[str, Any]:
            assert database == "admin" and command == {"connectionStatus": 1}
            calls.append((self.username, "connectionStatus"))
            if rejected:
                raise OperationFailure("candidate rejected", code=18)
            return {"authInfo": {"authenticatedUsers": [{"user": self.username, "db": "admin"}]}}

        def close(self) -> None:
            closed.append(self.username)

    def open_client(_host: str, _port: int, _timeout: float, **options: Any) -> Client:
        return Client(options.get("username"))

    monkeypatch.setattr(actions, "_open_client", open_client)
    monkeypatch.setattr(actions, "_open_metadata_client", open_client)
    record = actions._audit_mongodb_host(
        "127.0.0.1",
        27017,
        timeout=1.0,
        retries=0,
        credential_candidates=[]
        if candidate is None
        else [{"username": "reader", "password": "secret", "default": False}],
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
    )
    return record, calls, closed


@pytest.mark.parametrize("outcome", OUTCOMES)
def test_anonymous_list_failure_has_same_unknown_state_in_sync_and_native(monkeypatch, outcome):
    with monkeypatch.context() as sync_patch:
        sync, sync_calls, closed = _sync(sync_patch, outcome)
    calls = []

    class Native:
        async def hello(self):
            calls.append((None, "hello"))
            return HELLO

        async def server_info(self):
            calls.append((None, "buildInfo"))
            return {"version": "7.0.43"}

        async def list_database_names(self):
            calls.append((None, "listDatabases"))
            return _listing(outcome)

        async def close(self):
            calls.append((None, "close"))

    monkeypatch.setattr(async_detect, "open_client", lambda *_args, **_kwargs: Native())
    ctx = SimpleNamespace(
        host="127.0.0.1", port=27017, args=SimpleNamespace(timeout=1, retries=0), lifecycle_state=None, debug_emit=None
    )
    native = asyncio.run(async_detect.detect(ctx, None)).to_dict()
    required, access, count = _expected(outcome)
    for record in (sync, native):
        assert record["is_mongodb"] is True and record["hello"] == HELLO
        assert record["auth_required"] is required
        assert record["capabilities"]["can_list_databases"] is access
        assert record["database_count"] == count
        assert record["credential_state"] is None and record["provided_credentials_ok"] is None
        if required is None:
            assert record["auth_required_error"] == record["error"]
        else:
            assert record.get("auth_required_error") is None
    assert calls == sync_calls + [(None, "close")]
    assert closed == [None]
    assert sync_calls == [(None, "hello"), (None, "buildInfo"), (None, "listDatabases")]


@pytest.mark.parametrize("anonymous", OUTCOMES)
@pytest.mark.parametrize("candidate", ["empty", "visible", "denied", "timeout"])
def test_successful_candidate_does_not_rewrite_anonymous_auth_policy(monkeypatch, anonymous, candidate):
    record, calls, closed = _sync(monkeypatch, anonymous, candidate)
    assert record["status"] == "valid_credentials"
    assert record["provided_credentials_ok"] is True and record["credential_state"] == "valid"
    assert record["credential_attempts"][0]["credential_state"] == "valid"
    assert record["auth_required"] is _expected(anonymous)[0]
    assert record["capabilities"]["can_list_databases"] is _expected(candidate)[1]
    assert record["database_count"] == _expected(candidate)[2]
    own = record["credential_attempts"][0]["credential_capabilities"]
    assert record["credential_capabilities"] == own
    assert own["database_count"] == _expected(candidate)[2]
    assert own["collection_count"] == (2 if candidate == "visible" else 0 if candidate == "empty" else None)
    if _expected(anonymous)[0] is None:
        assert record["auth_required_error"]
    else:
        assert record.get("auth_required_error") is None
    assert calls.count((None, "listDatabases")) == 1
    assert calls.count(("reader", "listDatabases")) == 2
    assert calls.count(("reader", "connectionStatus")) == 1
    assert calls.count(("reader", "listCollections")) == (1 if candidate == "visible" else 0)
    assert sorted(closed, key=str) == [None, "reader"]


@pytest.mark.parametrize("anonymous", ["timeout", "reset", "coded_timeout"])
def test_rejected_candidate_does_not_turn_failed_anonymous_listing_into_auth_policy(monkeypatch, anonymous):
    record, calls, closed = _sync(monkeypatch, anonymous, "visible", rejected=True)
    assert record["provided_credentials_ok"] is False and record["credential_state"] == "invalid"
    assert record["auth_required"] is None
    assert record["capabilities"]["can_list_databases"] is None
    assert record["database_count"] is None
    assert record["auth_required_error"]
    assert calls.count((None, "listDatabases")) == 1
    assert calls.count(("reader", "listDatabases")) == 0
    assert sorted(closed, key=str) == [None, "reader"]


def test_unknown_auth_keeps_full_listing_reason_in_json_and_plain_detection(monkeypatch):
    message = "catalogue unavailable " + "x" * 500

    def failure(_outcome):
        raise RuntimeError(message)

    monkeypatch.setattr(f"{__name__}._listing", failure)
    record, _, _ = _sync(monkeypatch, "reset")
    assert record["auth_required"] is None
    assert record["auth_required_error"] == message and record["error"] == message
    saved = json.loads(json.dumps(record))
    assert saved["auth_required_error"] == message
    assert "\x1b" not in json.dumps(record)
    line = actions._format_detect_record(record, "txt")
    assert "(auth required:unknown)" in line and "\x1b" not in line


@pytest.mark.parametrize("outcome,color", [("empty", "true_red"), ("denied", "bright_green"), ("timeout", "orange")])
def test_database_gate_colors_and_plain_storage_follow_airflow(monkeypatch, capsys, outcome, color):
    record, _, _ = _sync(monkeypatch, outcome)
    line = actions._format_detect_record(record, "txt")

    class Recording:
        def __init__(self) -> None:
            self.colors: list[tuple[str, str]] = []

        def _paint(self, text: str, color: str, _stream: Any) -> str:
            self.colors.append((text, color))
            return text

        def plain(self, _text: str) -> None:
            pass

    console = Recording()
    assert actions._render_colored_mongodb_line(console, line)
    assert any("auth required:" in text and painted == color for text, painted in console.colors)
    assert actions._render_colored_mongodb_line(Console(no_color=True), line)
    assert capsys.readouterr().out == line + "\n"
    assert "\x1b" not in line and "\x1b" not in json.dumps(record)
