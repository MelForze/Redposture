from __future__ import annotations

import argparse
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core import stage_mongodb as mongodb
from redposture_core.cli_args import parse_args
from redposture_core.console import Console
from redposture_core.modules.mongodb import actions as mongodb_actions
from redposture_core.modules.mongodb import policy as mongodb_policy
from redposture_core.storage_discovery import DiscoveryCollector
from tests.stage_runtime_helpers import run_module_targets_for_test


class _Cursor(list):
    def limit(self, value: int):
        return _Cursor(self[:value])


@pytest.mark.parametrize(
    "value,count,color",
    [(0, "0", 92), (3, "3", 196), (None, "unknown", 208), (False, "unknown", 208), (-1, "unknown", 208)],
)
def test_collection_document_count_does_not_coerce_invalid_values(value, count, color, capsys):
    lines = mongodb_actions._format_collections_detail_records(
        {"collections": [{"database": "example", "collection": "reports", "documents": value}]}, "txt"
    )
    assert lines[-1].endswith(f"example.reports (documents:{count})")
    assert "\x1b" not in lines[-1]
    assert mongodb_actions._render_colored_mongodb_line(Console(no_color=False), lines[-1])
    output = capsys.readouterr().out
    assert f"{color}mdocuments:{count}" in output
    assert mongodb_actions._render_colored_mongodb_line(Console(no_color=True), lines[-1])
    assert "\x1b" not in capsys.readouterr().out


def test_mongodb_discovery_scans_each_cursor_document_before_next_read() -> None:
    emitted: list[str] = []

    class Cursor:
        def limit(self, _value: int):
            return self

        def batch_size(self, _value: int):
            return self

        def __iter__(self):
            yield {"token": "glpat-abcdefghijklmnopqrst"}
            assert emitted, "first finding must be emitted before the second cursor item"
            yield {"note": "ordinary text"}

        def close(self):
            pass

    class Collection:
        def find(self, _query: object, _projection: object):
            return Cursor()

    class Database:
        def __getitem__(self, _collection: str):
            return Collection()

        def list_collection_names(self):
            return ["docs"]

        def command(self, command):
            assert command == {"getCmdLineOpts": 1}
            return {"ok": 1, "argv": [], "parsed": {}}

    class Raw:
        def __getitem__(self, _database: str):
            return Database()

    client = mongodb_actions.MongoAuditClient(Raw())
    ctx = SimpleNamespace(
        args=SimpleNamespace(discover_time=5, discover_max_bytes=1024),
        host="qa",
        port=27017,
        live_emit=lambda lines: emitted.extend(lines),
    )
    collector = DiscoveryCollector("mongodb", ctx, {"status": "open_no_auth"})
    result = mongodb_actions._collect_mongodb_data(
        client,
        database_names=["qa"],
        selected_database=None,
        collection_targets=[],
        collection_targets_by_database={},
        show_databases=False,
        show_collections=False,
        show_indexes=False,
        dump_documents=True,
        dump_limit=10,
        query_filter=None,
        projection=None,
        discovery_collector=collector,
    )
    assert result["content_discovery"]["status"] == "complete"
    findings = result["content_discovery"]["findings"]
    # Generic-field and provider evidence describe the same value at one
    # source, rather than two independently discovered secrets.
    assert len(findings) == 1
    assert findings[0]["type"] == "gitlab_token"
    assert findings[0]["value"] == "glpat-abcdefghijklmnopqrst"
    assert findings[0]["occurrence_count"] == 1
    assert len(findings[0]["locations"]) == 1
    assert len(result["documents"]) == 2


@pytest.mark.parametrize("server_order", [["service_tokens", "audit_events"], ["audit_events", "service_tokens"]])
def test_mongodb_discovery_uses_stable_collection_order_for_duplicate_values(server_order: list[str]) -> None:
    class Client:
        def list_collection_names(self, _database: str) -> list[str]:
            return server_order

        def find_documents(self, _database: str, _collection: str, **_kwargs: Any) -> list[dict[str, str]]:
            return [{"token": "glpat-abcdefghijklmnopqrst"}]

    ctx = SimpleNamespace(args=SimpleNamespace(discover_time=5), host="qa", port=27017)
    collector = DiscoveryCollector("mongodb", ctx, {"status": "open_no_auth"})
    result = mongodb_actions._collect_mongodb_data(
        Client(),
        database_names=["qa"],
        selected_database=None,
        collection_targets=[],
        collection_targets_by_database={},
        show_databases=False,
        show_collections=False,
        show_indexes=False,
        dump_documents=True,
        dump_limit=None,
        query_filter=None,
        projection=None,
        discovery_collector=collector,
    )
    findings = result["content_discovery"]["findings"]
    assert findings
    assert findings[0]["object_path"].startswith("$.database.qa.collection.audit_events")


@pytest.mark.parametrize(
    "message, expected",
    [
        ("operation exceeded time limit, code 130", "operation exceeded time limit, code 130"),
        ("server error code 131", "server error code 131"),
        ("code 1300 internal error", "code 1300 internal error"),
        ("server error code 180", "server error code 180"),
        ("server error code 13", "authentication required"),
        ("server error code 18", "authentication required"),
        ("Authentication failed.", "authentication required"),
    ],
)
def test_list_databases_preserves_non_auth_errors(message, expected):
    class FailingClient:
        def list_database_names(self):
            raise RuntimeError(message)

    assert mongodb_actions._try_list_databases(FailingClient()) == (None, expected)


class _ValidationConsole:
    def __init__(self) -> None:
        self.errors: list[str] = []

    def error(self, message: str) -> None:
        self.errors.append(message)


class _FakeCollection:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self.docs = docs

    def estimated_document_count(self) -> int:
        return len(self.docs)

    def count_documents(self, _query: dict[str, Any]) -> int:
        return len(self.docs)

    def list_indexes(self):
        return [{"name": "_id_"}, {"name": "role_1"}]

    def find(self, query: dict[str, Any], projection: dict[str, Any] | None = None):
        rows = self.docs
        if query:
            key, value = next(iter(query.items()))
            rows = [doc for doc in rows if doc.get(key) == value]
        if projection:
            include = {key for key, value in projection.items() if value}
            rows = [{key: value for key, value in doc.items() if key in include or key == "_id"} for doc in rows]
        return _Cursor(rows)


class _FakeDb:
    def __init__(self, raw: _FakeRaw, name: str) -> None:
        self.raw = raw
        self.name = name

    def command(self, command: str):
        if isinstance(command, dict):
            if command.get("connectionStatus") == 1:
                self.raw._check_auth()
                return {
                    "ok": 1,
                    "authInfo": {
                        "authenticatedUsers": [{"user": self.raw.username, "db": self.name}]
                        if self.raw.username
                        else []
                    },
                }
            return {"ok": 1, "database": self.name, "command": command}
        assert command in {"hello", "isMaster"}
        return {
            "ok": 1,
            "isWritablePrimary": True,
            "minWireVersion": 0,
            "maxWireVersion": 21,
            "version": "7.0.5",
        }

    def list_collection_names(self):
        self.raw._check_auth()
        return list(self.raw.data.get(self.name, {}))

    def __getitem__(self, collection: str):
        self.raw._check_auth()
        docs = self.raw.data.get(self.name, {}).get(collection, [])
        return _FakeCollection(docs)


class _FakeRaw:
    def __init__(self, *, auth_required: bool, username: str | None, password: str | None) -> None:
        self.auth_required = auth_required
        self.username = username
        self.password = password
        self.data = {
            "admin": {},
            "redposture": {
                "demo_accounts": [
                    {"_id": 1, "username": "admin", "role": "admin"},
                    {"_id": 2, "username": "readonly", "role": "viewer"},
                ],
                "audit_events": [{"_id": 1, "event_type": "login_success"}],
            },
        }

    def _check_auth(self) -> None:
        if self.auth_required and (self.username, self.password) != ("root", "root"):
            raise RuntimeError("not authorized code 13")

    def __getitem__(self, name: str):
        return _FakeDb(self, name)

    def server_info(self):
        return {"version": "7.0.5"}

    def list_database_names(self):
        self._check_auth()
        return list(self.data)

    def close(self) -> None:
        pass


def _patch_open(monkeypatch: pytest.MonkeyPatch, *, auth_required: bool = False) -> None:
    def fake_open(host, port, *, username=None, password=None, auth_db="admin", timeout=1.0, mongo_client_cls=None):
        return _FakeRaw(auth_required=auth_required, username=username, password=password)

    monkeypatch.setattr(mongodb, "open_mongodb_client", fake_open)


def _args(**overrides: object) -> argparse.Namespace:
    base = {
        "targets": "127.0.0.1",
        "hosts": None,
        "port": 27017,
        "ports": None,
        "timeout": 1.0,
        "workers": 2,
        "retries": 0,
        "username": None,
        "password": None,
        "auth_db": "admin",
        "defcreds": False,
        "show_databases": False,
        "database": None,
        "show_collections": False,
        "collections": None,
        "show_indexes": False,
        "dump": None,
        "query": None,
        "projection": None,
        "document": None,
        "index": None,
        "nosql_cmd": None,
        "nosql_shell": False,
        "output": None,
        "output_format": "txt",
        "debug": False,
        "log": None,
    }
    base.update(overrides)
    return argparse.Namespace(**base)


def test_audit_mongodb_open_no_auth_with_dump(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_open(monkeypatch, auth_required=False)
    record = mongodb._audit_mongodb_host(
        "127.0.0.1",
        27017,
        1.0,
        0,
        [],
        "admin",
        "redposture",
        True,
        True,
        True,
        ["demo_accounts"],
        {"redposture": ["demo_accounts"]},
        True,
        1,
        None,
        None,
    )
    assert record["status"] == "open_no_auth"
    assert record["auth_required"] is False
    assert record["database_names"] == ["admin", "redposture"]
    assert record["collections"][0]["collection"] == "demo_accounts"
    assert record["indexes"][0]["index"]["name"] == "_id_"
    assert len(record["documents"]) == 1


def test_legacy_wire_is_detected_without_claiming_credential_verification(monkeypatch: pytest.MonkeyPatch) -> None:
    class UnsupportedClient:
        def hello(self):
            raise RuntimeError("Server reports wire version 6, but PyMongo requires at least 8")

        def close(self):
            return None

    monkeypatch.setattr(mongodb_actions, "_open_client", lambda *_args, **_kwargs: UnsupportedClient())
    monkeypatch.setattr(
        mongodb_actions,
        "probe_legacy_mongodb_hello",
        lambda *_args, **_kwargs: {"ok": 1, "ismaster": True, "minWireVersion": 0, "maxWireVersion": 6},
    )
    record = mongodb._audit_mongodb_host(
        "127.0.0.1",
        27036,
        1.0,
        0,
        [{"username": "admin", "password": "admin", "default": False}],
        "admin",
        None,
        False,
        False,
        False,
        [],
        {},
        False,
        None,
        None,
        None,
    )
    assert record["is_mongodb"] is True
    assert record["status"] == "legacy_wire_unsupported"
    assert record["detection_status"] == "confirmed"
    assert record["credential_state"] == "unverified"
    assert record["credential_verification_status"] == "unavailable"
    assert record["credential_attempts"] == []
    assert "verification unavailable" in mongodb_actions._format_record(record, "txt")


def test_audit_mongodb_auth_required_and_valid_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_open(monkeypatch, auth_required=True)
    denied = mongodb._audit_mongodb_host(
        "127.0.0.1", 27018, 1.0, 0, [], "admin", None, False, False, False, [], {}, False, None, None, None
    )
    assert denied["status"] == "auth_required"

    valid = mongodb._audit_mongodb_host(
        "127.0.0.1",
        27018,
        1.0,
        0,
        [{"username": "root", "password": "root", "default": True}],
        "admin",
        None,
        True,
        False,
        False,
        [],
        {},
        False,
        None,
        None,
        None,
    )
    assert valid["status"] == "weak_default_creds"
    assert valid["credential_attempts"][0]["ok"] is True


def test_mongodb_version_is_read_after_verified_auth_when_anonymous_server_info_is_denied(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_open(monkeypatch, auth_required=True)

    def protected_server_info(self: _FakeRaw) -> dict[str, str]:
        self._check_auth()
        return {"version": "7.0.5"}

    monkeypatch.setattr(_FakeRaw, "server_info", protected_server_info)
    record = mongodb._audit_mongodb_host(
        "127.0.0.1",
        27018,
        1.0,
        0,
        [{"username": "root", "password": "root", "default": False}],
        "admin",
        None,
        False,
        False,
        False,
        [],
        {},
        False,
        None,
        None,
        None,
    )
    assert record["status"] == "valid_credentials"
    assert record["server_version"] == "7.0.5"


def test_audit_mongodb_targets_two_pass_debug_and_output(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_open(monkeypatch, auth_required=False)
    lines: list[str] = []
    debug: list[str] = []
    result = run_module_targets_for_test(
        "mongodb",
        hosts=["127.0.0.1"],
        port=27017,
        timeout=1.0,
        retries=0,
        workers=1,
        credential_candidates=[],
        auth_db="admin",
        database="redposture",
        show_databases=True,
        show_collections=True,
        show_indexes=False,
        collection_targets=["demo_accounts"],
        collection_targets_by_database={"redposture": ["demo_accounts"]},
        dump_documents=False,
        dump_limit=None,
        query_filter=None,
        projection=None,
        output_path=None,
        output_format="txt",
        emit_line=lines.append,
        debug_emit=debug.append,
    )
    assert result == (1, 1, 0, 0, 0, 0)
    assert lines[0].startswith("MONGODB") and "MongoDB Service (auth required:False)" in lines[0]
    assert not any("[+] anonymous access" in line for line in lines)
    assert any("Collections" in line for line in lines)
    assert any("pass=1 detect start" in item for item in debug)
    assert any("stage2_gate=run" in item for item in debug)
    assert any("stage_timing_summary" in item for item in debug)


def test_run_mongodb_stage_validation_and_query(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _patch_open(monkeypatch, auth_required=False)
    out = tmp_path / "mongo.jsonl"
    rc = mongodb.run_mongodb_stage(
        _args(
            output=str(out),
            output_format="json",
            database="redposture",
            collections=["demo_accounts"],
            query='{"role":"admin"}',
            dump=1,
        ),
        logger=object(),
    )
    assert rc == 0
    payload = out.read_text(encoding="utf-8")
    assert '"service": "mongodb"' in payload
    assert '"query_documents"' in payload

    rc = mongodb.run_mongodb_stage(_args(query='{"role":"admin"}'), logger=object())
    assert rc == 2


def test_mongodb_small_helpers_and_collection_validation() -> None:
    assert mongodb._clip("abcdef", 3) == "abc"
    assert mongodb._retry_delay(10) == 1.5
    assert mongodb._is_suppressed_fail_record({"status": "fail", "error": "connection timeout"}) is True
    assert mongodb._credential_runs("root", "root", defcreds=True)[:2] == [
        {"username": "root", "password": "root", "default": False},
        {"username": "admin", "password": "admin", "default": True},
    ]
    assert mongodb._MONGODB_DEFAULT_CREDS == (
        ("admin", "admin"),
        ("admin", "changeme"),
        ("admin", "mongo"),
        ("admin", "mongodb"),
        ("admin", "password"),
        ("admin", "12345678"),
        ("dev", "dev"),
        ("mongo", "mongo"),
        ("mongo", "password"),
        ("mongodb", "mongodb"),
        ("mongodb", "password"),
        ("root", "admin"),
        ("root", "mongo"),
        ("root", "mongodb"),
        ("root", "password"),
        ("root", "root"),
        ("test", "test"),
        ("user", "password"),
        ("user", "user"),
    )
    deduplicated = mongodb._credential_runs("admin", "changeme", defcreds=True)
    assert [(item["username"], item["password"], item["default"]) for item in deduplicated] == [
        ("admin", "changeme", False),
        *[
            (username, password, True)
            for username, password in mongodb._MONGODB_DEFAULT_CREDS
            if (username, password) != ("admin", "changeme")
        ],
    ]
    assert mongodb._parse_json_object("", field_name="--query") == ({}, None)
    assert mongodb._parse_json_object("[1]", field_name="--query")[1] == "--query must be a JSON object"
    assert mongodb._split_csv_values(["a,b", "b", " c "]) == ["a", "b", "c"]

    # Explicit db.collection targets take precedence over --database; bare
    # collection names still use the selected database.
    normalized, grouped, error = mongodb._group_collection_targets(["db.users", "events"], "redposture")
    assert error is None
    assert normalized == ["db.users", "events"]
    assert grouped == {"db": ["users"], "redposture": ["events"]}

    normalized, grouped, error = mongodb._group_collection_targets(["db.users", "events"], None)
    assert error is None
    assert normalized == ["db.users", "events"]
    assert grouped == {"db": ["users"], None: ["events"]}
    assert mongodb._group_collection_targets(["broken."], None)[2] == "invalid --collection target: broken."

    value, safe, error = mongodb._parse_document_selector("1")
    assert error is None and value == 1 and safe == 1
    value, safe, error = mongodb._parse_document_selector("plain-id")
    assert error is None and value == "plain-id" and safe == "plain-id"
    assert mongodb._parse_document_selector("{}")[2] == "--document must be a scalar _id value"


def test_run_mongodb_stage_document_index_and_nosql_command(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _patch_open(monkeypatch, auth_required=False)
    out = tmp_path / "mongo.txt"
    rc = mongodb.run_mongodb_stage(
        _args(
            output=str(out),
            database="redposture",
            collections=["demo_accounts"],
            document="1",
            projection='{"username":1}',
            index="role_1",
            nosql_cmd='{"dbStats":1}',
        ),
        logger=object(),
    )
    assert rc == 0
    payload = out.read_text(encoding="utf-8")
    assert "Query" in payload
    assert '"username":"admin"' in payload
    assert "index=role_1" in payload
    assert "index=_id_" not in payload
    assert 'Mongo Command database=redposture command={"dbStats":1}' in payload
    assert '"database":"redposture"' in payload


def test_run_mongodb_stage_document_and_nosql_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_open(monkeypatch, auth_required=False)
    assert mongodb.run_mongodb_stage(_args(document="1"), logger=object()) == 2
    assert (
        mongodb.run_mongodb_stage(
            _args(collections=["demo_accounts"], document="1", query='{"role":"admin"}'), logger=object()
        )
        == 2
    )
    assert mongodb.run_mongodb_stage(_args(nosql_cmd="[1]"), logger=object()) == 2
    assert mongodb.run_mongodb_stage(_args(nosql_cmd='{"ping":1}', nosql_shell=True), logger=object()) == 2


def test_mongodb_nosql_shell_session() -> None:
    class ShellClient:
        def __init__(self) -> None:
            self.calls: list[tuple[str, dict[str, Any]]] = []

        def run_command(self, database: str, command: dict[str, Any]) -> dict[str, Any]:
            self.calls.append((database, command))
            return {"ok": 1, "db": database, "command": command}

    client = ShellClient()
    inputs = iter(["use redposture", '{"dbStats":1}', "bad-json", "quit"])
    lines: list[str] = []
    rc = mongodb._run_mongodb_nosql_shell_session(
        client,
        initial_database="admin",
        input_func=lambda _prompt: next(inputs),
        emit_line=lines.append,
    )
    assert rc == 0
    assert client.calls == [("redposture", {"dbStats": 1})]
    assert "[*] switched to db redposture" in lines
    assert any('"db":"redposture"' in line for line in lines)
    assert any("must be valid JSON object" in line for line in lines)


def test_mongodb_nosql_shell_session_command_error_and_eof() -> None:
    class BrokenShellClient:
        def run_command(self, database: str, command: dict[str, Any]) -> dict[str, Any]:
            raise RuntimeError(f"{database}:{command}")

    lines: list[str] = []
    inputs = iter(['{"ping":1}', "exit"])
    assert (
        mongodb._run_mongodb_nosql_shell_session(
            BrokenShellClient(),
            initial_database="admin",
            input_func=lambda _prompt: next(inputs),
            emit_line=lines.append,
        )
        == 0
    )
    assert any("command failed" in line for line in lines)

    assert (
        mongodb._run_mongodb_nosql_shell_session(
            BrokenShellClient(),
            initial_database="admin",
            input_func=lambda _prompt: (_ for _ in ()).throw(EOFError()),
            emit_line=lambda _line: None,
        )
        == 0
    )


def test_run_mongodb_stage_nosql_shell_dispatches_to_action(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    def fake_shell(**kwargs):
        captured.update(kwargs)
        return 0

    monkeypatch.setattr(mongodb_actions, "_run_mongodb_nosql_shell", fake_shell)

    rc = mongodb.run_mongodb_stage(
        _args(nosql_shell=True, defcreds=True, database="redposture", auth_db="admin"),
        logger=object(),
    )

    assert rc == 0
    assert captured["host"] == "127.0.0.1"
    assert captured["port"] == 27017
    assert captured["auth_db"] == "admin"
    assert captured["database"] == "redposture"
    assert captured["emit_line"] is not None
    assert captured["shell_emit_line"] is not None
    assert captured["credential_candidates"][0] == {
        "username": "admin",
        "password": "12345678",
        "source": "default",
        "default": True,
    }


def test_audit_mongodb_invalid_credentials_anonymous_and_fail(monkeypatch: pytest.MonkeyPatch) -> None:
    def anonymous_with_invalid_creds(host, port, *, username=None, password=None, auth_db="admin", timeout=1.0):
        if username is None:
            return _FakeRaw(auth_required=False, username=username, password=password)
        raise RuntimeError("authentication failed")

    monkeypatch.setattr(mongodb, "open_mongodb_client", anonymous_with_invalid_creds)
    invalid = mongodb._audit_mongodb_host(
        "127.0.0.1",
        27017,
        1.0,
        0,
        [{"username": "bad", "password": "bad", "default": False}],
        "admin",
        "redposture",
        True,
        True,
        True,
        ["demo_accounts"],
        {"redposture": ["demo_accounts"]},
        True,
        None,
        None,
        None,
    )
    assert invalid["status"] == "invalid_credentials_anonymous"
    assert invalid["auth_required"] is False
    assert invalid["credential_attempts"][0]["ok"] is False
    assert invalid["database_count"] == 2
    assert invalid["database_names"] is None
    assert invalid["collections"] == []
    status_line = mongodb._format_record(invalid, "txt")
    assert "invalid credentials bad:bad; anonymous access still available (DBs:2) (collections:0)" in status_line
    assert "read:" not in status_line
    assert "list_collections:" not in status_line

    def broken_open(*args: object, **kwargs: object) -> object:
        raise RuntimeError("connection refused")

    monkeypatch.setattr(mongodb, "open_mongodb_client", broken_open)
    failed = mongodb._audit_mongodb_host(
        "127.0.0.1", 27017, 1.0, 1, [], "admin", None, False, False, False, [], {}, False, None, None, None
    )
    assert failed["status"] == "fail"
    assert failed["is_mongodb"] is False
    assert "connection refused" in failed["error"]


def test_audit_mongodb_invalid_credentials_do_not_run_anonymous_deep(monkeypatch: pytest.MonkeyPatch) -> None:
    def anonymous_with_invalid_creds(host, port, *, username=None, password=None, auth_db="admin", timeout=1.0):
        if username is None:
            return _FakeRaw(auth_required=False, username=username, password=password)
        raise RuntimeError("authentication failed")

    monkeypatch.setattr(mongodb, "open_mongodb_client", anonymous_with_invalid_creds)
    lines: list[str] = []
    result = run_module_targets_for_test(
        "mongodb",
        hosts=["127.0.0.1"],
        port=27017,
        timeout=1.0,
        retries=0,
        workers=1,
        credential_candidates=[{"username": "bad", "password": "bad", "default": False}],
        auth_db="admin",
        database="redposture",
        show_databases=True,
        show_collections=True,
        show_indexes=True,
        collection_targets=["demo_accounts"],
        collection_targets_by_database={"redposture": ["demo_accounts"]},
        dump_documents=True,
        dump_limit=5,
        query_filter=None,
        projection=None,
        output_path=None,
        output_format="txt",
        emit_line=lines.append,
    )
    assert result == (1, 0, 0, 0, 0, 0)
    assert any("invalid credentials bad:bad; anonymous access still available" in line for line in lines)
    assert not any("[*] Databases" in line for line in lines)
    assert not any("[*] Collections" in line for line in lines)
    assert not any("[*] Dump Documents" in line for line in lines)


def test_collect_mongodb_data_handles_collection_and_query_errors() -> None:
    class BrokenClient:
        def list_collection_names(self, database: str):
            raise RuntimeError("not authorized")

    data = mongodb._collect_mongodb_data(
        BrokenClient(),
        database_names=["redposture"],
        selected_database=None,
        collection_targets=[],
        collection_targets_by_database={},
        show_databases=True,
        show_collections=True,
        show_indexes=True,
        dump_documents=True,
        dump_limit=None,
        query_filter=None,
        projection=None,
    )
    assert data["database_names"] == ["redposture"]
    assert data["collections"] == []
    assert data["capabilities"]["can_list_collections"] is False
    assert data["query_error"] == "authorization denied"


def test_try_credentials_and_collect_data_error_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    def always_denied(*_args: object, **_kwargs: object) -> object:
        raise RuntimeError("Authentication failed.")

    monkeypatch.setattr(mongodb, "_open_client", always_denied)
    selected, attempts = mongodb._try_credentials(
        "127.0.0.1",
        27017,
        1.0,
        auth_db="admin",
        credential_candidates=[
            {"username": "bad1", "password": "", "default": False},
            {"username": "bad2", "password": "bad", "default": True},
        ],
    )
    assert selected is None
    assert [item["ok"] for item in attempts] == [False, False]
    assert attempts[0]["password"] == ""
    assert attempts[1]["default"] is True

    assert mongodb._selected_databases(["admin", "config", "redposture"], None, True) == ["redposture"]
    assert mongodb._selected_databases(["admin"], None, True) == ["admin"]
    assert mongodb._selected_databases(["redposture"], "selected", False) == ["selected"]
    assert mongodb._selected_databases(["redposture"], None, False) == []

    class PartiallyBrokenClient:
        def list_collection_names(self, database: str):
            return ["users"]

        def count_documents(self, database: str, collection: str):
            return None

        def list_indexes(self, database: str, collection: str):
            raise RuntimeError("index not authorized")

        def find_documents(self, database: str, collection: str, **kwargs: object):
            raise RuntimeError("find timeout")

        def run_command(self, database: str, command: dict[str, Any]):
            raise RuntimeError("command failed")

    data = mongodb._collect_mongodb_data(
        PartiallyBrokenClient(),
        database_names=["redposture"],
        selected_database=None,
        collection_targets=[],
        collection_targets_by_database={None: ["users"]},
        show_databases=False,
        show_collections=True,
        show_indexes=True,
        dump_documents=True,
        dump_limit=5,
        query_filter={"role": "admin"},
        projection={"username": 1},
        index_filter="_id_",
        nosql_command={"dbStats": 1},
    )
    assert data["collections"] == [{"database": "redposture", "collection": "users", "documents": None}]
    assert data["indexes"] == []
    assert data["documents"] == []
    assert data["query_documents"] == []
    assert data["capabilities"]["can_list_indexes"] is False
    assert data["capabilities"]["can_read_documents"] is None
    assert data["capabilities"]["can_run_command"] is None
    for field in ("can_read_documents", "can_run_command"):
        assert data["capability_coverage"][field] == {
            "state": "unknown",
            "successes": 0,
            "failures": 1,
            "unverified": 1,
        }
    assert data["nosql_command_error"] == "command failed"


def test_collect_mongodb_data_aggregates_partial_capabilities_without_last_write_wins() -> None:
    class PartialClient:
        def list_collection_names(self, database: str):
            if database == "denied":
                raise RuntimeError("not authorized")
            return ["items"]

        def count_documents(self, database: str, collection: str):
            return 2

        def list_indexes(self, database: str, collection: str):
            if database == "denied":
                raise RuntimeError("not authorized")
            return [{"name": "_id_"}]

        def find_documents(self, database: str, collection: str, **_kwargs: object):
            return [{"_id": 1}]

    data = mongodb._collect_mongodb_data(
        PartialClient(),
        database_names=["allowed", "denied"],
        selected_database=None,
        collection_targets=[],
        collection_targets_by_database={},
        show_databases=True,
        show_collections=True,
        show_indexes=True,
        dump_documents=False,
        dump_limit=None,
        query_filter=None,
        projection=None,
    )
    assert data["capabilities"]["can_list_collections"] is True
    assert data["capabilities"]["can_count_documents"] is True
    assert data["capabilities"]["can_read_documents"] is None
    assert data["capability_coverage"]["can_list_collections"] == {
        "state": "partial",
        "successes": 1,
        "failures": 1,
    }
    assert data["partial"] is True
    assert any(item.get("database") == "denied" and item["ok"] is False for item in data["operation_results"])


def test_collect_mongodb_data_marks_cross_capability_mixed_coverage_partial() -> None:
    class MixedCapabilityClient:
        def list_collection_names(self, _database: str):
            raise RuntimeError("not authorized")

        def run_command(self, _database: str, _command: dict[str, object]):
            return {"ok": 1}

    data = mongodb._collect_mongodb_data(
        MixedCapabilityClient(),
        database_names=["denied"],
        selected_database=None,
        collection_targets=[],
        collection_targets_by_database={},
        show_databases=True,
        show_collections=True,
        show_indexes=False,
        dump_documents=False,
        dump_limit=None,
        query_filter=None,
        projection=None,
        nosql_command={"ping": 1},
    )

    assert data["capability_coverage"]["can_list_collections"]["state"] == "denied"
    assert data["capability_coverage"]["can_run_command"]["state"] == "allowed"
    assert data["partial"] is True


def test_mongodb_cli_parses_tls_transport_and_proxy_fails_closed() -> None:
    args = parse_args(
        [
            "mongodb",
            "-t",
            "mongo.local",
            "--tls",
            "--tls-ca",
            "ca.pem",
            "--tls-cert-key",
            "client.pem",
        ]
    )
    assert args.tls is True
    assert args.tls_ca == "ca.pem"
    assert args.tls_cert_key == "client.pem"

    proxied = parse_args(["mongodb", "-t", "mongo.local", "--proxy", "socks5://127.0.0.1:1080"])
    console = _ValidationConsole()
    assert mongodb_policy.validate_args(proxied, console) == 2
    assert console.errors and "does not support --proxy" in console.errors[0]


def test_mongodb_spec_wires_read_only_cve_collector() -> None:
    from redposture_core.cve_collectors import collect_mongodb_cves

    spec = mongodb.build_mongodb_spec(SimpleNamespace(defcreds=False))
    assert spec.cve_collect is collect_mongodb_cves


def test_try_credentials_checks_every_candidate_and_keeps_first_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _patch_open(monkeypatch, auth_required=True)

    selected, attempts = mongodb._try_credentials(
        "127.0.0.1",
        27017,
        1.0,
        auth_db="admin",
        credential_candidates=[
            {"username": "bad", "password": "bad", "default": True},
            {"username": "root", "password": "root", "default": True},
            {"username": "dev", "password": "dev", "default": True},
        ],
    )

    assert selected == attempts[1]
    assert [(item["username"], item["ok"]) for item in attempts] == [
        ("bad", None),
        ("root", True),
        ("dev", None),
    ]
    assert [item["credential_state"] for item in attempts] == ["unverified", "valid", "unverified"]
    assert [item["error"] for item in attempts] == ["authorization denied", None, "authorization denied"]


def test_credentials_use_identity_not_database_listing(monkeypatch: pytest.MonkeyPatch) -> None:
    class RestrictedClient:
        client = None

        def hello(self) -> dict[str, object]:
            return {"isWritablePrimary": True, "maxWireVersion": 21}

        def run_command(self, _database: str, _command: dict[str, object]) -> dict[str, object]:
            return {"authInfo": {"authenticatedUsers": [{"user": "reader", "db": "admin"}]}}

        def list_database_names(self) -> list[str]:
            raise RuntimeError("not authorized code 13")

    monkeypatch.setattr(mongodb_actions, "_open_client", lambda *_args, **_kwargs: RestrictedClient())
    selected, attempts = mongodb_actions._try_credentials(
        "127.0.0.1",
        27017,
        1.0,
        auth_db="admin",
        credential_candidates=[{"username": "reader", "password": "secret", "default": False}],
    )
    assert selected is not None
    assert attempts[0]["credential_state"] == "valid"


@pytest.mark.parametrize("code, expected", [(18, "invalid"), (13, "unverified")])
def test_mongodb_credential_rejection_requires_authentication_error(
    monkeypatch: pytest.MonkeyPatch, code: int, expected: str
) -> None:
    class MongoError(Exception):
        def __init__(self) -> None:
            super().__init__("operation denied")
            self.code = code

    def deny(*_args: object, **_kwargs: object) -> None:
        raise MongoError()

    monkeypatch.setattr(mongodb_actions, "_open_client", deny)
    _, attempts = mongodb_actions._try_credentials(
        "127.0.0.1",
        27017,
        1.0,
        auth_db="admin",
        credential_candidates=[{"username": "reader", "password": "secret", "default": False}],
    )
    assert attempts[0]["credential_state"] == expected


def test_mongodb_formatters_cover_txt_and_json_branches() -> None:
    record = {
        "timestamp": "now",
        "host": "127.0.0.1",
        "port": 27017,
        "is_mongodb": True,
        "status": "valid_credentials",
        "auth_required": True,
        "effective_username": "root",
        "provided_username": "root",
        "provided_password": "",
        "capabilities": {"can_read_documents": False, "can_list_collections": True},
        "database_count": 1,
        "server_version": "7.0",
        "database_names": ["redposture"],
        "collections": [{"database": "redposture", "collection": "users", "documents": 2}],
        "indexes": [{"database": "redposture", "collection": "users", "index": {"name": "_id_"}}],
        "documents": [{"database": "redposture", "collection": "users", "document": {"_id": 1}}],
        "query_documents": [{"database": "redposture", "collection": "users", "document": {"_id": 2}}],
        "query_error": None,
        "query_filter": {"role": "admin"},
        "operation_results": [
            {
                "operation": "list_indexes",
                "database": "denied",
                "collection": "users",
                "ok": False,
                "error": "not authorized",
            }
        ],
    }
    assert "MongoDB Service" in mongodb._format_detect_record(record, "txt")
    assert '"type": "detect"' in mongodb._format_detect_record(record, "json")
    assert "root:<empty>" in mongodb._format_record(record, "txt")
    assert '"status": "valid_credentials"' in mongodb._format_record(record, "json")
    assert "Databases" in mongodb._format_databases_detail_records(record, "txt")[0]
    assert '"type": "databases"' in mongodb._format_databases_detail_records(record, "json")[0]
    assert "Collections" in mongodb._format_collections_detail_records(record, "txt")[0]
    assert '"type": "collections"' in mongodb._format_collections_detail_records(record, "json")[0]
    assert "Indexes" in mongodb._format_indexes_detail_records(record, "txt")[0]
    assert '"type": "indexes"' in mongodb._format_indexes_detail_records(record, "json")[0]
    assert "Dump Documents" in mongodb._format_documents_detail_records(record, "txt")[0]
    assert '"type": "documents_dump"' in mongodb._format_documents_detail_records(record, "json")[0]
    assert "Query" in mongodb._format_query_detail_records(record, "txt")[0]
    assert '"type": "query"' in mongodb._format_query_detail_records(record, "json")[0]
    partial_lines = mongodb._format_partial_operation_records(record, "txt")
    assert "partial MongoDB data" in partial_lines[0]
    assert "target=denied.users" in partial_lines[1]
    assert mongodb._format_partial_operation_records(record, "json") == []

    command_record = {
        **record,
        "nosql_command": {"ping": 1},
        "nosql_command_database": "admin",
        "nosql_command_result": None,
        "nosql_command_error": "denied",
    }
    assert "command failed" in "\n".join(mongodb._format_nosql_command_detail_records(command_record, "txt"))
    assert '"type": "mongo_command"' in mongodb._format_nosql_command_detail_records(command_record, "json")[0]


def test_open_client_for_successful_record_and_shell_access_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, object]] = []

    def fake_open(host: str, port: int, timeout: float, *, username: str | None, password: str | None, auth_db: str):
        calls.append(
            {
                "host": host,
                "port": port,
                "timeout": timeout,
                "username": username,
                "password": password,
                "auth_db": auth_db,
            }
        )
        return object()

    monkeypatch.setattr(mongodb, "_open_client", fake_open)
    assert mongodb._open_client_for_successful_record(
        {"host": "h", "port": 1, "status": "open_no_auth"}, timeout=2.0, auth_db="admin"
    )
    assert mongodb._open_client_for_successful_record(
        {
            "host": "h",
            "port": 2,
            "status": "valid_credentials",
            "effective_username": "root",
            "provided_password": "",
        },
        timeout=3.0,
        auth_db="auth",
    )
    assert calls[0]["username"] is None
    assert calls[1]["username"] == "root"
    assert calls[1]["password"] == ""
    with pytest.raises(RuntimeError, match="requires successful access"):
        mongodb._open_client_for_successful_record({"status": "fail"}, timeout=1.0, auth_db="admin")

    monkeypatch.setattr(
        mongodb,
        "_audit_mongodb_host",
        lambda *_args, **_kwargs: {
            "host": "127.0.0.1",
            "port": 27017,
            "is_mongodb": True,
            "status": "auth_required",
            "auth_required": True,
        },
    )
    lines: list[str] = []
    assert (
        mongodb._run_mongodb_nosql_shell(
            host="127.0.0.1",
            port=27017,
            timeout=1.0,
            retries=0,
            credential_candidates=[],
            auth_db="admin",
            database="admin",
            emit_line=lines.append,
            shell_emit_line=lines.append,
            input_func=lambda _prompt: "exit",
        )
        == 1
    )
    assert any("auth required:True" in line for line in lines)


def test_run_mongodb_stage_credential_file_does_not_use_tcp_prefilter(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    _patch_open(monkeypatch, auth_required=True)
    creds = tmp_path / "creds.txt"
    creds.write_text("bad:bad\nroot:root\n", encoding="utf-8")
    calls: list[tuple[list[str], int]] = []

    def fake_prefilter(hosts: list[str], port: int, **kwargs: object) -> list[str]:
        calls.append((list(hosts), port))
        return ["127.0.0.1"]

    monkeypatch.setattr(mongodb, "filter_open_tcp_hosts_for_credential_file", fake_prefilter)
    out = tmp_path / "mongo.txt"
    rc = mongodb.run_mongodb_stage(
        _args(targets="127.0.0.1,127.0.0.2", username=str(creds), ports="27017,27018", output=str(out)),
        logger=object(),
    )
    assert rc == 0
    assert calls == []
    output = out.read_text(encoding="utf-8")
    assert "root:root" in output
    assert "127.0.0.1" in output
    assert "127.0.0.2" in output


def test_mongodb_credential_file_precedes_defaults_and_preserves_source(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    credentials = tmp_path / "mongodb-creds.txt"
    credentials.write_text("file_user:file_pass\nroot:root\n", encoding="utf-8")
    captured_runs: list[tuple[str | None, str | None, str]] = []

    class FakeRunner:
        def __init__(self, *args: object, **kwargs: object) -> None:
            _ = (args, kwargs)

        def run_plan(self, plan: object):
            captured_runs.extend((run.username, run.password, run.source) for run in plan.credential_runs)
            return type("Result", (), {"detected_count": 1})()

    monkeypatch.setattr(mongodb, "AuditCommandRunner", FakeRunner)

    assert mongodb.run_mongodb_stage(_args(username=str(credentials), defcreds=True), logger=object()) == 0
    assert captured_runs == [
        ("file_user", "file_pass", "file"),
        ("root", "root", "file"),
        *[
            (username, password, "default")
            for username, password in sorted(
                mongodb._MONGODB_DEFAULT_CREDS, key=lambda pair: (pair[0].lower(), pair[1].lower())
            )
            if (username, password) != ("root", "root")
        ],
    ]


def test_run_mongodb_stage_defcreds_expands_default_pairs(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    _patch_open(monkeypatch, auth_required=True)

    rc = mongodb.run_mongodb_stage(_args(defcreds=True, show_databases=True), logger=object())

    assert rc == 0
    stdout = capsys.readouterr().out
    assert "root:root" in stdout
    assert "Databases" in stdout
    assert "redposture" in stdout


def test_run_mongodb_stage_defcreds_all_fail_renders_all_attempts(monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    class _RejectRaw(_FakeRaw):
        def _check_auth(self) -> None:
            if self.auth_required:
                from pymongo.errors import OperationFailure

                raise (
                    OperationFailure("Authentication failed", 18)
                    if self.username
                    else OperationFailure("not authorized", 13)
                )

    def fake_open(host, port, *, username=None, password=None, auth_db="admin", timeout=1.0, mongo_client_cls=None):
        return _RejectRaw(auth_required=True, username=username, password=password)

    monkeypatch.setattr(mongodb, "open_mongodb_client", fake_open)

    rc = mongodb.run_mongodb_stage(_args(defcreds=True), logger=object())

    assert rc == 0
    stdout = capsys.readouterr().out
    assert "authentication required" not in stdout
    for credential in ("root:root", "admin:admin", "root:password", "mongo:mongo", "mongodb:mongodb"):
        assert credential in stdout


def test_mongodb_credential_attempts_records_renders_per_attempt_lines() -> None:
    record = {
        "host": "10.0.0.1",
        "port": 27017,
        "is_mongodb": True,
        "status": "auth_required",
        "credential_attempts": [
            {"username": "admin", "password": "admin", "ok": False, "default": True, "error": "auth failed"},
            {"username": "root", "password": "root", "ok": False, "default": True, "error": "auth failed"},
            {"username": "mongo", "password": "mongo", "ok": False, "default": True, "error": "auth failed"},
        ],
    }
    lines = mongodb._format_credential_attempts_records(record, "txt")
    assert len(lines) == 3
    assert "[-] admin:admin" in lines[0]
    assert "[-] root:root" in lines[1]
    assert "[-] mongo:mongo" in lines[2]

    assert mongodb._format_credential_attempts_records(record, "json") == []

    single_attempt = dict(record, credential_attempts=[record["credential_attempts"][0]])
    assert mongodb._format_credential_attempts_records(single_attempt, "txt") == []

    generic_record = {
        "host": "10.0.0.1",
        "port": 27017,
        "is_mongodb": True,
        "status": "auth_required",
        "attempted_credentials": [
            {"username": "root", "password": "root", "source": "default", "status": "auth_required"},
            {"username": "admin", "password": "admin", "source": "default", "status": "auth_required"},
        ],
    }
    generic_lines = mongodb._format_credential_attempts_records(generic_record, "txt")
    assert len(generic_lines) == 1
    assert "2 credential check(s) inconclusive" in generic_lines[0]


def test_mongodb_unverified_attempts_are_not_rendered_as_rejected() -> None:
    record = {
        "host": "127.0.0.1",
        "port": 27017,
        "status": "auth_required",
        "provided_credentials": True,
        "provided_username": "slow",
        "provided_password": "secret",
        "credential_state": "unverified",
        "credential_attempts": [
            {"username": "bad", "password": "bad", "ok": False, "credential_state": "invalid"},
            {"username": "slow", "password": "secret", "ok": False, "credential_state": "unverified"},
        ],
    }
    lines = mongodb._format_credential_attempts_records(record, "txt")
    assert any("[-] bad:bad" in line for line in lines)
    assert any("1 credential check(s) inconclusive" in line for line in lines)
    assert "slow:secret" not in "\n".join(lines)
    single = dict(record, credential_attempts=[record["credential_attempts"][1]])
    assert "slow:secret" not in mongodb._format_record(single, "txt")
    assert any("inconclusive" in line for line in mongodb._format_credential_attempts_records(single, "txt"))


def test_mongodb_format_record_defers_to_credential_attempts_when_multiple() -> None:
    record = {
        "host": "10.0.0.1",
        "port": 27017,
        "is_mongodb": True,
        "status": "auth_required",
        "provided_credentials": True,
        "provided_username": "admin",
        "provided_password": "admin",
        "credential_attempts": [
            {"username": "admin", "password": "admin", "ok": False},
            {"username": "root", "password": "root", "ok": False},
        ],
    }
    assert mongodb._format_record(record, "txt") == ""

    single = dict(record, credential_attempts=[record["credential_attempts"][0]])
    assert mongodb._format_record(single, "txt") != ""
    assert "admin:admin" in mongodb._format_record(single, "txt")

    successful = {
        **record,
        "status": "weak_default_creds",
        "effective_username": "root",
        "provided_password": "root",
        "read_capability": True,
        "credential_attempts": [
            {"username": "admin", "password": "admin", "ok": False},
            {"username": "root", "password": "root", "ok": True},
        ],
    }
    assert mongodb._format_record(successful, "txt") == ""
    success_lines = mongodb._format_credential_attempts_records(successful, "txt")
    assert len(success_lines) == 2
    assert "[-] admin:admin" in success_lines[0]
    assert "[+] root:root" in success_lines[1]
