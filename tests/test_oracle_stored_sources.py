"""Stored Oracle definitions are SELECT-only sources on the selected actor."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.discovery_values import DiskBackedText, iter_json_chunks
from redposture_core.modules.oracle import actions
from redposture_core.scheduler import NestedSchedulerCancelled
from tests.test_oracle_discover import _collect

OWNER = "QA"
DATABASE = "FREEPDB1"
SECRET = "qa-p'ass\\back!42"
SOURCE = "PROCEDURE MAIN AS\nBEGIN\n  configure(password => 'qa-p''ass\\back!42');\nEND;\n"
FAMILIES = (
    "oracle.stored_program_sources",
    "oracle.scheduler_job_definitions",
    "oracle.scheduler_job_arguments",
    "oracle.legacy_job_definitions",
)


def context(**kwargs: Any) -> Any:
    return SimpleNamespace(
        host="qa",
        port=1521,
        args=SimpleNamespace(discover=True, discover_time=30),
        credential=SimpleNamespace(username="QA", password="owned-session-password"),
        cancelled=lambda: False,
        **kwargs,
    )


def source_rows(text: str = SOURCE, owner: str = OWNER, name: str = "MAIN") -> list[dict[str, Any]]:
    lines = text.splitlines(keepends=True)
    return [
        {
            "owner": owner,
            "name": name,
            "type": "PROCEDURE",
            "line": i + 1,
            "text": line,
            "source_last_line": len(lines),
            "source_line_count": len(lines),
        }
        for i, line in enumerate(lines)
    ]


class Client:
    def __init__(self, replies: dict[str, Any] | None = None) -> None:
        self.replies = replies or {}
        self.calls: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        self.closed: list[str] = []
        self.connection = SimpleNamespace(call_timeout=5000)

    def current_context(self) -> dict[str, Any]:
        return {"session_user": OWNER, "current_schema": OWNER, "con_name": DATABASE, "db_name": "FREE"}

    def server_banner(self) -> dict[str, Any]:
        return {"version": "23ai", "banner": "Oracle Database"}

    def iter_tables(self, _schema: Any) -> Any:
        return iter(())

    def iter_table_rows(self, *_args: Any, **_kwargs: Any) -> Any:
        return iter(())

    def iter_query_rows(self, sql: str, params: Any = None, **kwargs: Any) -> Any:
        assert sql.lstrip().lower().startswith("select ")
        assert not any(word in sql.lower() for word in ("dbms_", "execute immediate", "@", "java", "jdbc", "dba_"))
        view = next(
            (
                view
                for view in ("SYS.ALL_SOURCE", "SYS.ALL_SCHEDULER_JOBS", "SYS.ALL_SCHEDULER_JOB_ARGS", "SYS.USER_JOBS")
                if view.lower() in sql.lower()
            ),
            None,
        )
        assert view is not None, "only reviewed metadata SELECTs may be added"
        self.calls.append((view, dict(params or {}), kwargs))
        try:
            reply = self.replies.get(view, [])
            if isinstance(reply, BaseException):
                raise reply
            for row in reply:
                if isinstance(row, BaseException):
                    raise row
                yield row
        finally:
            self.closed.append(view)


def family(report: dict[str, Any], name: str) -> dict[str, Any]:
    return next(row for row in report["sources"] if row["id"] == name)


def test_actual_collect_reads_reassembled_stored_sql_without_changing_its_literal_semantics() -> None:
    client = Client({"SYS.ALL_SOURCE": source_rows()})
    record = _collect(client, schema=OWNER, implicit=True, discover_ctx=context())
    report = record["content_discovery"]
    found = [row for row in report["findings"] if row["value"] == SECRET]
    assert len(found) == 1 and not any(row["value"] == "qa-p" for row in report["findings"])
    assert "SYS.ALL_SOURCE" in found[0]["object_path"] and "MAIN" in found[0]["object_path"]
    location = found[0]["locations"][0]
    assert location["database"] == DATABASE and location["owner"] == OWNER and location["object_name"] == "MAIN"
    assert location["column"] == "TEXT" and location["first_line"] == 1 and location["last_line"] == len(source_rows())
    row = family(report, FAMILIES[0])
    assert row["read"] == 1 and row["complete"] is True
    assert [call[0] for call in client.calls] == [
        "SYS.ALL_SOURCE",
        "SYS.ALL_SCHEDULER_JOBS",
        "SYS.ALL_SCHEDULER_JOB_ARGS",
        "SYS.USER_JOBS",
    ]
    assert all(call[1] == {"owner": OWNER} for call in client.calls)
    assert all(call[2]["deadline"] <= report.get("deadline", float("inf")) for call in client.calls)
    assert client.closed == [call[0] for call in client.calls]


def test_scheduler_and_legacy_jobs_scan_returned_actions_and_actual_string_arguments_only() -> None:
    client = Client(
        {
            "SYS.ALL_SCHEDULER_JOBS": [
                {
                    "owner": OWNER,
                    "job_name": "OWNED_JOB",
                    "job_type": "PLSQL_BLOCK",
                    "job_action": "begin configure(password => 'owned-job!42'); end;",
                    "program_owner": None,
                    "program_name": None,
                    "repeat_interval": None,
                    "comments": None,
                }
            ],
            "SYS.ALL_SCHEDULER_JOB_ARGS": [
                {
                    "owner": OWNER,
                    "job_name": "OWNED_JOB",
                    "argument_name": "password",
                    "argument_position": 1,
                    "argument_type": "VARCHAR2",
                    "value": "full'argument\\value!42",
                }
            ],
            "SYS.USER_JOBS": [
                {
                    "job": 42,
                    "log_user": OWNER,
                    "priv_user": OWNER,
                    "schema_user": OWNER,
                    "what": "begin configure(password => 'legacy''job!42'); end;",
                    "interval": "null",
                }
            ],
        }
    )
    report = _collect(client, schema=OWNER, implicit=True, discover_ctx=context())["content_discovery"]
    assert {row["value"] for row in report["findings"]} == {"owned-job!42", "full'argument\\value!42", "legacy'job!42"}
    for name in FAMILIES[1:]:
        row = family(report, name)
        assert row["read"] == 1 and row["complete"] is True
    assert all("job" in str(row["locations"][0]["source_kind"]) for row in report["findings"])


@pytest.mark.parametrize("selector", [{"table": "FIRST"}, {"query": "select 1 from dual"}])
def test_resource_selection_does_not_expand_to_unrelated_global_definitions(selector: dict[str, Any]) -> None:
    from redposture_core.modules.oracle import discover_stored
    from redposture_core.storage_discovery import DiscoveryCollector

    client = Client({"SYS.ALL_SOURCE": source_rows()})
    collector = DiscoveryCollector("oracle", context(), {"status": "valid_credentials"})
    discover_stored.discover(client, collector, database=DATABASE, schema=OWNER, **selector)
    assert not client.calls
    assert all(family(collector.result(), name)["requested"] == 0 for name in FAMILIES)


@pytest.mark.parametrize(
    "schema,owner", [("qa", "QA"), ('"Mixed Owner"', "Mixed Owner"), ('"Quote""Owner"', 'Quote"Owner')]
)
def test_owner_is_bound_exactly_using_oracle_identifier_semantics(schema: str, owner: str) -> None:
    client = Client({"SYS.ALL_SOURCE": source_rows(owner=owner)})
    report = _collect(client, schema=schema, implicit=True, discover_ctx=context())["content_discovery"]
    assert all(call[1] == {"owner": owner} for call in client.calls)
    assert SECRET in {row["value"] for row in report["findings"]}


@pytest.mark.parametrize(
    "fault,denied,unsupported",
    [
        (RuntimeError("ORA-01031: insufficient privileges"), 1, False),
        (RuntimeError("ORA-00942: table or view does not exist"), 0, True),
        (RuntimeError("ORA-00904: invalid identifier"), 0, True),
        (RuntimeError("ORA-03113: end-of-file on communication channel"), 0, False),
    ],
)
def test_source_specific_failures_do_not_reclassify_the_authenticated_actor(fault, denied, unsupported) -> None:
    client = Client({"SYS.ALL_SOURCE": source_rows(), "SYS.ALL_SCHEDULER_JOBS": fault})
    record = _collect(client, schema=OWNER, implicit=True, discover_ctx=context())
    report = record["content_discovery"]
    row = family(report, FAMILIES[1])
    assert row["read"] == 0 and row["complete"] is False and row["denied"] == denied
    assert row["unsupported"] is unsupported
    assert SECRET in {row["value"] for row in report["findings"]}
    assert record["capabilities"]["can_query"] is True


def test_completed_object_survives_following_cancel_without_publishing_open_object_prefix(monkeypatch) -> None:
    from redposture_core.storage_discovery import DiscoveryCollector

    captured = []

    def capture(*args, **kwargs):
        collector = DiscoveryCollector(*args, **kwargs)
        captured.append(collector)
        return collector

    monkeypatch.setattr(actions, "DiscoveryCollector", capture)
    rows = source_rows() + [
        *source_rows("PROCEDURE LATE AS\nBEGIN\npassword := 'unfinished", name="NEXT")[:-1],
        NestedSchedulerCancelled("owned-source-later-cancel"),
    ]
    client = Client({"SYS.ALL_SOURCE": rows})
    with pytest.raises(NestedSchedulerCancelled, match="owned-source-later-cancel"):
        _collect(client, schema=OWNER, implicit=True, discover_ctx=context())
    report = captured[-1].result()
    assert {row["value"] for row in report["findings"]} == {SECRET}
    row = family(report, FAMILIES[0])
    assert row["read"] == 1 and row["complete"] is False
    assert [call[0] for call in client.calls] == client.closed == ["SYS.ALL_SOURCE"]


@pytest.mark.parametrize("fault", ["gap", "duplicate", "wrong-owner", "wrong-type"])
def test_malformed_source_line_models_do_not_invent_complete_definitions(fault: str) -> None:
    rows = source_rows()
    if fault == "gap":
        rows.pop(1)
    elif fault == "duplicate":
        rows.insert(1, dict(rows[0]))
    elif fault == "wrong-owner":
        rows = source_rows(owner="OTHER")
    else:
        rows = [{**row, "type": "JAVA SOURCE"} for row in rows]
    report = _collect(Client({"SYS.ALL_SOURCE": rows}), schema=OWNER, implicit=True, discover_ctx=context())[
        "content_discovery"
    ]
    assert not report["findings"]
    row = family(report, FAMILIES[0])
    assert row["read"] == 0 and row["complete"] is False


def test_large_assembled_literal_keeps_full_value_and_saved_place(tmp_path: Path) -> None:
    value = "qa-long-" + "aB7!" * 100_000 + "'\\tail"
    sql = "PROCEDURE MAIN AS BEGIN configure(password => '" + value.replace("'", "''") + "'); END;"
    pieces = [sql[i : i + 2000] for i in range(0, len(sql), 2000)]
    rows = [
        {
            "owner": OWNER,
            "name": "MAIN",
            "type": "PROCEDURE",
            "line": i + 1,
            "text": piece,
            "source_last_line": len(pieces),
            "source_line_count": len(pieces),
        }
        for i, piece in enumerate(pieces)
    ]
    report = _collect(Client({"SYS.ALL_SOURCE": rows}), schema=OWNER, implicit=True, discover_ctx=context())[
        "content_discovery"
    ]
    expected = hashlib.sha256(value.encode()).hexdigest()
    matches = []
    for row in report["findings"]:
        digest = hashlib.sha256()
        for chunk in row["value"].iter_text_chunks() if isinstance(row["value"], DiskBackedText) else (row["value"],):
            digest.update(chunk.encode())
        if digest.hexdigest() == expected:
            matches.append(row)
    assert len(matches) == 1 and "MAIN" in matches[0]["object_path"]
    saved = tmp_path / "saved.json"
    with saved.open("w") as handle:
        handle.writelines(iter_json_chunks({"content_discovery": report}))
    raw = saved.read_text()
    assert "\x1b" not in raw
    decoded = json.loads(raw)
    assert any(row["value"] == value for row in decoded["content_discovery"]["findings"])
