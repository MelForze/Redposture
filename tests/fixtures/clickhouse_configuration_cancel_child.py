"""Controlled actual run_plan/SIGINT child; no sockets, real server or workloads.

Product spec.data, collect_clickhouse_data, discovery engine/scanner/registry and
saved-output sink are real. Detection/auth proof and vendor responses are owned
fixtures; this is coordinator/cancellation proof, not native-auth/wire evidence.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

ROOT = next(path for path in Path(__file__).resolve().parents if (path / "redposture.py").is_file())
sys.path.insert(0, str(ROOT))

from redposture_core.audit_models import AuditRecord  # noqa: E402
from redposture_core.cli_args import parse_args  # noqa: E402
from redposture_core.console import set_console_no_color  # noqa: E402
from redposture_core.modules.clickhouse import actions, stage  # noqa: E402
from redposture_core.modules.clickhouse.discover.findings import FindingStore  # noqa: E402
from redposture_core.stage_runtime import AuditCommandRunner  # noqa: E402

os.umask(0o077)
OUT = Path(sys.argv[1])
MODE, FORMAT = sys.argv[2:4]
assert MODE in {"normal", "sigint"} and FORMAT in {"txt", "json"}
OUT.mkdir(parents=True, exist_ok=True)
ORDINARY = "qa-ordinary-completed-password"
URI = "http://qa:owned-config-73@127.0.0.1:1/qa"
DDL = "CREATE TABLE app.config_a (id UInt64) ENGINE=URL('" + URI + "','CSV')"
LOCK = threading.Lock()
WORKER_DONE = threading.Event()
CLIENTS: list[Any] = []
RUNNERS: list[Any] = []


def write_json(name, payload):
    descriptor, temporary = tempfile.mkstemp(prefix="." + name + ".", suffix=".tmp", dir=OUT)
    try:
        with os.fdopen(descriptor, "w") as handle:
            json.dump(payload, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, OUT / name)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def trace(event, **fields):
    with LOCK:
        with (OUT / "trace.jsonl").open("a") as handle:
            handle.write(json.dumps({"event": event, **fields}) + "\n")
            handle.flush()
            os.fsync(handle.fileno())


class Client:
    def __init__(self):
        self.closes = 0
        CLIENTS.append(self)

    def execute_iter(self, sql, **kwargs):
        assert "FROM `app`.`ordinary`" in sql, sql
        trace("rpc", kind="ordinary_content", sql=sql)
        yield ('password="' + ORDINARY + '"',)

    def disconnect(self):
        self.closes += 1
        trace("close", count=self.closes)


def detect(ctx):
    return AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_clickhouse": True,
            "status": "auth_required",
            "auth_required": True,
            "protocol": "native",
        },
        module="clickhouse",
        service="clickhouse",
    )


def auth(ctx, prior):
    assert (ctx.credential.username, ctx.credential.password) == ("reader", "correct")
    selected = actions._ChSession("native", Client(), "reader", "correct", "default")
    state = ctx.lifecycle_state
    state.selected_protocol, state.auth_required = "native", True
    state.credential_sessions[("reader", "correct", ctx.credential.source)] = selected
    state.auth_attempts = [{"username": "reader", "password": "correct", "source": ctx.credential.source, "ok": True}]
    return AuditRecord.from_mapping(
        {
            **prior.to_dict(),
            "status": "valid_credentials",
            "provided_credentials_ok": True,
            "effective_username": "reader",
            "effective_password": "correct",
            "provided_username": "reader",
            "provided_password": "correct",
            "credentials_source": ctx.credential.source,
            "credential_attempts": list(state.auth_attempts),
        },
        module="clickhouse",
        service="clickhouse",
    )


def query(session, sql, **kwargs):
    assert session.username == "reader" and session.password == "correct"
    assert kwargs.get("discovery") is True
    trace("rpc", kind="catalogue_or_configuration", sql=sql)
    if "FROM system.tables" in sql and "create_table_query" in sql:
        assert "WHERE (database,name) IN" in sql and "'config_a'" in sql

        def rows():
            yield ["app", "ordinary", "", ""]
            yield ["app", "config_a", DDL, ""]
            # Advancing here means the real config reader scanned and committed
            # the closed previous row. Its FindingStore acknowledgement is
            # independently traced below, including in JSON mode (no live sink).
            trace("configuration_prefix_delivered")
            if MODE == "sigint":
                write_json("ready.json", {"phase": "next_configuration_row", "pid": os.getpid()})
                deadline = time.monotonic() + 12
                while not (OUT / "release").exists():
                    if time.monotonic() >= deadline:
                        raise RuntimeError("owned configuration release deadline")
                    time.sleep(0.005)
                trace("released")
            yield ["app", "config_b", "", ""]

        return rows(), None
    if "FROM system.tables" in sql:
        return [
            ["app", "ordinary", "MergeTree", "", "", "", 1, 1],
            ["app", "config_a", "MergeTree", "", "", "", 0, 0],
            ["app", "config_b", "MergeTree", "", "", "", 0, 0],
            ["system", "tables", "SystemTables", "", "", "", 0, 0],
            ["system", "dictionaries", "SystemDictionaries", "", "", "", 0, 0],
        ], None
    if "FROM system.columns" in sql:
        return [
            ["app", "ordinary", "payload", "String", 1, 0, 0],
            ["app", "config_a", "id", "UInt64", 1, 0, 0],
            ["app", "config_b", "id", "UInt64", 1, 0, 0],
            *[
                ["system", "tables", field, "String", index, 0, 0]
                for index, field in enumerate(("database", "name", "create_table_query", "engine_full"), 1)
            ],
            *[
                ["system", "dictionaries", field, "String", index, 0, 0]
                for index, field in enumerate(("database", "name", "source"), 1)
            ],
        ], None
    if "FROM system.parts" in sql:
        return [], None
    if sql == "SELECT database,name FROM system.dictionaries ORDER BY database,name":
        return [], None
    raise AssertionError("unapproved controlled metadata query: " + sql)


original_record_location = FindingStore.record_location


def record_location(self, key, finding, location):
    original_record_location(self, key, finding, location)
    value = finding.get("value")
    if value in {ORDINARY, URI}:
        trace("committed_finding", sha256=hashlib.sha256(value.encode()).hexdigest(), location=dict(location))


cast(Any, FindingStore).record_location = record_location
cast(Any, actions)._query_rows = query


def forbid_connection(*_args, **_kwargs):
    raise AssertionError("controlled coordinator harness must not open any network client")


actions._connect_and_probe = forbid_connection
actions._open_operational_session = forbid_connection
actions._open_clickhouse_client = forbid_connection
# Avoid active capability probes; the real ordinary-actions orchestration stays.
actions._collect_capabilities = lambda *_a, **_kw: (True, None, None, 1, None, None)
args = parse_args(
    [
        "clickhouse",
        "-t",
        "127.0.0.1:9000",
        "-u",
        "reader",
        "-p",
        "correct",
        "--protocol",
        "native",
        "--database",
        "default",
        "--discover",
        "--checkpoint",
        str(OUT / "checkpoint.json"),
        "--workers",
        "1",
        "--retries",
        "0",
        "--timeout",
        "1",
        "--no-color",
        "-f",
        FORMAT,
        "-o",
        str(OUT / ("saved." + FORMAT)),
    ]
)
set_console_no_color(True)
spec = stage.build_clickhouse_spec(args)
assert spec.data is not None
spec = replace(spec, detect=detect, detect_async=None, async_detect_sync_hook=None, auth=auth)
runner = AuditCommandRunner(args=args, spec=spec)
RUNNERS.append(runner)
original_pipeline = runner._run_target_pipeline


def tracked_pipeline(*pipeline_args, **pipeline_kwargs):
    try:
        return original_pipeline(*pipeline_args, **pipeline_kwargs)
    finally:
        WORKER_DONE.set()
        write_json("worker_done.json", {"done": True})


cast(Any, runner)._run_target_pipeline = tracked_pipeline
code = 0
try:
    result = runner.run_plan(stage.build_clickhouse_plan(args))
    write_json("normal_result.json", {"record_count": result.record_count, "detected_count": result.detected_count})
except KeyboardInterrupt:
    trace("coordinator_done")
    write_json("coordinator_done.json", {"done": True})
    deadline = time.monotonic() + 12
    while not (OUT / "release").exists() and time.monotonic() < deadline:
        time.sleep(0.005)
    if not WORKER_DONE.wait(timeout=4):
        raise RuntimeError("owned data worker did not stop after release") from None
    code = 130
finally:
    runner._close_all_lifecycle_states()
    write_json(
        "final.json",
        {
            "code": code,
            "worker_done": WORKER_DONE.is_set(),
            "closes": [client.closes for client in CLIENTS],
            "active_ledgers": len(runner._active_credential_ledgers),
            "completed_ledgers": len(runner._completed_credential_ledgers),
        },
    )
raise SystemExit(code)
