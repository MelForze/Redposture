"""Actual Oracle host_stage and run_plan cancellation, controlled native I/O."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "redposture.py").is_file())
sys.path.insert(0, str(ROOT))
from redposture_core.cli_args import parse_args  # noqa: E402
from redposture_core.console import Console  # noqa: E402
from redposture_core.discovery_occurrences import OccurrenceRegistry  # noqa: E402
from redposture_core.modules.oracle import actions, stage  # noqa: E402
from redposture_core.stage_runtime import AuditCommandRunner, build_basic_credential_runs  # noqa: E402

OUT, MODE, FMT = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
SECRET = "owned-oracle-stored'password\\42"
LOCK = threading.Lock()
DONE = threading.Event()
CLIENTS = []


def save(name, payload):
    temporary = OUT / ("." + name + ".tmp")
    temporary.write_text(json.dumps(payload))
    temporary.replace(OUT / name)


def trace(event, **payload):
    with LOCK:
        with (OUT / "trace.jsonl").open("a") as handle:
            handle.write(json.dumps({"event": event, **payload}) + "\n")
            handle.flush()


original_add = OccurrenceRegistry.add


def committed_add(self, finding, **kwargs):
    result = original_add(self, finding, **kwargs)
    if finding.get("value") == SECRET:
        row = self.lookup(kwargs["identity"])
        assert row is not None and row["value"] == SECRET
        assert "SYS.ALL_SOURCE" in row["object_path"] and "MAIN" in row["object_path"]
        save(
            "finding_committed.json",
            {
                "pid": os.getpid(),
                "sha256": hashlib.sha256(SECRET.encode()).hexdigest(),
                "place": row["object_path"],
                "registry_lookup_committed": True,
            },
        )
    return result


class Client:
    def __init__(self, **options):
        assert options["username"] == "system" and options["password"] == "oracle"
        assert options["service"] == "FREEPDB1" and options["protocol"] == "tcp"
        self.connection = SimpleNamespace(call_timeout=1000)
        self.closes = 0
        CLIENTS.append(self)

    def close(self):
        self.closes += 1
        trace("client_close", count=self.closes)

    def current_context(self):
        trace("current_context")
        return {"session_user": "SYSTEM", "current_schema": "SYSTEM", "con_name": "FREEPDB1", "cdb_name": "FREE"}

    def server_banner(self):
        return {"version": "23.26.3.0.0", "banner": "Oracle AI Database 26ai Free Release 23.26.3.0.0"}

    def iter_tables(self, schema):
        assert schema == "SYSTEM"
        return iter(())

    def iter_query_rows(self, sql, params=None, **kwargs):
        assert sql.lstrip().startswith("select ") and params == {"owner": "SYSTEM"}
        view = next(
            view
            for view in ("SYS.ALL_SOURCE", "SYS.ALL_SCHEDULER_JOBS", "SYS.ALL_SCHEDULER_JOB_ARGS", "SYS.USER_JOBS")
            if view in sql
        )
        trace("metadata_select", view=view, connection=id(self.connection))
        assert kwargs["deadline"] is not None
        try:
            if view == "SYS.ALL_SOURCE":
                text = "PROCEDURE MAIN AS BEGIN configure(password => '" + SECRET.replace("'", "''") + "'); END;"
                yield {
                    "owner": "SYSTEM",
                    "name": "MAIN",
                    "type": "PROCEDURE",
                    "line": 1,
                    "text": text,
                    "source_last_line": 1,
                    "source_line_count": 1,
                }
                trace("completed_source_object")
            elif view == "SYS.ALL_SCHEDULER_JOBS" and MODE == "sigint":
                witness = json.loads((OUT / "finding_committed.json").read_text())
                save(
                    "ready.json",
                    {"pid": os.getpid(), "committed_sha256": witness["sha256"], "next_fetch_blocked": True},
                )
                deadline = time.monotonic() + 12
                while not (OUT / "release").exists():
                    if time.monotonic() >= deadline:
                        raise TimeoutError("owned Oracle worker release deadline")
                    time.sleep(0.005)
                # A native fetch that returns only after coordinator shutdown
                # cannot publish a row or cause a subsequent metadata SELECT.
                return
        finally:
            trace("cursor_close", view=view)


def opened(_host, _port, **options):
    trace("open_client", service=options["service"], protocol=options["protocol"])
    return Client(**options)


def targets(*_args, **options):
    return [
        {
            "protocol": options["protocol_candidates"][0],
            "service": "FREEPDB1",
            "sid": None,
            "status": "available",
            "exists": True,
            "auth_required": True,
            "error": "authentication required",
        }
    ]


args = parse_args(
    [
        "oracle",
        "-t",
        "qa.invalid:1521",
        "-u",
        "system",
        "-p",
        "oracle",
        "--service",
        "FREEPDB1",
        "--protocol",
        "tcp",
        "--discover",
        "--schema",
        "SYSTEM",
        "--workers",
        "1",
        "--timeout",
        "1",
        "--no-color",
        "-f",
        FMT,
        "-o",
        str(OUT / ("saved." + FMT)),
    ]
)
assert stage.policy.validate_args(args, Console(no_color=True)) is None
args._audit_credential_runs = build_basic_credential_runs(args)
spec = replace(stage.build_oracle_spec(args), detect_async=None)
runner = AuditCommandRunner(
    args=args, spec=spec, logger=object(), console=Console(no_color=True, structured_output=FMT == "json")
)
original_pipeline = runner._run_target_pipeline


def track(*arguments, **kwargs):
    try:
        return original_pipeline(*arguments, **kwargs)
    finally:
        DONE.set()
        save("worker_done.json", {"done": True})


code = 0
with (
    patch.object(actions, "_open_client", opened),
    patch.object(actions, "_probe_listener_targets", targets),
    patch.object(
        actions, "tns_listener_command", return_value={"ok": True, "text": "(DESCRIPTION=(ERR=1189))", "error": None}
    ),
    patch.object(OccurrenceRegistry, "add", committed_add),
    patch.object(runner, "_run_target_pipeline", track),
):
    try:
        runner.run_plan(stage.build_oracle_plan(args))
    except KeyboardInterrupt:
        trace("coordinator_done")
        save("coordinator_done.json", {"done": True})
        deadline = time.monotonic() + 12
        while not (OUT / "release").exists() and time.monotonic() < deadline:
            time.sleep(0.005)
        DONE.wait(3)
        code = 130
    finally:
        save(
            "final.json",
            {
                "code": code,
                "client_closes": [client.closes for client in CLIENTS],
                "worker_done": DONE.is_set(),
                "active_ledgers": len(runner._active_credential_ledgers),
                "completed_ledgers": len(runner._completed_credential_ledgers),
            },
        )
raise SystemExit(code)
