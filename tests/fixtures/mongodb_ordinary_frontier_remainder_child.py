"""Finite actual-command remainder harness; controlled SDK boundaries only."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

ROOT = next(path for path in Path(__file__).resolve().parents if (path / "redposture.py").is_file())
sys.path.insert(0, str(ROOT))

from pymongo.errors import OperationFailure  # noqa: E402

from redposture_core import stage_runtime as runtime  # noqa: E402
from redposture_core.cli_args import parse_args  # noqa: E402
from redposture_core.console import set_console_no_color  # noqa: E402
from redposture_core.modules.mongodb import actions, stage  # noqa: E402
from redposture_core.scheduler import NestedSchedulerCancelled  # noqa: E402

OUT = Path(sys.argv[1])
SCENARIO, MODE, FORMAT = sys.argv[2:5]
assert SCENARIO in {
    "anonymous",
    "rejected_anon",
    "unverified_anon",
    "query",
    "nosql",
    "rejected_protected",
    "unverified_protected",
}
assert MODE in {"sigint", "nested", "normal"}
assert SCENARIO != "nosql" or MODE != "nested"
PUBLIC_ANONYMOUS = SCENARIO in {"anonymous", "rejected_anon", "unverified_anon"}
QUERY = {"marker": {"$in": ["only-a", "only-b"]}}
PROJECTION = {"_id": 1, "marker": 1}
COMMAND = {"dbStats": 1}
RESPONSE = {"ok": 1, "objects": 0, "response_marker": "owned-command-response", "stats": {"empty": 0, "items": []}}
COMMAND_COMPLETED = threading.Event()
CLOSE_BLOCKED = threading.Event()
REASON = "owned second-collection interruption " + "complete-cause-" * 20 + "PREFIX-REASON-END"
LOCK = threading.Lock()
WORKER_DONE = threading.Event()
PEERS: list[Any] = []
RUNNERS: list[Any] = []


def write_json(path, payload):
    with path.open("w") as handle:
        json.dump(payload, handle)
        handle.flush()
        os.fsync(handle.fileno())


def trace(event, **fields):
    with LOCK:
        with (OUT / "trace.jsonl").open("a") as handle:
            handle.write(json.dumps({"event": event, **fields}) + "\n")
            handle.flush()
            os.fsync(handle.fileno())


class Client:
    def __init__(self, username):
        self.client = self
        self.username = username
        self.closes = 0
        self.id = len(PEERS)
        PEERS.append(self)

    def call(self, operation, collection=None):
        trace("rpc", operation=operation, collection=collection, user=self.username)

    def hello(self):
        self.call("hello")
        if self.username == "wrong":
            trace("rejected", user=self.username, code=18)
            raise OperationFailure("Authentication failed", 18)
        return {"ok": 1, "isWritablePrimary": True, "minWireVersion": 0, "maxWireVersion": 21}

    def server_info(self):
        self.call("server_info")
        return {"version": "7.0.43"}

    def run_command(self, database, command):
        if command == {"connectionStatus": 1}:
            assert database == "admin"
            self.call("connectionStatus")
            users = [] if self.username == "ghost" else [{"user": self.username, "db": "admin"}]
            if self.username == "ghost":
                trace("identity_unconfirmed", user=self.username)
            return {"authInfo": {"authenticatedUsers": users}}
        assert SCENARIO == "nosql" and database == "app" and command == COMMAND
        self.call("dbStats")
        reply = json.loads(json.dumps(RESPONSE))
        trace("completed", operation="dbStats", response=reply)
        COMMAND_COMPLETED.set()
        return reply

    def list_database_names(self):
        self.call("list_database_names")
        if self.username is None and not PUBLIC_ANONYMOUS:
            raise OperationFailure("anonymous denied", 13)
        return ["app"]

    def list_collection_names(self, database):
        assert database == "app"
        self.call("list_collection_names")
        return ["a_completed", "b_pending"]

    def count_documents(self, database, collection):
        assert database == "app"
        self.call("count_documents", collection)
        trace("completed", operation="count_documents", collection=collection, count=1)
        return 1

    def list_indexes(self, database, collection):
        assert database == "app"
        self.call("list_indexes", collection)
        result = [{"name": "idx_a" if collection == "a_completed" else "idx_b", "key": {"marker": 1}}]
        trace("completed", operation="list_indexes", collection=collection)
        return result

    def find_documents(self, database, collection, **options):
        assert database == "app" and options["limit"] == 5
        assert options["query"] == (QUERY if SCENARIO == "query" else {})
        assert options["projection"] == (PROJECTION if SCENARIO == "query" else None)
        self.call("find_documents", collection)
        if collection == "b_pending":
            if MODE == "nested":
                raise NestedSchedulerCancelled(REASON)
            if MODE == "transport":
                raise ConnectionResetError(REASON)
            if MODE == "sigint":
                trace("blocked", operation="find_documents", collection=collection)
                write_json(OUT / "ready.json", {"operation": "find_documents", "collection": collection})
                deadline = time.monotonic() + 10
                while not (OUT / "release").exists():
                    if time.monotonic() > deadline:
                        raise RuntimeError("owned release deadline")
                    time.sleep(0.005)
                trace("released", collection=collection)
        result = [
            {
                "_id": "row-a" if collection == "a_completed" else "row-b",
                "marker": "only-a" if collection == "a_completed" else "only-b",
            }
        ]
        trace("completed", operation="find_documents", collection=collection)
        return result

    def close(self):
        self.closes += 1
        trace("close", id=self.id, user=self.username, closes=self.closes)
        if (
            SCENARIO == "nosql"
            and MODE == "sigint"
            and self.username == "reader"
            and COMMAND_COMPLETED.is_set()
            and not CLOSE_BLOCKED.is_set()
        ):
            CLOSE_BLOCKED.set()
            trace("blocked_cleanup", operation="close_after_completed_response", user=self.username)
            write_json(OUT / "ready.json", {"operation": "close_after_completed_response", "response": RESPONSE})
            deadline = time.monotonic() + 10
            while not (OUT / "release").exists():
                if time.monotonic() > deadline:
                    raise RuntimeError("owned post-response cleanup release deadline")
                time.sleep(0.005)
            trace("released_cleanup", user=self.username)


def factory(host, port, timeout, **options):
    assert host == "127.0.0.1" and port == 27017
    trace("open", host=host, user=options.get("username"))
    return Client(options.get("username"))


actions._open_client = factory
actions._open_metadata_client = factory
runtime.web_panels.detect_panel = lambda *_args: None
original_init = runtime.AuditCommandRunner.__init__
original_pipeline = runtime.AuditCommandRunner._run_target_pipeline


def track_init(self, *args, **kwargs):
    original_init(self, *args, **kwargs)
    RUNNERS.append(self)


def track_pipeline(self, *args, **kwargs):
    try:
        return original_pipeline(self, *args, **kwargs)
    finally:
        WORKER_DONE.set()
        write_json(OUT / "worker_done.json", {"done": True})


for method_name, replacement in (("__init__", track_init), ("_run_target_pipeline", track_pipeline)):
    setattr(runtime.AuditCommandRunner, method_name, replacement)
command = [
    "mongodb",
    "-t",
    "127.0.0.1:27017",
    "--database",
    "app",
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
if SCENARIO != "anonymous":
    username, password = (
        ("wrong", "wrong")
        if SCENARIO in {"rejected_anon", "rejected_protected"}
        else ("ghost", "maybe")
        if SCENARIO in {"unverified_anon", "unverified_protected"}
        else ("reader", "correct")
    )
    command.extend(["-u", username, "-p", password])
if SCENARIO == "nosql":
    command.extend(["--nosql-cmd", json.dumps(COMMAND)])
else:
    command.extend(["--show-collections", "--show-indexes", "--dump", "5"])
if SCENARIO == "query":
    command.extend(
        [
            "--collection",
            "app.a_completed",
            "--collection",
            "app.b_pending",
            "--query",
            json.dumps(QUERY),
            "--projection",
            json.dumps(PROJECTION),
        ]
    )
args = parse_args(command)
set_console_no_color(bool(args.no_color))
code = 0
try:
    code = stage.run_mongodb_stage(args, object())
except KeyboardInterrupt:
    trace("coordinator_done")
    write_json(OUT / "coordinator_done.json", {"done": True})
    deadline = time.monotonic() + 10
    while not (OUT / "release").exists() and time.monotonic() < deadline:
        time.sleep(0.005)
    WORKER_DONE.wait(timeout=3)
    code = 130
finally:
    write_json(
        OUT / "final.json",
        {
            "code": code,
            "closes": [peer.closes for peer in PEERS],
            "active_ledgers": [len(runner._active_credential_ledgers) for runner in RUNNERS],
            "completed_ledgers": [len(runner._completed_credential_ledgers) for runner in RUNNERS],
            "data_attachments": [len(runner._completed_data_checkpoints) for runner in RUNNERS],
            "scenario": SCENARIO,
            "command_completed": COMMAND_COMPLETED.is_set(),
        },
    )
raise SystemExit(code)
