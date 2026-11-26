"""Controlled vendor factories; actual Mongo spec, coordinator and output sink."""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from pymongo.errors import OperationFailure  # noqa: E402

from redposture_core import stage_runtime as runtime  # noqa: E402
from redposture_core.cli_args import parse_args  # noqa: E402
from redposture_core.console import set_console_no_color  # noqa: E402
from redposture_core.modules.mongodb import actions, stage  # noqa: E402

OUT = Path(sys.argv[1])
SCENARIO, FORMAT = sys.argv[2:4]
LOCK = threading.Lock()
WORKER_DONE = threading.Event()
PEERS: list[Any] = []
RUNNERS: list[Any] = []


def write_json(path, value):
    with path.open("w") as handle:
        json.dump(value, handle)
        handle.flush()
        os.fsync(handle.fileno())


def trace(event, **values):
    with LOCK:
        with (OUT / "trace.jsonl").open("a") as handle:
            handle.write(json.dumps({"event": event, **values}) + "\n")
            handle.flush()
            os.fsync(handle.fileno())


def gate(phase, client):
    if client.host != "127.0.0.1":
        return
    expected = {"data": "find", "metadata": "server_info", "identity": "connectionStatus"}.get(SCENARIO)
    if client.username != "reader" or client.password != "correct" or phase != expected:
        return
    trace("blocked", phase=phase, user=client.username)
    write_json(OUT / "ready.json", {"phase": phase, "user": client.username})
    deadline = time.monotonic() + 8
    while not (OUT / "release").exists():
        if time.monotonic() > deadline:
            raise RuntimeError("owned test release deadline")
        time.sleep(0.005)
    trace("released", phase=phase, user=client.username)


class Client:
    def __init__(self, host, username, password, auth_db):
        self.client = self
        self.host, self.username, self.password, self.auth_db = host, username, password, auth_db
        self.closes = 0
        self.id = len(PEERS)
        PEERS.append(self)

    def call(self, operation):
        trace("rpc", operation=operation, host=self.host, user=self.username, password=self.password)

    def hello(self):
        self.call("hello")
        return {"ok": 1, "isWritablePrimary": True, "minWireVersion": 0, "maxWireVersion": 21}

    def server_info(self):
        self.call("server_info")
        gate("server_info", self)
        return {"version": "7.0.43"}

    def run_command(self, database, command):
        assert database == "admin" and command == {"connectionStatus": 1}
        self.call("connectionStatus")
        gate("connectionStatus", self)
        return {"authInfo": {"authenticatedUsers": [{"user": self.username, "db": self.auth_db}]}}

    def list_database_names(self):
        self.call("list_database_names")
        if self.username is None:
            raise OperationFailure("anonymous denied", 13)
        return ["other"] if self.username == "other" else ["app"]

    def list_collection_names(self, database):
        self.call("list_collection_names")
        if self.username is None:
            raise OperationFailure("anonymous denied", 13)
        return ["a", "b", "c"] if self.username == "other" else ["items"]

    def count_documents(self, database, collection):
        self.call("count_documents")
        if self.username is None:
            raise OperationFailure("anonymous denied", 13)
        return 1

    def find_documents(self, database, collection, **options):
        assert (database, collection) == ("app", "items")
        self.call("find_documents")
        gate("find", self)
        return [{"_id": "owned-row", "value": "complete"}]

    def close(self):
        self.closes += 1
        trace("close", id=self.id, host=self.host, user=self.username, closes=self.closes)


def factory(host, port, timeout, **options):
    assert port == 27017
    user, password = options.get("username"), options.get("password")
    trace("open", host=host, user=user, password=password)
    if user == "reader" and password == "wrong":
        raise OperationFailure("Authentication failed", 18)
    return Client(host, user, password, options.get("auth_db", "admin"))


actions._open_client = factory
actions._open_metadata_client = factory
runtime.web_panels.detect_panel = lambda *_args: None
original_init = runtime.AuditCommandRunner.__init__
original_pipeline = runtime.AuditCommandRunner._run_target_pipeline


def track_init(self, *args, **kwargs):
    original_init(self, *args, **kwargs)
    RUNNERS.append(self)


def track_pipeline(self, host, *args, **kwargs):
    try:
        return original_pipeline(self, host, *args, **kwargs)
    finally:
        if host == "127.0.0.1":
            WORKER_DONE.set()
            write_json(OUT / "worker_done.json", {"done": True})


runtime.AuditCommandRunner.__init__ = track_init  # type: ignore[method-assign]
runtime.AuditCommandRunner._run_target_pipeline = track_pipeline  # type: ignore[method-assign]
credentials = OUT / "credentials.txt"
credentials.write_text("reader:wrong\nreader:correct\nother:other\n")
output = OUT / ("saved." + FORMAT)
args = parse_args(
    [
        "mongodb",
        "-t",
        "127.0.0.1:27017,127.0.0.2:27017",
        "-u",
        str(credentials),
        "--database",
        "app",
        "--collection",
        "items",
        "--dump",
        "5",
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
        str(output),
    ]
)
set_console_no_color(bool(args.no_color))  # Same bootstrap policy as cli.main.
code = 0
try:
    code = stage.run_mongodb_stage(args, object())
except KeyboardInterrupt:
    trace("coordinator_done")
    write_json(OUT / "coordinator_done.json", {"done": True})
    deadline = time.monotonic() + 8
    while not (OUT / "release").exists() and time.monotonic() < deadline:
        time.sleep(0.005)
    WORKER_DONE.wait(timeout=3)
    code = 130
finally:
    write_json(
        OUT / "final.json",
        {
            "code": code,
            "closes": [p.closes for p in PEERS],
            "active_ledgers": [len(r._active_credential_ledgers) for r in RUNNERS],
            "completed_ledgers": [len(r._completed_credential_ledgers) for r in RUNNERS],
        },
    )
raise SystemExit(code)
