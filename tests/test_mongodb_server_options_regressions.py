"""Real PyMongo against an owned delayed wire peer, not a real MongoDB product."""

import json
import socket
import struct
import threading
import time
from contextlib import contextmanager, nullcontext
from types import SimpleNamespace
from typing import Any

import pymongo
import pytest
from bson import BSON
from pymongo.errors import OperationFailure

from redposture_core.clients.mongodb import MongoAuditClient
from redposture_core.modules.mongodb.server_options import scan_server_options
from redposture_core.storage_discovery import DiscoveryCollector


@contextmanager
def peer():
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(0.05)
    stopping = threading.Event()
    workers: list[threading.Thread] = []
    sockets: list[socket.socket] = []
    calls: list[str] = []

    def read(conn, n):
        result = b""
        while len(result) < n:
            data = conn.recv(n - len(result))
            if not data:
                raise EOFError()
            result += data
        return result

    def handle(conn):
        try:
            conn.settimeout(2)
            while not stopping.is_set():
                head = read(conn, 16)
                size, ident, _, opcode = struct.unpack("<iiii", head)
                raw = read(conn, size - 16)
                if opcode == 2004:
                    end = raw.index(b"\0", 4)
                    doc = BSON(raw[end + 9 :]).decode()
                else:
                    assert opcode == 2013
                    doc = BSON(raw[5:]).decode()
                name = next(iter(doc))
                calls.append(name)
                result: dict[str, Any]
                if name.lower() in {"ismaster", "hello"}:
                    result = {
                        "ok": 1,
                        "ismaster": True,
                        "isWritablePrimary": True,
                        "helloOk": True,
                        "maxWireVersion": 17,
                        "minWireVersion": 0,
                        "logicalSessionTimeoutMinutes": 30,
                    }
                elif name == "getCmdLineOpts":
                    stopping.wait(2.0)
                    result = {"ok": 1, "parsed": {"storage": {"dbPath": "/qa/data"}}, "argv": ["mongod"]}
                else:
                    result = {"ok": 1}
                response = (
                    (struct.pack("<iqii", 0, 0, 0, 1) + BSON.encode(result))
                    if opcode == 2004
                    else b"\0" * 5 + BSON.encode(result)
                )
                conn.sendall(
                    struct.pack("<iiii", len(response) + 16, 1, ident, 1 if opcode == 2004 else 2013) + response
                )
        except (EOFError, OSError):
            pass
        finally:
            conn.close()

    def accept():
        while not stopping.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            sockets.append(conn)
            worker = threading.Thread(target=handle, args=(conn,))
            workers.append(worker)
            worker.start()

    server = threading.Thread(target=accept)
    server.start()
    try:
        yield listener.getsockname()[1], calls
    finally:
        stopping.set()
        listener.close()
        for conn in sockets:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        server.join(2)
        for worker in workers:
            worker.join(2)
        assert not server.is_alive() and not any(w.is_alive() for w in workers)


def make_collector():
    return DiscoveryCollector(
        "mongodb",
        SimpleNamespace(args=SimpleNamespace(discover_time=30, debug=True), debug_emit=lambda s: None),
        {"status": "open_no_auth"},
    )


@pytest.mark.parametrize("external_deadline", [False, True], ids=["current-source", "csot-control"])
def test_server_options_honours_remaining_target_deadline(external_deadline):
    with peer() as (port, calls):
        with pymongo.MongoClient(
            "127.0.0.1", port, directConnection=True, connect=False, socketTimeoutMS=3000, serverSelectionTimeoutMS=1000
        ) as raw:
            raw.admin.command("ping")
            c = make_collector()
            c.deadline = time.monotonic() + 0.2
            started = time.monotonic()
            with pymongo.timeout(0.2) if external_deadline else nullcontext():
                scan_server_options(c, MongoAuditClient(raw))
            elapsed = time.monotonic() - started
            assert calls.count("getCmdLineOpts") <= 1
            assert c.result()["status"] != "complete"
            assert elapsed < 0.8, f"{elapsed:.3f}s spent with only0.200s target budget; peer delay2s"


def test_server_options_keeps_full_unavailable_reason_in_debug_or_json():
    detail = "unavailable server options: " + ("diagnostic-" * 45) + "FULL-CAUSE-END"

    class Client:
        def run_command(self, *args):
            raise OperationFailure(detail, code=12345)

    logs = []
    c = make_collector()
    c.ctx.debug_emit = logs.append
    scan_server_options(c, Client())
    report = c.result()
    assert report["status"] == "partial" and not report["findings"]
    assert "FULL-CAUSE-END" in json.dumps(report) + "\n".join(logs)


def test_server_options_keeps_shorter_configured_request_timeout():
    with peer() as (port, calls):
        with pymongo.MongoClient(
            "127.0.0.1",
            port,
            directConnection=True,
            connect=False,
            socketTimeoutMS=3000,
            serverSelectionTimeoutMS=1000,
        ) as raw:
            raw.admin.command("ping")
            c = make_collector()
            c.deadline = time.monotonic() + 10
            c.ctx.args.timeout = 0.2
            started = time.monotonic()
            scan_server_options(c, MongoAuditClient(raw))
            assert time.monotonic() - started < 0.8
            assert calls.count("getCmdLineOpts") <= 1
            assert c.result()["status"] == "partial"


@pytest.mark.parametrize("option", ["socketTimeoutMS", "timeoutMS"])
def test_target_scope_never_extends_selected_driver_timeout(option):
    with peer() as (port, calls):
        options = {"socketTimeoutMS": 3000, "serverSelectionTimeoutMS": 1000, option: 200}
        with pymongo.MongoClient("127.0.0.1", port, directConnection=True, connect=False, **options) as raw:
            raw.admin.command("ping")
            c = make_collector()
            c.deadline = time.monotonic() + 10
            c.ctx.args.timeout = 5
            started = time.monotonic()
            scan_server_options(c, MongoAuditClient(raw))
            assert time.monotonic() - started < 0.8
            assert calls.count("getCmdLineOpts") <= 1
            assert c.result()["status"] == "partial"
