"""Bounded one-socket transport keeps the normal Mongo audit decision tree."""

from __future__ import annotations

import struct
from types import SimpleNamespace
from typing import Any

import pytest
from bson import BSON
from pymongo.errors import OperationFailure

from redposture_core.clients import mongodb
from redposture_core.clients.scan_mongodb_wire import ScanMongoFactory, ScanMongoWire, WireUnsupported


class Socket:
    def __init__(self, data):
        self.data = data
        self.sent = []
        self.closed = False

    def recv(self, n):
        result, self.data = self.data[: min(n, 3)], self.data[min(n, 3) :]
        return result

    def sendall(self, value):
        self.sent.append(value)

    def close(self):
        self.closed = True


def client(payload, *, opcode=2013, response_to=1):
    body = payload if isinstance(payload, bytes) else struct.pack("<iB", 0, 0) + BSON.encode(payload)
    sock = Socket(struct.pack("<iiii", 16 + len(body), 99, response_to, opcode) + body)
    c = ScanMongoWire(ScanMongoFactory(None), "mongodb://127.0.0.1:27017/", {"socketTimeoutMS": 500})
    c.sock = sock
    return c, sock


@pytest.mark.parametrize("name", ("hello", "isMaster", "buildInfo", "listDatabases"))
def test_readonly_command_has_correlated_frame_and_releases_socket(name):
    c, sock = client({"ok": 1, "maxWireVersion": 21, "isWritablePrimary": True})
    result = c.command("admin", name)
    assert result["ok"] == 1 and len(sock.sent) == 1
    frame = sock.sent[0]
    length, request_id, _, opcode = struct.unpack("<iiii", frame[:16])
    assert length == len(frame) and request_id == 1
    assert opcode == (2004 if name.lower() in {"hello", "ismaster"} else 2013)
    c.close()
    assert sock.closed


@pytest.mark.parametrize(
    "body,opcode,response_to",
    [
        (b"\0\0\0\0\0" + BSON.encode({"ok": 1}), 2013, 999),
        (b"\x01\0\0\0\0" + BSON.encode({"ok": 1}), 2013, 1),
        (b"\0\0\0\0\x01" + BSON.encode({"ok": 1}), 2013, 1),
        (b"\0\0\0\0\0" + BSON.encode({"ok": 1}) + b"junk", 2013, 1),
        (b"\0\0\0\0\0" + b"\x05\0\0\0x", 2013, 1),
        (b"\0\0\0\0\0" + BSON.encode({"ok": 1}), 2012, 1),
        (b"\0" * 20, 1, 1),
    ],
)
def test_unsupported_frames_require_sdk_verification_not_negative_identity(body, opcode, response_to):
    c, sock = client(body, opcode=opcode, response_to=response_to)
    with pytest.raises(WireUnsupported):
        c.command("admin", "hello")
    assert c.factory.needs_sdk and sock.closed


def test_truncated_frame_is_never_a_success():
    c, sock = client({"ok": 1, "maxWireVersion": 21})
    sock.data = sock.data[:-1]
    with pytest.raises(ConnectionError):
        c.command("admin", "hello")
    assert sock.closed


@pytest.mark.parametrize("command", ("dropDatabase", "insert", "delete", "find", "count"))
def test_auth_and_data_operations_are_not_implemented(command):
    c, sock = client({"ok": 1})
    with pytest.raises(WireUnsupported):
        c.command("admin", command)
    assert c.factory.needs_sdk and not sock.sent


def test_permission_error_preserves_driver_type_and_code():
    c, sock = client({"ok": 0, "code": 13, "errmsg": "not authorized"})
    with pytest.raises(OperationFailure) as error:
        c.command("admin", "listDatabases")
    assert error.value.code == 13 and sock.closed


def test_scoped_factory_is_reset_and_never_used_for_credentials(monkeypatch):
    calls = []

    def custom(*args, **kwargs):
        calls.append("wire")
        return object()

    def driver(*args, **kwargs):
        calls.append("sdk")
        return object()

    monkeypatch.setattr(mongodb, "_load_pymongo", lambda: SimpleNamespace(MongoClient=driver))
    with mongodb.scan_client_factory(custom):
        mongodb.open_mongodb_client("127.0.0.1", 27017)
        mongodb.open_mongodb_client("127.0.0.1", 27017, username="reader", password="pw")
    mongodb.open_mongodb_client("127.0.0.1", 27017)
    assert calls == ["wire", "sdk", "sdk"]


@pytest.mark.parametrize("first_response", ["unsupported", "truncated"])
def test_unsupported_wire_shape_retries_original_sdk_through_selected_proxy(first_response):
    import socketserver
    import threading
    from contextlib import contextmanager

    from tests.test_network_fingerprint_matrix import _native_response, _read_exact
    from tests.test_proxy_end_to_end import _running, _TunnelProxy
    from tests.test_scan_accuracy import _run_cli, _scan_command

    attempts = []
    lock = threading.Lock()

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(1)
            try:
                initial = _read_exact(self.request, 4)
                with lock:
                    attempts.append(initial)
                    first = len(attempts) == 1
                if first:
                    size = struct.unpack("<i", initial)[0]
                    request_id, _, _ = struct.unpack("<iii", _read_exact(self.request, 12))
                    _read_exact(self.request, size - 16)
                    if first_response == "truncated":
                        self.request.sendall(struct.pack("<iiii", 100, 1, request_id, 2013))
                        return
                    body = b"unsupported-compression"
                    self.request.sendall(struct.pack("<iiii", 16 + len(body), 1, request_id, 2012) + body)
                else:
                    _native_response("mongodb", self.request, initial)
            except (OSError, EOFError):
                pass

    @contextmanager
    def peer():
        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        s = Server(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        t.start()
        try:
            yield s.server_address[1]
        finally:
            s.shutdown()
            s.server_close()
            t.join(2)

    proxy = _TunnelProxy("socks5h")
    with peer() as port, _running(proxy):
        result = _run_cli(
            _scan_command(f"127.0.0.1:{port}", "mongodb", ["--proxy", f"socks5://127.0.0.1:{proxy.server_address[1]}"])
        )
        assert result["identified"] == 1 and result["results"][0]["version"] == "7.0.14", result
        assert len(attempts) >= 3, "original SDK monitoring/application path was not reached"
        assert len(proxy.requested_hosts) == len(attempts)
        assert set(proxy.requested_hosts) == {("127.0.0.1", port)}


@pytest.mark.parametrize(
    "topology",
    [
        {"setName": "replica"},
        {"hosts": ["mongo.invalid:27017"]},
        {"msg": "isdbgrid"},
        {"serviceId": "load-balancer"},
        {"isreplicaset": True},
    ],
)
def test_replica_router_or_load_balanced_topology_keeps_original_sdk_selection(topology):
    c, sock = client({"ok": 1, "isWritablePrimary": True, "maxWireVersion": 21, **topology})
    with pytest.raises(WireUnsupported):
        c.command("admin", "hello")
    assert c.factory.needs_sdk and sock.closed


def test_failed_sdk_fallback_never_erases_already_confirmed_wire_identity(monkeypatch):
    import redposture_core.clients.scan_mongodb_wire as wire_module
    from redposture_core import stage_scan as scan

    records = iter([{"status": "identified"}, {"status": "unverified"}])
    calls = []

    class Runner:
        def __init__(self, **_):
            pass

        def _run_detect_with_state(self, *_):
            calls.append("detect")
            return SimpleNamespace(record=next(records))

        def _is_detected(self, record):
            return record["status"] == "identified"

        def _close_all_lifecycle_states(self):
            calls.append("close")

    monkeypatch.setattr(scan, "AuditCommandRunner", Runner)
    monkeypatch.setattr(scan, "_stage_spec", lambda *_: None)
    monkeypatch.setattr(scan, "_stage_probe_result", lambda _m, _h, _p, _t, _r, outcome: outcome.record)
    monkeypatch.setattr(wire_module, "ScanMongoFactory", lambda _: SimpleNamespace(needs_sdk=True))
    result = scan._stage_probe("mongodb", SimpleNamespace(_proxy_config=object()), "127.0.0.1", 27017, None, None)
    assert result["status"] == "identified"
    assert calls == ["detect", "close", "detect", "close"]


def test_confirmed_hello_survives_sdk_fallback_behind_one_tunnel():
    import socketserver
    import threading

    from tests.test_network_fingerprint_matrix import _read_exact
    from tests.test_proxy_end_to_end import _running
    from tests.test_scan_accuracy import _run_cli, _scan_command
    from tests.test_scan_identity_diagnostics_wire import OneTunnelProxy

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(2)
            try:
                while True:
                    length, request_id, _, opcode = struct.unpack("<iiii", _read_exact(self.request, 16))
                    body = _read_exact(self.request, length - 16)
                    start = body.index(b"\0", 4) + 9 if opcode == 2004 else 5
                    command = BSON(body[start:]).decode()
                    name = next(iter(command)).lower()
                    doc: dict[str, Any]
                    if name in {"hello", "ismaster"}:
                        doc = {
                            "ok": 1.0,
                            "ismaster": True,
                            "isWritablePrimary": True,
                            "minWireVersion": 0,
                            "maxWireVersion": 21,
                            "maxBsonObjectSize": 16777216,
                            "maxMessageSizeBytes": 48000000,
                            "maxWriteBatchSize": 100000,
                        }
                    elif name == "buildinfo":
                        doc = {"ok": 1.0, "version": "7.0.14"}
                    else:
                        doc = {"ok": 0.0, "code": 13, "errmsg": "not authorized"}
                    # A wire form intentionally delegated to the SDK; this is
                    # not a false length/correlation/header fingerprint.
                    flags = 2 if name == "buildinfo" and opcode == 2013 else 0
                    reply = (
                        struct.pack("<iqii", 0, 0, 0, 1) + BSON.encode(doc)
                        if opcode == 2004
                        else struct.pack("<iB", flags, 0) + BSON.encode(doc)
                    )
                    self.request.sendall(
                        struct.pack("<iiii", 16 + len(reply), 1, request_id, 1 if opcode == 2004 else 2013) + reply
                    )
            except (OSError, EOFError):
                pass

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    server = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    proxy = OneTunnelProxy()
    try:
        with _running(proxy):
            report = _run_cli(
                _scan_command(
                    f"127.0.0.1:{server.server_address[1]}",
                    "mongodb",
                    ["--proxy", f"socks5://127.0.0.1:{proxy.server_address[1]}"],
                )
            )
            assert report["identified"] == 1, report
            assert report["results"][0]["auth_required"] is True, report
            assert proxy.rejected > 0, "SDK fallback did not encounter the constrained tunnel"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)
