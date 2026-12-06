"""A real driver's incomplete native Hello retains the configured retry budget."""

import asyncio
import socketserver
import threading
from types import SimpleNamespace

import pytest
from clickhouse_driver import Client
from clickhouse_driver.errors import UnexpectedPacketFromServerError, UnknownPacketFromServerError

from redposture_core.modules.clickhouse import actions, async_detect, stage
from redposture_core.stage_runtime import AuditCredentialRun, AuditHookContext


def _read_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        value = sock.recv(size - len(result))
        if not value:
            raise AssertionError("client did not complete its native Hello")
        result.extend(value)
    return bytes(result)


def _read_varint(sock):
    value = 0
    for offset in range(10):
        byte = _read_exact(sock, 1)[0]
        value |= (byte & 127) << (7 * offset)
        if byte < 128:
            return value
    raise AssertionError("unbounded client varint")


def _read_string(sock):
    size = _read_varint(sock)
    assert size <= 4096
    return _read_exact(sock, size)


@pytest.fixture
def truncated_hello():
    attempts, failures = [], []

    class Peer(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                self.request.settimeout(1)
                assert _read_varint(self.request) == 0
                assert b"python-driver" in _read_string(self.request)
                for _ in range(3):
                    _read_varint(self.request)
                credentials = tuple(_read_string(self.request) for _ in range(3))
                attempts.append(credentials)
                # Hello packet, declared 10-byte server name, only 3 bytes.
                # The normal driver must encounter actual socket EOF while
                # completing its original native string decoder.
                self.request.sendall(b"\x00\x0aCli")
            except BaseException as exc:
                failures.append(exc)

    with socketserver.TCPServer(("127.0.0.1", 0), Peer) as server:
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
        thread.start()
        try:
            yield server.server_address[1], attempts
        finally:
            server.shutdown()
            thread.join(2)
            assert not thread.is_alive()
            assert failures == []


def test_actual_driver_truncated_hello_raises_retryable_eof(truncated_hello):
    port, attempts = truncated_hello
    client = Client(host="127.0.0.1", port=port, database="default", connect_timeout=0.5, send_receive_timeout=0.5)
    try:
        with pytest.raises(EOFError) as raised:
            client.execute("SELECT 1")
    finally:
        client.disconnect()
    assert type(raised.value) is EOFError
    assert attempts == [(b"default", b"default", b"")]
    error = actions._classify_clickhouse_exception(raised.value, "native")
    assert error.kind == "transport" and error.retryable is True
    assert error.confirms_service is False and error.auth_required is None


@pytest.mark.parametrize("route", ["sync", "native"])
@pytest.mark.parametrize("retries", [0, 1])
def test_truncated_hello_uses_exact_existing_module_attempts(monkeypatch, truncated_hello, route, retries):
    port, attempts = truncated_hello
    monkeypatch.setattr(actions, "_retry_delay", lambda _attempt: 0)
    args = SimpleNamespace(timeout=0.5, retries=retries, protocol="native", enum_cve=False)
    ctx = AuditHookContext(
        args=args,
        logger=None,
        host="127.0.0.1",
        port=port,
        credential=AuditCredentialRun(source="anonymous"),
        lifecycle_state=actions.ClickHouseLifecycleState(),
    )
    options = stage._build_clickhouse_host_stage_options(args)
    if route == "native":
        record = asyncio.run(async_detect.detect(ctx, None, options)).to_dict()
    else:
        record = actions.detect_clickhouse(ctx, options)
    assert record["status"] == "fail"
    assert record["operational_failure"] is True
    assert record["detection_error_kind"] == "transport"
    assert record["attempts"] == record["max_attempts"] == retries + 1
    assert record["auth_required"] is None and record["is_clickhouse"] is False
    assert attempts == [(b"default", b"default", b"")] * (retries + 1)
    assert args.timeout == 0.5 and args.retries == retries


@pytest.mark.parametrize("error_type", [UnexpectedPacketFromServerError, UnknownPacketFromServerError])
def test_malformed_packet_remains_a_nonretryable_mismatch(error_type):
    error = actions._classify_clickhouse_exception(error_type("unexpected packet"), "native")
    assert error.kind == "protocol_mismatch" and error.retryable is False
    assert error.confirms_service is False


def test_eof_retry_uses_the_type_instead_of_peer_text():
    error = actions._classify_clickhouse_exception(EOFError("localized"), "native")
    assert error.kind == "transport" and error.retryable is True
    opaque = actions._classify_clickhouse_exception(RuntimeError("Unexpected EOF while reading bytes"), "native")
    assert opaque.kind == "client_error" and opaque.retryable is False
