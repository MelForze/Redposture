"""ClickHouse negatives require a complete status frame from its exact request."""

from __future__ import annotations

import asyncio
import hashlib
from types import SimpleNamespace
from typing import Any, cast

import pytest
from clickhouse_connect.driver.exceptions import DatabaseError, OperationalError

from redposture_core.clients import async_clickhouse_http_detect as http_detect
from redposture_core.clients.async_clickhouse_detect import NativeClickHouseIO
from redposture_core.clients.async_http_detect import AsyncHttpFallback
from redposture_core.modules.clickhouse import actions


class Socket:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class MemoryIO:
    """The transport reads original bytes; no sockets or driver decisions mocked."""

    def __init__(self, chunks, *, forbid_read_after_chunks=False):
        self.chunks = list(chunks)
        self.sockets: dict[Any, Any] = {}
        self.sock = Socket()
        self.sent = []
        self.opened = []
        self.forbid_read_after_chunks = forbid_read_after_chunks

    async def open(self, address, timeout):
        self.opened.append((address, timeout))
        self.sockets[self.sock] = timeout
        return self.sock

    async def recv(self, sock, size):
        assert sock is self.sock
        if not self.chunks:
            if self.forbid_read_after_chunks:
                pytest.fail("A complete foreign status line must not await HTTP headers or EOF")
            return b""
        chunk = self.chunks.pop(0)
        head, tail = chunk[:size], chunk[size:]
        if tail:
            self.chunks.insert(0, tail)
        return head

    async def recv_exact(self, sock, size):
        result = bytearray()
        while len(result) < size:
            chunk = await self.recv(sock, size - len(result))
            if not chunk:
                raise ConnectionError("unexpected EOF")
            result.extend(chunk)
        return bytes(result)

    async def sendall(self, sock, payload):
        assert sock is self.sock
        self.sent.append(payload)


@pytest.fixture(autouse=True)
def no_environment_proxy(monkeypatch):
    from clickhouse_connect.driver import httputil

    monkeypatch.setattr(httputil, "check_env_proxy", lambda *_: None)


def adapter(backend):
    return http_detect.NativeClickHouseHttp(backend, "127.0.0.1", 8123, 0.5, "default", "", "default", None, None)


async def exchange(transport, payload=b"SELECT version(), timezone()", *, path="/chosen"):
    return await transport._drive(
        lambda: transport.pool.request("POST", f"http://127.0.0.1:8123{path}?database=default", body=payload)
    )


def test_fragmented_complete_resp_is_bound_to_readonly_query_before_eof():
    backend = MemoryIO([b"-ERR ", b"unknown command\r", b"\n"], forbid_read_after_chunks=True)
    t = adapter(backend)
    with pytest.raises(http_detect.ClickHouseHttpProtocolMismatch) as error:
        asyncio.run(exchange(t))
    evidence = error.value.evidence
    assert evidence == {
        "endpoint": "http://127.0.0.1:8123/chosen",
        "request_method": "POST",
        "probe_sql": "SELECT version(), timezone()",
        "response_complete": True,
        "foreign_protocol": "resp_unknown_command",
        "status_line_bytes": len(b"-ERR unknown command\r\n"),
        "status_line_sha256": hashlib.sha256(b"-ERR unknown command\r\n").hexdigest(),
    }
    assert len(backend.sent) == 1 and backend.sent[0].endswith(b"SELECT version(), timezone()")
    assert backend.opened == [(("127.0.0.1", 8123), 0.5)]
    assert backend.sock.closed and not backend.sockets


@pytest.mark.parametrize("frame", [b"-ERR unknown command", b"-NOAUTH Authentication required\r\n", b""])
def test_partial_gate_or_eof_never_becomes_terminal_negative(frame):
    backend = MemoryIO([frame] if frame else [])
    t = adapter(backend)
    with pytest.raises(AsyncHttpFallback):
        asyncio.run(exchange(t))
    assert t.last_response_evidence is None
    assert backend.sock.closed


@pytest.mark.parametrize("status", [200, 401, 403, 407, 429, 502])
def test_complete_http_response_preserves_status_and_body_never_resp_fingerprints(status):
    body = b"-ERR unknown command\r\n"
    frame = f"HTTP/1.1 {status} Lab\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body
    backend = MemoryIO([frame])
    t = adapter(backend)
    response = asyncio.run(exchange(t))
    assert response.status == status and response.data == body
    assert t.last_response_evidence["http_status"] == status
    assert t.last_response_evidence["response_complete"] is True
    assert t.last_response_evidence["response_bytes"] == len(body)
    assert "foreign_protocol" not in t.last_response_evidence
    assert len(backend.sent) == 1
    assert backend.sock.closed


def test_partial_http_body_cannot_leave_complete_response_evidence():
    backend = MemoryIO([b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort"])
    t = adapter(backend)
    with pytest.raises(AsyncHttpFallback):
        asyncio.run(exchange(t))
    assert t.last_response_evidence is None and backend.sock.closed


@pytest.mark.parametrize("status", [401, 403, 407, 429, 500, 502, 503])
@pytest.mark.parametrize("legacy", [False, True])
def test_generic_sdk_http_gate_only_lowers_confidence(status, legacy):
    message = (
        f"HTTPDriver for http://127.0.0.1:8123 returned response code {status})\n denied"
        if legacy
        else f"HTTP driver received HTTP status {status}, server response: denied"
    )
    error = DatabaseError(message)
    info = actions._classify_clickhouse_exception(error, "http")
    assert info.kind == "identity_unconfirmed"
    assert not info.confirms_service and info.auth_required is None
    assert not info.retryable


@pytest.mark.parametrize("status", [401, 403, 407, 429, 503])
def test_target_bound_completed_http_gate_survives_sdk_error_redaction(status):
    evidence = {"response_complete": True, "http_status": status, "endpoint": "http://127.0.0.1:8123/"}
    transport = SimpleNamespace(last_response_evidence=evidence)
    error = NativeClickHouseIO._http_probe_error(DatabaseError("The ClickHouse server returned an error."), transport)
    assert error.kind == "identity_unconfirmed" and not error.confirms_service
    assert error.auth_required is None and not error.retryable
    assert error.protocol_evidence == evidence


def test_target_bound_http_status_never_overrules_genuine_clickhouse_error_code():
    evidence = {"response_complete": True, "http_status": 401}
    error = DatabaseError("redacted")
    error.code = 516
    result = NativeClickHouseIO._http_probe_error(error, SimpleNamespace(last_response_evidence=evidence))
    assert result.confirms_service and result.kind == "auth" and result.auth_required is True
    assert result.protocol_evidence == evidence


def test_incomplete_http_gate_metadata_cannot_override_sdk_verdict():
    error = DatabaseError("The ClickHouse server returned an error.")
    expected = actions._classify_clickhouse_exception(error, "http")
    actual = NativeClickHouseIO._http_probe_error(
        error, SimpleNamespace(last_response_evidence={"response_complete": False, "http_status": 401})
    )
    assert actual.kind == expected.kind


@pytest.mark.parametrize("code", [97, 516, 497])
def test_structured_driver_clickhouse_code_keeps_identity_even_redacted(code):
    error = DatabaseError("server error")
    error.code = code
    error.name = None
    info = actions._classify_clickhouse_exception(error, "http")
    assert info.confirms_service and info.code == code
    assert info.auth_required is (True if code == 516 else None)
    assert info.access_limited is (code == 497)


def test_textual_resp_in_sdk_exception_is_not_target_frame_evidence():
    info = actions._classify_clickhouse_exception(
        OperationalError("BadStatusLine('-ERR unknown command\\r\\n')"), "http"
    )
    assert info.kind != "protocol_mismatch" and not info.confirms_service
    assert info.protocol_evidence is None


@pytest.mark.parametrize("timeout", [0.5, 1])
def test_native_transport_maps_own_complete_resp_to_typed_probe_result(timeout):
    backend = MemoryIO([b"-ERR unknown command\r\n"], forbid_read_after_chunks=True)
    native = NativeClickHouseIO.__new__(NativeClickHouseIO)
    native.io, native.sessions, native.http_sessions = cast(Any, backend), {}, {}
    result = asyncio.run(
        native._connect_http("127.0.0.1", 8123, timeout, "default", "", database="default", tls_config=None, proxy=None)
    )
    assert result.kind == "protocol_mismatch" and not result.confirms_service
    assert result.error.protocol_evidence["response_complete"] is True
    assert result.error.protocol_evidence["foreign_protocol"] == "resp_unknown_command"
    assert len(backend.sent) == 1 and backend.sock.closed
    assert backend.opened == [(("127.0.0.1", 8123), timeout)]


@pytest.mark.parametrize("secure", [False, True])
@pytest.mark.parametrize("case", ["resp", "partial", "gate", "json"])
def test_original_driver_wire_response_is_bound_to_query_and_tls(case, secure, mtls_material):
    import hashlib
    import json
    import ssl

    from tests.test_async_clickhouse_http_faults import exchange as wire_peer
    from tests.test_async_clickhouse_http_faults import tls_config

    context = None
    if secure:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(mtls_material["server_cert"], mtls_material["server_key"])
    if case in {"resp", "partial"}:
        body = b"-ERR unknown command\r\n" if case == "resp" else b"-ERR unknown command"
        frame = body
    else:
        body = (
            json.dumps({"title": "qdrant - vector search engine", "version": "1.15.5", "commit": "qa-wire"}).encode()
            if case == "json"
            else b'{"message":"Authentication required"}'
        )
        frame = (
            f"HTTP/1.1 {200 if case == 'json' else 401} Lab\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )

    async def run():
        async with wire_peer(
            frame, secure_context=context, tls=tls_config() if secure else None, close_after_response=case != "resp"
        ) as (t, requests, closed):
            native = NativeClickHouseIO.__new__(NativeClickHouseIO)
            native.io, native.sessions, native.http_sessions = t.io, {}, {}
            operation = native._connect_http(
                "127.0.0.1",
                t.port,
                1,
                "default",
                "",
                database="default",
                tls_config=tls_config() if secure else None,
                proxy=None,
            )
            if case == "partial":
                with pytest.raises(AsyncHttpFallback):
                    await operation
            else:
                result = await operation
                assert not result.confirms_service and result.session is None
                assert result.error is not None and result.error.protocol_evidence is not None
                proof = result.error.protocol_evidence
                assert proof["endpoint"] == f"{'https' if secure else 'http'}://127.0.0.1:{t.port}/"
                assert proof["probe_sql"] == "SELECT version(), timezone()"
                if case == "resp":
                    assert result.kind == "protocol_mismatch"
                    assert proof["foreign_protocol"] == "resp_unknown_command"
                elif case == "gate":
                    assert result.kind == "identity_unconfirmed"
                    assert proof["http_status"] == 401
                else:
                    assert result.kind != "protocol_mismatch"
                    assert proof["http_status"] == 200 and proof["response_complete"] is True
                    assert proof["response_sha256"] == hashlib.sha256(body).hexdigest()
            assert len(requests) == 1 and requests[0][1] == b"SELECT version(), timezone()"
            await asyncio.wait_for(closed.wait(), 2)

    asyncio.run(run())


def lifecycle_context(protocol="http"):
    from redposture_core.modules.clickhouse import stage

    args = SimpleNamespace(protocol=protocol, timeout=0.5, retries=0, enum_cve=False)
    ctx = SimpleNamespace(
        args=args,
        host="127.0.0.1",
        port=8123,
        target=None,
        credential=SimpleNamespace(username=None, password=None, source="anonymous"),
        lifecycle_state=actions.ClickHouseLifecycleState(),
    )
    return ctx, stage._build_clickhouse_host_stage_options(args)


def test_generic_gate_lifecycle_never_becomes_confirmed_clickhouse(monkeypatch):
    evidence = {
        "endpoint": "http://127.0.0.1:8123/",
        "request_method": "POST",
        "probe_sql": "SELECT version(), timezone()",
        "response_complete": True,
        "http_status": 401,
    }
    error = actions._ChProbeError("HTTP status 401", kind="identity_unconfirmed", protocol_evidence=evidence)
    calls = []

    def probe(*args, **kwargs):
        calls.append(args[0])
        return actions._probe_result(None, error)

    monkeypatch.setattr(actions, "_connect_and_probe", probe)
    ctx, options = lifecycle_context()
    result = actions.detect_clickhouse(ctx, options)
    assert result["status"] == "unverified" and result["is_clickhouse"] is False
    assert result["auth_required"] is None
    assert result["detection_protocol_evidence"] == [evidence]
    assert result["detection_protocol_evidence_count"] == 1
    assert calls == ["http"]


@pytest.mark.parametrize("native_positive", [False, True])
def test_http_foreign_proof_never_skips_or_overrules_native_alternative(monkeypatch, native_positive):
    evidence = {
        "endpoint": "http://127.0.0.1:8123/",
        "response_complete": True,
        "foreign_protocol": "resp_unknown_command",
        "status_line_bytes": len(b"-ERR unknown command\r\n"),
        "status_line_sha256": hashlib.sha256(b"-ERR unknown command\r\n").hexdigest(),
    }
    calls = []

    def probe(protocol, *args, **kwargs):
        calls.append(protocol)
        if protocol == "http":
            return actions._probe_result(
                None,
                actions._ChProbeError("Complete foreign status", kind="protocol_mismatch", protocol_evidence=evidence),
            )
        if native_positive:
            return actions._probe_result(actions._ChSession("native", object(), "default", "", "default"))
        return actions._probe_result(None, actions._ChProbeError("timed out", kind="transport", retryable=True))

    monkeypatch.setattr(actions, "_connect_and_probe", probe)
    ctx, options = lifecycle_context("auto")
    result = actions.detect_clickhouse(ctx, options)
    assert calls == ["http", "native"]
    if native_positive:
        assert result["status"] == "open_no_auth" and result["is_clickhouse"] is True
        assert result["auth_required"] is False
    else:
        assert result["status"] == "fail" and result["is_clickhouse"] is False
        assert result["operational_failure"] is True
        assert result["detection_protocol_evidence"] == [evidence]


def test_typed_gate_keeps_existing_operational_retry_policy():
    error = OperationalError("Temporary HTTP backend failure")
    error.http_status = 503
    info = actions._classify_clickhouse_exception(error, "http")
    assert info.kind == "identity_unconfirmed" and info.retryable is True
    assert not info.confirms_service


def test_foreign_proof_does_not_serialize_echoed_request_secrets():
    frame = b"-ERR unknown command 'GET', with args beginning with: 'synthetic-private-value'\r\n"
    backend = MemoryIO([frame], forbid_read_after_chunks=True)
    t = adapter(backend)
    with pytest.raises(http_detect.ClickHouseHttpProtocolMismatch) as error:
        asyncio.run(exchange(t))
    proof = error.value.evidence
    assert proof["status_line_bytes"] == len(frame)
    assert proof["status_line_sha256"] == hashlib.sha256(frame).hexdigest()
    assert "synthetic-private-value" not in repr(proof)
    assert "synthetic-private-value" not in str(error.value)
