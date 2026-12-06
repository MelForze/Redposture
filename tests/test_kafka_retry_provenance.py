"""Kafka transport failures retain types across retries and protocol fallbacks."""

from __future__ import annotations

import ssl
import struct
from types import SimpleNamespace

from redposture_core.audit_models import AuditRecord
from redposture_core.clients import kafka
from redposture_core.detect_failures import detect_failure_scope, structured_timeout_seen
from redposture_core.modules.kafka import actions, stage


class Socket:
    def __init__(self, response=b"", *, send_error=None, read_error=None):
        self.response = response
        self.send_error = send_error
        self.read_error = read_error
        self.timeout = None
        self.closed = False
        self.sent = []

    def settimeout(self, value):
        self.timeout = value

    def gettimeout(self):
        return self.timeout

    def sendall(self, packet):
        self.sent.append(packet)
        if self.send_error is not None:
            raise self.send_error

    def recv(self, size):
        if self.read_error is not None:
            raise self.read_error
        chunk, self.response = self.response[:size], self.response[size:]
        return chunk

    def close(self):
        self.closed = True


def _ctx(*, port=9092, retries=0, use_tls=False):
    return SimpleNamespace(
        host="qa.invalid",
        port=port,
        args=SimpleNamespace(timeout=0.5, retries=retries),
        lifecycle_state=actions.KafkaLifecycleState(requested_use_tls=use_tls),
    )


def _capture_native(ctx):
    with detect_failure_scope("kafka") as capture:
        assert capture is not None
        result = actions._kafka_lifecycle_detection_record(ctx, ctx.lifecycle_state)
        record = capture.attach(AuditRecord.from_mapping(result, module="kafka", service="kafka"))
    return result, record


def _connections(monkeypatch, results):
    remaining = iter(results)
    calls = []

    def connect(address, *, timeout):
        calls.append((address, timeout))
        value = next(remaining)
        if isinstance(value, BaseException):
            raise value
        return value

    monkeypatch.setattr(kafka.socket, "create_connection", connect)
    return calls


def test_native_retry_retains_timeout_before_later_refusal_without_extra_attempts(monkeypatch):
    calls = _connections(monkeypatch, [TimeoutError("localized deadline"), ConnectionRefusedError("closed")])
    sleeps = []
    monkeypatch.setattr(actions.time, "sleep", sleeps.append)
    ctx = _ctx(retries=1)

    result, record = _capture_native(ctx)

    assert result["error"] == "closed"
    assert structured_timeout_seen(record) is True
    assert record.extra["detect_retry_evidence"]["counts"]["timeout"] >= 1
    assert calls == [(("qa.invalid", 9092), 0.5)] * 2
    assert sleeps == [actions._retry_delay(0)]
    assert ctx.lifecycle_state.transport_retries == 1


def test_connection_error_words_do_not_become_a_typed_timeout(monkeypatch):
    calls = _connections(monkeypatch, [ConnectionRefusedError("peer says timed out")])

    result, record = _capture_native(_ctx())

    assert result["error"] == "connection timeout"  # Existing display normalization is unchanged.
    assert structured_timeout_seen(record) is False
    assert record.extra["detect_retry_evidence"]["counts"] == {"connection_failure": 1}
    assert calls == [(("qa.invalid", 9092), 0.5)]


def test_peer_preview_words_remain_opaque_without_fabricating_a_timeout(monkeypatch):
    peer = Socket(b"HTTP/1.1 504 timed out\r\n\r\n")
    calls = _connections(monkeypatch, [peer])

    result, record = _capture_native(_ctx())

    assert result["error"] == "connection timeout"  # Preserve the old human-readable message.
    assert structured_timeout_seen(record) is None
    evidence = record.extra["detect_retry_evidence"]
    assert evidence["timeout_seen"] is False
    assert evidence["observation_complete"] is False
    assert evidence["counts"].get("timeout", 0) == 0
    assert calls == [(("qa.invalid", 9092), 0.5)]
    assert peer.closed


def test_inferred_tls_fallback_preserves_explicit_timeout_cause_and_wire(monkeypatch):
    initial = Socket()
    fallback = Socket(send_error=ConnectionRefusedError("later failure"))
    calls = _connections(monkeypatch, [initial, fallback])
    failure = ssl.SSLError("TLS handshake failed")
    failure.__cause__ = TimeoutError("localized deadline")
    handshakes = []

    def wrap(sock, *, server_hostname):
        handshakes.append((sock, server_hostname))
        raise failure

    monkeypatch.setattr(kafka, "shared_client_ssl_context", lambda **_kwargs: SimpleNamespace(wrap_socket=wrap))

    result, record = _capture_native(_ctx(port=9093, use_tls=None))

    assert result["error"] == "later failure"
    assert structured_timeout_seen(record) is True
    assert calls == [(("qa.invalid", 9093), 0.5)] * 2
    assert handshakes == [(initial, "qa.invalid")]
    assert initial.closed and fallback.closed
    request = kafka._build_request_header(kafka.KAFKA_API_VERSIONS, 0, 1, kafka.KAFKA_CLIENT_ID)
    assert fallback.sent == [struct.pack(">i", len(request)) + request]


def test_sasl_required_fallback_does_not_discard_its_hidden_timeout(monkeypatch):
    initial = Socket(read_error=ConnectionResetError("connection reset"))
    calls = _connections(monkeypatch, [initial, TimeoutError("localized fallback deadline")])

    result, record = _capture_native(_ctx())

    assert result["is_kafka"] is False
    assert result["error"] == "connection reset"
    assert structured_timeout_seen(record) is True
    assert calls == [(("qa.invalid", 9092), 0.5)] * 2
    assert initial.closed


def test_sasl_probe_timeout_survives_failed_metadata_reconnect(monkeypatch):
    payload = struct.pack(">ihi", 1, 0, 1) + struct.pack(">hhh", kafka.KAFKA_SASL_HANDSHAKE, 0, 1)
    first = Socket(struct.pack(">i", len(payload)) + payload)
    original_recv = first.recv

    def recv(size):
        if not first.response:
            raise TimeoutError("localized handshake deadline")
        return original_recv(size)

    monkeypatch.setattr(first, "recv", recv)
    calls = _connections(monkeypatch, [first, ConnectionRefusedError("reconnect unavailable")])

    result, record = _capture_native(_ctx())

    assert result["is_kafka"] is True
    assert result["auth_required"] is None
    assert result["error"] == "reconnect unavailable"
    assert structured_timeout_seen(record) is True
    assert calls == [(("qa.invalid", 9092), 0.5)] * 2
    assert first.closed
    assert len(first.sent) == 2


def test_native_interpreter_records_typed_timeout_before_normalization():
    import asyncio

    from redposture_core.clients.async_retained_socket import run_native

    calls = []

    class IO:
        sockets = {}

        async def open(self, address, *, timeout):
            calls.append((address, timeout))
            raise TimeoutError("localized native deadline")

    async def run():
        ctx = _ctx()
        with detect_failure_scope("kafka") as capture:
            assert capture is not None
            result = await run_native(
                actions._kafka_lifecycle_detection_record_detect_steps(ctx, ctx.lifecycle_state),
                None,
                {**actions._ASYNC_RETAINED_STEPS, **kafka._ASYNC_RETAINED_STEPS},
                IO(),
            )
            record = capture.attach(AuditRecord.from_mapping(result, module="kafka", service="kafka"))
        assert result["error"] == "connection timeout"
        assert structured_timeout_seen(record) is True
        assert record.extra["detect_retry_evidence"]["counts"] == {"timeout": 1}

    asyncio.run(run())
    assert calls == [(("qa.invalid", 9092), 0.5)]


def test_custom_audit_result_cannot_make_partial_typed_observation_complete(monkeypatch):
    from redposture_core.detect_failures import note_detection_failure

    def custom(*_args, **_kwargs):
        note_detection_failure(ConnectionRefusedError("closed"), operation="custom_connect")
        return {"host": "qa.invalid", "port": 9092, "is_kafka": False, "status": "fail", "error": "timed out"}

    monkeypatch.setattr(actions, "_audit_kafka_host", custom)
    with detect_failure_scope("kafka") as capture:
        assert capture is not None
        result = actions.detect_kafka(_ctx(), {"max_messages": 10})
        record = capture.attach(AuditRecord.from_mapping(result, module="kafka", service="kafka"))

    assert structured_timeout_seen(record) is None
    assert record.extra["detect_retry_evidence"]["observation_complete"] is False


def test_unobserved_ui_fallback_keeps_broker_only_observation_incomplete(monkeypatch):
    from redposture_core.detect_failures import note_detection_failure

    calls = []

    def broker(ctx, _options):
        calls.append("broker")
        note_detection_failure(ConnectionRefusedError("closed"), operation="broker_connect")
        return {"host": ctx.host, "port": ctx.port, "is_kafka": False, "status": "fail", "error": "closed"}

    def ui(_ctx, _state):
        calls.append("ui")
        return {"is_kafka": False, "error": "timed out"}

    monkeypatch.setattr(actions, "detect_kafka", broker)
    monkeypatch.setattr(stage.ui, "detect_ui", ui)
    spec = stage.build_kafka_spec(SimpleNamespace())
    with detect_failure_scope("kafka") as capture:
        assert capture is not None
        assert spec.detect is not None
        record = capture.attach(spec.detect(_ctx()))

    assert calls == ["broker", "ui"]
    assert structured_timeout_seen(record) is None
    assert record.extra["detect_retry_evidence"]["observation_complete"] is False
