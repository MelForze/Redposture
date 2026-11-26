"""ACL evidence belongs to one complete response for the requested resource."""

from __future__ import annotations

import struct

import pytest

from redposture_core.clients import kafka


def _response(operation, correlation, topic, code, fault):
    correlation += fault == "correlation"
    topic = "foreign.topic" if fault == "name" else topic
    count = 2 if fault == "duplicate" else -1 if fault == "negative_count" else 1
    partition = 8 if fault == "partition" else 7
    name = kafka._encode_kafka_string(topic)
    if operation == "read":
        item = name + struct.pack(">iihqqii", 1, partition, code, 0, 0, 0, 0)
        response = struct.pack(">iii", correlation, 0, count) + item * max(count, 0)
    elif operation == "write":
        item = name + struct.pack(">iihqq", 1, partition, code, 0, -1)
        response = struct.pack(">ii", correlation, count) + item * max(count, 0) + struct.pack(">i", 0)
    else:
        item = name + struct.pack(">h", code) + (struct.pack(">h", -1) if operation == "create" else b"")
        response = struct.pack(">iii", correlation, 0, count) + item * max(count, 0)
    if fault == "trailing":
        response += b"unparsed"
    elif fault == "truncated":
        response = response[:-1]
    return response


@pytest.mark.parametrize("operation", ["read", "write", "create", "delete"])
@pytest.mark.parametrize("code,expected", [(0, True), (29, False)])
@pytest.mark.parametrize(
    "fault", ["none", "correlation", "name", "duplicate", "negative_count", "trailing", "truncated"]
)
def test_acl_verdict_requires_complete_exact_named_response(monkeypatch, operation, code, expected, fault):
    requests = []

    def send(_sock, **kwargs):
        requests.append(kwargs)
        if operation in {"create", "delete"}:
            reader = kafka._KafkaReader(kwargs["body"])
            assert reader.read_i32() == 1
            topic = reader.read_string(nullable=False)
        else:
            topic = "owned.topic"
        return _response(operation, kwargs["correlation_id"], topic, code, fault)

    monkeypatch.setattr(kafka, "_send_kafka_request", send)
    if operation == "read":
        actual, next_id = kafka._probe_topic_read_permission(object(), 41, "owned.topic", 7, fetch_api_version=4)
    elif operation == "write":
        actual, next_id = kafka._probe_topic_write_permission(object(), 41, "owned.topic", 7)
    elif operation == "create":
        actual, next_id = kafka._probe_create_topic_permission(object(), 41)
    else:
        actual, next_id = kafka._probe_delete_topic_permission(object(), 41)
    assert actual is (expected if fault == "none" else None)
    assert next_id == 42 and len(requests) == 1


@pytest.mark.parametrize("operation", ["read", "write"])
@pytest.mark.parametrize("code", [0, 29])
def test_acl_verdict_cannot_borrow_another_partitions_result(monkeypatch, operation, code):
    monkeypatch.setattr(
        kafka,
        "_send_kafka_request",
        lambda *_args, **_kwargs: _response(operation, 41, "owned.topic", code, "partition"),
    )
    if operation == "read":
        result = kafka._probe_topic_read_permission(object(), 41, "owned.topic", 7, fetch_api_version=4)
    else:
        result = kafka._probe_topic_write_permission(object(), 41, "owned.topic", 7)
    assert result == (None, 42)


@pytest.mark.parametrize("code,expected", [(0, "written"), (29, "denied")])
@pytest.mark.parametrize("fault", ["none", "correlation", "name", "partition", "duplicate", "trailing", "truncated"])
def test_explicit_produce_requires_complete_owned_ack_without_retry(monkeypatch, code, expected, fault):
    requests = []

    def send(_sock, **kwargs):
        requests.append(kwargs)
        return _response("write", 41, "owned.topic", code, fault)

    monkeypatch.setattr(kafka, "_send_kafka_request", send)
    result, next_id = kafka._produce_message_once(object(), 41, "owned.topic", 7, b"qa", None)
    assert result["status"] == (expected if fault == "none" else "unknown")
    assert next_id == 42 and len(requests) == 1


@pytest.mark.parametrize("operation", ["read", "create"])
@pytest.mark.parametrize("code", [0, 29])
def test_nullable_field_length_below_null_sentinel_cannot_prove_acl(monkeypatch, operation, code):
    requests = []

    def send(_sock, **kwargs):
        requests.append(kwargs)
        if operation == "create":
            reader = kafka._KafkaReader(kwargs["body"])
            assert reader.read_i32() == 1
            topic = reader.read_string(nullable=False)
        else:
            topic = "owned.topic"
        payload = _response(operation, kwargs["correlation_id"], topic, code, "none")
        # Records uses int32 NULLABLE_BYTES, ErrorMessage int16 NULLABLE_STRING.
        # The only null sentinel is -1; -2 cannot be a complete valid value.
        return payload[:-4] + struct.pack(">i", -2) if operation == "read" else payload[:-2] + struct.pack(">h", -2)

    monkeypatch.setattr(kafka, "_send_kafka_request", send)
    if operation == "read":
        verdict = kafka._probe_topic_read_permission(object(), 41, "owned.topic", 7, fetch_api_version=4)
    else:
        verdict = kafka._probe_create_topic_permission(object(), 41)
    assert verdict == (None, 42)
    assert len(requests) == 1


@pytest.mark.parametrize("version", [4, 5, 7, 10])
@pytest.mark.parametrize("code,expected", [(0, True), (29, False), (6, None)])
def test_fetch_supported_schema_controls_and_v5_unsupported_guard(monkeypatch, version, code, expected):
    requests = []

    def send(_sock, **kwargs):
        requests.append(kwargs)
        assert kwargs["api_version"] == version
        header = struct.pack(">ii", kwargs["correlation_id"], 0)
        if version >= 7:
            header += struct.pack(">hi", 0, 0)  # top error and session id
        partition = struct.pack(">iihqq", 1, 7, code, 0, 0)
        if version >= 5:
            partition += struct.pack(">q", 0)  # log_start_offset
        partition += struct.pack(">ii", 0, -1)  # empty aborted array, null records
        return header + struct.pack(">i", 1) + kafka._encode_kafka_string("owned.topic") + partition

    monkeypatch.setattr(kafka, "_send_kafka_request", send)
    result = kafka._probe_topic_read_permission(object(), 41, "owned.topic", 7, fetch_api_version=version)
    assert result == (None if version == 5 else expected, 42)
    assert len(requests) == (0 if version == 5 else 1)
