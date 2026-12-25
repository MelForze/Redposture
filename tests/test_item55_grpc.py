"""Opt-in synthetic generated-protobuf and gRPC framing checks."""

from __future__ import annotations

import os

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run item 55 gRPC fixtures", allow_module_level=True)

from redposture_core.clients import grpc as grpc_client  # noqa: E402
from redposture_core.proto import grpc_health_pb2, grpc_reflection_pb2  # noqa: E402


def _frame(payload: bytes) -> bytes:
    return b"\x00" + len(payload).to_bytes(4, "big") + payload


def test_generated_health_and_reflection_messages_keep_expected_types() -> None:
    health = grpc_health_pb2.HealthCheckResponse(status=grpc_health_pb2.HealthCheckResponse.SERVING)
    assert grpc_client._parse_health_message(health.SerializeToString()) == "SERVING"

    default_health = grpc_health_pb2.HealthCheckResponse()
    assert default_health.SerializeToString() == b""
    assert grpc_client._parse_health_message(default_health.SerializeToString()) == "UNKNOWN"

    reflection = grpc_reflection_pb2.ServerReflectionResponse(
        list_services_response=grpc_reflection_pb2.ListServiceResponse(
            service=[grpc_reflection_pb2.ServiceResponse(name="fixture.Health")]
        )
    )
    message = grpc_reflection_pb2.ServerReflectionResponse.FromString(reflection.SerializeToString())
    assert [service.name for service in message.list_services_response.service] == ["fixture.Health"]


def test_health_decoder_rejects_malformed_and_wrong_wire_shape_without_losing_unknown_field_compatibility() -> None:
    reflection = grpc_reflection_pb2.ServerReflectionResponse(valid_host="fixture")
    assert grpc_client._parse_health_message(reflection.SerializeToString()) is None
    assert grpc_client._parse_health_message(b"\x08\x80") is None

    # Unknown, separately tagged protobuf fields stay forward-compatible.
    health_with_unknown = (
        grpc_health_pb2.HealthCheckResponse(status=grpc_health_pb2.HealthCheckResponse.SERVING).SerializeToString()
        + b"\x10\x01"
    )
    assert grpc_client._parse_health_message(health_with_unknown) == "SERVING"


def test_completed_generated_message_survives_truncated_following_grpc_frame() -> None:
    health = grpc_health_pb2.HealthCheckResponse(status=grpc_health_pb2.HealthCheckResponse.SERVING)
    raw = _frame(health.SerializeToString()) + b"\x00\x00\x00\x00\x04xy"

    messages, error = grpc_client._decode_grpc_frames(raw)

    assert messages == [health.SerializeToString()]
    assert grpc_client._parse_health_message(messages[0]) == "SERVING"
    assert error == "truncated gRPC frame"
