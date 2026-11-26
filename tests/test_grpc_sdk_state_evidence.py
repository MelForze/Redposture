"""Real grpcio transport with independently configured per-RPC access policies.

This is a local SDK integration, not a vendor deployment or network survey.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager

import pytest

from redposture_core.modules.grpc import actions
from redposture_core.proto import grpc_health_pb2 as health
from redposture_core.proto import grpc_reflection_pb2 as reflection

grpc = pytest.importorskip("grpc")


@contextmanager
def rpc_server(policy):
    calls = []

    def authorize(context, scope):
        header = dict(context.invocation_metadata()).get("authorization")
        calls.append((scope, header))
        if policy == "unavailable":
            context.abort(grpc.StatusCode.UNAVAILABLE, "fixture backend unavailable")
        if policy == "public":
            return
        if header not in {"Bearer full", "Bearer limited"}:
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "fixture identity rejected")
        if scope == "reflection" and header == "Bearer limited":
            context.abort(grpc.StatusCode.PERMISSION_DENIED, "fixture reflection forbidden")

    def check(request, context):
        authorize(context, "health")
        if request.service not in {"", "qa.v1.Inventory"}:
            context.abort(grpc.StatusCode.NOT_FOUND, "fixture service absent")
        return health.HealthCheckResponse(status=health.HealthCheckResponse.SERVING)

    def reflect(requests, context):
        authorize(context, "reflection")
        for request in requests:
            if request.HasField("list_services"):
                yield reflection.ServerReflectionResponse(
                    original_request=request,
                    list_services_response=reflection.ListServiceResponse(
                        service=[reflection.ServiceResponse(name="qa.v1.Inventory")]
                    ),
                )
            else:
                yield reflection.ServerReflectionResponse(
                    original_request=request,
                    error_response=reflection.ErrorResponse(error_code=5, error_message="fixture symbol absent"),
                )

    with ThreadPoolExecutor(max_workers=2) as pool:
        server = grpc.server(pool)
        server.add_generic_rpc_handlers(
            (
                grpc.method_handlers_generic_handler(
                    "grpc.health.v1.Health",
                    {
                        "Check": grpc.unary_unary_rpc_method_handler(
                            check,
                            request_deserializer=health.HealthCheckRequest.FromString,
                            response_serializer=health.HealthCheckResponse.SerializeToString,
                        )
                    },
                ),
                grpc.method_handlers_generic_handler(
                    "grpc.reflection.v1alpha.ServerReflection",
                    {
                        "ServerReflectionInfo": grpc.stream_stream_rpc_method_handler(
                            reflect,
                            request_deserializer=reflection.ServerReflectionRequest.FromString,
                            response_serializer=reflection.ServerReflectionResponse.SerializeToString,
                        )
                    },
                ),
            )
        )
        port = server.add_insecure_port("127.0.0.1:0")
        assert port > 0
        server.start()
        try:
            yield port, calls
        finally:
            assert server.stop(None).wait(timeout=5), "SDK server cleanup did not finish"


@pytest.mark.parametrize(
    ("policy", "token", "verified", "health_access", "reflection_access"),
    [
        ("protected", "full", True, "authenticated", "authenticated"),
        ("protected", "limited", True, "authenticated", "auth_required"),
        ("protected", "wrong", False, "auth_required", "auth_required"),
        ("public", "wrong", None, "anonymous", "anonymous"),
        ("unavailable", "full", None, "unknown", "unknown"),
    ],
)
def test_sdk_scopes_and_credentials(policy, token, verified, health_access, reflection_access):
    with rpc_server(policy) as (port, calls):
        record = actions._audit_grpc_host(
            "127.0.0.1",
            port,
            2,
            0,
            token=token,
            username=None,
            password=None,
            defcreds=False,
            preferred_scheme="http",
            run_deep_checks=True,
        )
    assert calls
    assert record["is_grpc"] is True
    assert record["auth_required"] is None  # No endpoint-wide authorization policy was proved.
    assert record["provided_credentials_ok"] is verified
    assert record["health_access"] == health_access
    assert record["reflection_access"] == reflection_access
    if reflection_access in {"anonymous", "authenticated"}:
        assert record["services"] == ["qa.v1.Inventory"]
    else:
        assert not record.get("services")


def test_sdk_contexts_do_not_share_proof_between_users_or_targets():
    with rpc_server("protected") as (protected, _), rpc_server("public") as (public, _):
        for port, token, expected in [
            (protected, "full", True),
            (protected, "wrong", False),
            (public, "wrong", None),
            (protected, "limited", True),
            (protected, "full", True),
        ]:
            record = actions._audit_grpc_host(
                "127.0.0.1",
                port,
                2,
                0,
                token=token,
                username=None,
                password=None,
                defcreds=False,
                preferred_scheme="http",
                run_deep_checks=True,
            )
            assert record["provided_credentials_ok"] is expected
            if token == "limited":
                assert record["reflection_access"] == "auth_required"
                assert record["health_access"] == "authenticated"


def test_sdk_concurrent_users_do_not_share_capability_results():
    def audit(port, token):
        return actions._audit_grpc_host(
            "127.0.0.1",
            port,
            2,
            0,
            token=token,
            username=None,
            password=None,
            defcreds=False,
            preferred_scheme="http",
            run_deep_checks=True,
        )

    expected = {
        "full": (True, "authenticated", "authenticated"),
        "limited": (True, "authenticated", "auth_required"),
        "wrong": (False, "auth_required", "auth_required"),
    }
    with rpc_server("protected") as (port, _), ThreadPoolExecutor(max_workers=3) as pool:
        pending = {pool.submit(audit, port, token): token for token in list(expected) * 3}
        completed = 0
        for future in as_completed(pending):
            record = future.result()
            assert (
                record["provided_credentials_ok"],
                record["health_access"],
                record["reflection_access"],
            ) == expected[pending[future]]
            completed += 1
        assert completed == 9
