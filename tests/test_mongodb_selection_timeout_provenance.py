"""Selection expiry must not manufacture a socket timeout from wire errors."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from pymongo.errors import NetworkTimeout, ProtocolError, ServerSelectionTimeoutError

from redposture_core.audit_models import AuditRecord
from redposture_core.clients.async_mongodb_detect import AsyncMongoDetectClient
from redposture_core.clients.mongodb import MongoAuditClient, MongoClientError, normalize_mongodb_error
from redposture_core.detect_failures import detect_failure_scope, note_detection_failure
from redposture_core.stage_runtime import _detect_timeout_retry_required


@pytest.mark.parametrize("native", [False, True])
@pytest.mark.parametrize("case", ["protocol", "mixed_timeout", "unknown_server", "no_servers", "prior_timeout"])
def test_selection_expiry_preserves_actual_topology_and_prior_timeout(native, case):
    protocol = ProtocolError("response id does not match request")
    errors = {
        "protocol": [protocol, ProtocolError("invalid frame")],
        "mixed_timeout": [protocol, NetworkTimeout("socket deadline")],
        "unknown_server": [protocol, None],
        "no_servers": [],
        "prior_timeout": [protocol],
    }[case]
    selection = ServerSelectionTimeoutError("No suitable servers, Timeout: 0.5s")

    class Raw:
        topology_description = SimpleNamespace(
            server_descriptions=lambda: {n: SimpleNamespace(error=error) for n, error in enumerate(errors)}
        )

        def __getitem__(self, _name):
            return self

        def command(self, name):
            assert name == "hello"
            raise selection

    class AsyncRaw(Raw):
        async def command(self, name):
            return super().command(name)

    protocol_only = case in {"protocol", "prior_timeout"}
    with detect_failure_scope("mongodb") as evidence:
        assert evidence is not None
        if case == "prior_timeout":
            note_detection_failure(NetworkTimeout("earlier real socket timeout"), operation="earlier")
        with pytest.raises(MongoClientError if protocol_only else ServerSelectionTimeoutError) as caught:
            if native:
                asyncio.run(AsyncMongoDetectClient(AsyncRaw()).hello())
            else:
                MongoAuditClient(Raw()).hello()
        # The real audit stage observes the normalized exception once more.
        # A selection wrapper in __cause__ must not reintroduce a false timeout.
        note_detection_failure(caught.value, operation="mongodb_detect")
        record = evidence.attach(
            AuditRecord(
                module="mongodb",
                service="mongodb",
                host="qa.invalid",
                port=27017,
                status="fail",
                extra={"error": normalize_mongodb_error(caught.value)},
            )
        )
    assert _detect_timeout_retry_required("mongodb", record) is (case != "protocol")
    if protocol_only:
        assert caught.value.__cause__ is protocol
        assert evidence.counts["timeout"] == (1 if case == "prior_timeout" else 0)
    else:
        assert caught.value is selection
