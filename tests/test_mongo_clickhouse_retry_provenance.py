"""Typed detect failures survive SDK normalization and later probe outcomes."""

import asyncio
from types import SimpleNamespace

import pytest
from clickhouse_driver.errors import NetworkError, ServerException, SocketTimeoutError
from pymongo.errors import NetworkTimeout, OperationFailure, ServerSelectionTimeoutError

from redposture_core import detect_failures
from redposture_core.audit_models import AuditRecord
from redposture_core.clients.async_clickhouse_detect import NativeClickHouseIO
from redposture_core.clients.async_clickhouse_http_detect import NativeClickHouseHttp, _NeedRequest, _ReplayPool
from redposture_core.clients.async_http_detect import AsyncHttpFallback
from redposture_core.clients.async_mongodb_detect import AsyncMongoDetectClient
from redposture_core.clients.mongodb import MongoAuditClient
from redposture_core.modules.clickhouse import actions as clickhouse
from redposture_core.modules.mongodb import async_detect as mongo_detect

HELLO = {"ok": 1, "minWireVersion": 0, "maxWireVersion": 17}


@pytest.fixture
def scope(monkeypatch):
    # Keep these boundary regressions independent of the rollout allowlist.
    monkeypatch.setattr(detect_failures, "_MODULES", detect_failures._MODULES | {"mongodb", "clickhouse"})
    return detect_failures.detect_failure_scope


def attached(evidence, module, **extra):
    return evidence.attach(AuditRecord.from_mapping({"status": "fail", **extra}, module=module, service=module))


@pytest.mark.parametrize("error", [NetworkTimeout("redacted"), ServerSelectionTimeoutError("redacted")])
def test_pymongo_typed_timeout_without_peer_text(scope, error):
    with scope("mongodb") as evidence:
        detect_failures.note_detection_failure(error, operation="mongodb_hello")
    record = attached(evidence, "mongodb")
    assert detect_failures.structured_timeout_seen(record) is True


@pytest.mark.parametrize("asynchronous", [False, True])
def test_mongodb_hello_records_driver_error_before_legacy_command(scope, asynchronous):
    class Driver:
        def __getitem__(self, _name):
            return self

        def command(self, command):
            if command == "hello":
                raise OperationFailure("unsupported", code=59)
            raise NetworkTimeout("redacted")

    class AsyncDriver(Driver):
        async def command(self, command):
            return super().command(command)

    with scope("mongodb") as evidence:
        with pytest.raises(NetworkTimeout):
            if asynchronous:
                asyncio.run(AsyncMongoDetectClient(AsyncDriver()).hello())
            else:
                MongoAuditClient(Driver()).hello()
    assert detect_failures.structured_timeout_seen(attached(evidence, "mongodb")) is True


def test_mongodb_hidden_retry_timeout_survives_later_protocol_failure(monkeypatch, scope):
    calls = []

    class Client:
        async def hello(self):
            calls.append("hello")
            if len(calls) == 1:
                raise NetworkTimeout("redacted")
            raise RuntimeError("plain later failure")

        async def close(self):
            pass

    async def no_backoff(*_args, **_kwargs):
        pass

    monkeypatch.setattr(mongo_detect, "open_client", lambda *_a, **_k: Client())
    monkeypatch.setattr("redposture_core.detect_backoff.detect_backoff", no_backoff)
    context = SimpleNamespace(
        host="127.0.0.1", port=27017, args=SimpleNamespace(timeout=1, retries=1), lifecycle_state=None, debug_emit=None
    )
    with scope("mongodb") as evidence:
        record = asyncio.run(mongo_detect.detect(context, None))
    assert calls == ["hello", "hello"]
    assert "plain later failure" in record.extra["error"]
    assert detect_failures.structured_timeout_seen(evidence.attach(record)) is True


@pytest.mark.parametrize("error,timeout", [(SocketTimeoutError("redacted"), True), (NetworkError("timed out"), False)])
def test_clickhouse_driver_typed_error_is_captured_before_normalization(monkeypatch, scope, error, timeout):
    class Client:
        def execute(self, _query):
            raise error

        def disconnect(self):
            pass

    monkeypatch.setattr(clickhouse, "_open_clickhouse_client", lambda *_a, **_k: Client())
    with scope("clickhouse") as evidence:
        result = clickhouse._connect_and_probe("native", "127.0.0.1", 9000, 1, "default", "")
    assert result.session is None
    record = attached(evidence, "clickhouse")
    assert record.extra["detect_retry_evidence"]["timeout_seen"] is timeout
    assert bool(record.extra["detect_retry_evidence"]["counts"])
    assert record.extra["detect_retry_evidence"]["observation_complete"] is False
    assert detect_failures.structured_timeout_seen(record) is (True if timeout else None)


def test_clickhouse_earlier_timeout_survives_later_server_exception(monkeypatch, scope):
    failures = iter([SocketTimeoutError("redacted"), ServerException("timed out", code=516)])

    class Client:
        def execute(self, _query):
            raise next(failures)

        def disconnect(self):
            pass

    monkeypatch.setattr(clickhouse, "_open_clickhouse_client", lambda *_a, **_k: Client())
    with scope("clickhouse") as evidence:
        clickhouse._connect_and_probe("native", "127.0.0.1", 9000, 1, "default", "")
        result = clickhouse._connect_and_probe("native", "127.0.0.1", 9000, 1, "default", "")
    assert result.confirms_service is True
    assert detect_failures.structured_timeout_seen(attached(evidence, "clickhouse", is_clickhouse=True)) is True


def test_native_clickhouse_suppressed_version_timeout_is_observed(scope):
    class Transport:
        async def query(self, *_a, **_k):
            raise TimeoutError("redacted")

    transport = object.__new__(NativeClickHouseIO)
    session = SimpleNamespace(protocol="http", client=object())
    transport.http_sessions = {id(session.client): Transport()}
    with scope("clickhouse") as evidence:
        assert asyncio.run(transport.read_version(session)) is None
    assert detect_failures.structured_timeout_seen(attached(evidence, "clickhouse")) is True


def test_native_clickhouse_connect_observes_socket_timeout_before_driver_formatting(monkeypatch, scope):
    from clickhouse_driver import Client

    class IO:
        async def open(self, address, timeout):
            assert address == ("127.0.0.1", 9000)
            assert timeout == 0.25
            raise TimeoutError("redacted")

    monkeypatch.setattr(clickhouse, "_open_clickhouse_client", lambda *_a, **_k: Client("127.0.0.1", port=9000))
    transport = object.__new__(NativeClickHouseIO)
    monkeypatch.setattr(transport, "io", IO(), raising=False)
    with scope("clickhouse") as evidence:
        result = asyncio.run(transport.connect_and_probe("native", "127.0.0.1", 9000, 0.25, "default", ""))
    assert result.kind == "transport"
    assert detect_failures.structured_timeout_seen(attached(evidence, "clickhouse")) is True


def test_native_clickhouse_http_preserves_timeout_when_requesting_sdk_fallback(scope):
    class Transport(NativeClickHouseHttp):
        async def _exchange(self, request):
            raise TimeoutError("redacted")

        def _discard_socket(self):
            self.discarded = True

    def request():
        raise _NeedRequest("POST", "http://127.0.0.1:8123/", {})

    transport = object.__new__(Transport)
    transport.pool = _ReplayPool()
    transport.discarded = False
    with scope("clickhouse") as evidence:
        with pytest.raises(AsyncHttpFallback):
            asyncio.run(transport._drive(request))
    assert transport.discarded
    assert detect_failures.structured_timeout_seen(attached(evidence, "clickhouse")) is True


@pytest.mark.parametrize("asynchronous", [False, True])
def test_mongodb_estimated_count_timeout_survives_successful_fallback(scope, asynchronous):
    class Collection:
        def estimated_document_count(self):
            raise NetworkTimeout("redacted")

        def count_documents(self, _query):
            return 3

        def __getitem__(self, _name):
            return self

    class AsyncCollection(Collection):
        async def estimated_document_count(self):
            return super().estimated_document_count()

        async def count_documents(self, query):
            return super().count_documents(query)

    with scope("mongodb") as evidence:
        if asynchronous:
            assert asyncio.run(AsyncMongoDetectClient(AsyncCollection()).count_documents("app", "items")) == 3
        else:
            assert MongoAuditClient(Collection()).count_documents("app", "items") == 3
    assert detect_failures.structured_timeout_seen(attached(evidence, "mongodb", is_mongodb=True)) is True


@pytest.mark.parametrize("module", ["mongodb", "clickhouse"])
def test_custom_timeout_looking_exception_remains_opaque(scope, module):
    with scope(module) as evidence:
        detect_failures.note_detection_failure(RuntimeError("timeout timed out NetworkTimeout"), operation="custom")
    record = attached(evidence, module)
    assert detect_failures.structured_timeout_seen(record) is None
    assert record.extra["detect_retry_evidence"]["observation_complete"] is False
