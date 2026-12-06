"""Memory-only integration of trace spans with original detect/HTTP decisions."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from redposture_core.clients.async_http_detect import AsyncDetectionHttp
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.scan_trace import ScanTraceCollector


class MemoryResponse:
    status = 200
    length = 4
    will_close = True

    def __init__(self, fail_body=False):
        self.fail_body = fail_body
        self.closed = False

    def read(self, size):
        if self.fail_body:
            raise ConnectionError("body interrupted")
        self.length = 0
        return b"body"[:size]

    def getheaders(self):
        return [("Content-Length", "4")]

    def close(self):
        self.closed = True


@pytest.mark.parametrize("failure", [None, "headers", "body"])
def test_sync_original_http_attempt_preserves_bytes_calls_and_failure_verdicts(failure, monkeypatch):
    calls = []
    response = MemoryResponse(fail_body=failure == "body")

    class Connection:
        sock = None

        def request(self, method, path, *, body, headers):
            calls.append((method, path, body, dict(headers)))

        def getresponse(self):
            if failure == "headers":
                raise TimeoutError("secret diagnostic")
            return response

    connection = Connection()
    pool = HttpSessionPool(timeout=0.5)
    released = []
    monkeypatch.setattr(pool, "_acquire", lambda *a: (connection, False))
    monkeypatch.setattr(pool, "_release", lambda *a: released.append(a))
    trace = ScanTraceCollector()
    with trace.job("zabbix"):
        actual = pool.request_once("POST", "http://memory.invalid/chosen", body=b"probe", headers={"X-Probe": "kept"})
    assert calls == [("POST", "/chosen", b"probe", {"X-Probe": "kept", "Connection": "keep-alive"})]
    assert len(released) == 1 and released[0][1] is connection
    phases = trace.snapshot()["modules"]["zabbix"]
    assert phases["transport_setup"]["count"] == 1
    assert phases["headers"]["outcomes"] == ({"timeout": 1} if failure == "headers" else {"ok": 1})
    assert phases["cleanup"]["count"] == 1
    if failure:
        assert actual.status == 0 and actual.body == b""
        assert phases["http_exchange"]["outcomes"] == {"timeout" if failure == "headers" else "error": 1}
    else:
        assert actual.status == 200 and actual.body == b"body"
        assert phases["body"]["outcomes"] == {"ok": 1}
        assert phases["http_exchange"]["outcomes"] == {"ok": 1}
    if failure != "headers":
        assert response.closed


@pytest.mark.parametrize("failure", [None, "headers", "body"])
def test_async_original_reader_keeps_first_header_body_and_cleanup_phases(failure, monkeypatch):
    class Reader:
        def __init__(self):
            self.chunks = [b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n", b"body"]

        async def read(self, size):
            if failure == "headers" or failure == "body" and len(self.chunks) == 1:
                raise TimeoutError("secret diagnostic")
            return self.chunks.pop(0) if self.chunks else b""

    class Writer:
        transport = SimpleNamespace(abort=lambda: None)

        def __init__(self):
            self.sent = []
            self.closed = False

        def write(self, payload):
            self.sent.append(payload)

        async def drain(self):
            pass

        def close(self):
            self.closed = True

        async def wait_closed(self):
            pass

    reader, writer = Reader(), Writer()
    http = AsyncDetectionHttp(timeout=0.5, retries=0, max_bytes=1024)
    opens = []

    async def open_memory(*args):
        opens.append(args)
        return reader, writer

    monkeypatch.setattr(http, "_open", open_memory)
    trace = ScanTraceCollector()

    async def run():
        with trace.job("grafana"):
            return await http.get("http://memory.invalid/chosen")

    result = asyncio.run(run())
    assert len(opens) == len(writer.sent) == 1 and writer.closed
    assert writer.sent[0].startswith(b"GET /chosen HTTP/1.1\r\n")
    phases = trace.snapshot()["modules"]["grafana"]
    assert phases["transport_setup"]["count"] == 1 and phases["cleanup"]["count"] == 1
    assert phases["headers"]["outcomes"] == ({"timeout": 1} if failure == "headers" else {"ok": 1})
    if failure:
        assert result.status == 0
        assert phases["http_exchange"]["outcomes"] == {"timeout": 1}
    else:
        assert result.status == 200 and result.body == b"body"
        assert phases["body"]["outcomes"] == {"ok": 1}


def test_async_returned_status_zero_is_error_even_without_raised_exception(monkeypatch):
    http = AsyncDetectionHttp(timeout=0.5, retries=0, max_bytes=1024)
    trace = ScanTraceCollector()

    async def no_response(*a, **kw):
        return HttpResponse(0, b"", {}, error="unavailable")

    monkeypatch.setattr(http, "_once", no_response)

    async def run():
        with trace.job("qdrant"):
            return await http.get("http://memory.invalid/")

    assert asyncio.run(run()).status == 0
    assert trace.snapshot()["modules"]["qdrant"]["http_exchange"]["outcomes"] == {"error": 1}


def test_runtime_recovery_traces_original_retry_and_seven_second_pass_without_policy_change(monkeypatch):
    from redposture_core.stage_runtime import AuditCommandRunner, _AuditDetectOutcome
    from tests.test_native_detect_timeout_retries import make_runner

    args, spec = make_runner("redis", timeout=0.5)
    runner = AuditCommandRunner(args=args, spec=spec)
    attempts = []

    async def attempt(host, port, target, debug_emit, current_args, *, sync_timeout_fallback):
        attempts.append((current_args.timeout, sync_timeout_fallback))
        return _AuditDetectOutcome(record=timeout_record, runtime_stage_telemetry=False, started_at=0)

    from redposture_core.stage_runtime import AuditRecord

    timeout_record = AuditRecord(
        module="redis", host="memory.invalid", port=6379, service="redis", status="fail", extra={"error": "timed out"}
    )
    monkeypatch.setattr(runner, "_run_async_detect_attempt", attempt)
    trace = ScanTraceCollector()

    async def run():
        with trace.job("redis"):
            return await runner._run_async_detect_with_state("memory.invalid", 6379, None, None)

    try:
        assert asyncio.run(run()).record is timeout_record
        assert attempts == [(0.5, False), (0.5, False), (7.0, False)]
        phases = trace.snapshot()["modules"]["redis"]
        for phase in ("detect_original", "detect_retry", "detect_safety_retry"):
            assert phases[phase]["count"] == 1
    finally:
        runner._close_all_lifecycle_states()


def test_sync_runtime_safety_retry_has_its_own_phase_and_preserves_args(monkeypatch):
    from redposture_core.stage_runtime import AuditCommandRunner, AuditRecord
    from tests.test_native_detect_timeout_retries import make_runner

    args, spec = make_runner("redis", timeout=0.5)
    runner = AuditCommandRunner(args=args, spec=spec)
    attempts = []

    def detect(ctx):
        attempts.append(ctx.args.timeout)
        return AuditRecord(
            module="redis",
            host="memory.invalid",
            port=6379,
            service="redis",
            status="fail",
            extra={"error": "timed out" if len(attempts) == 1 else "not a service"},
        )

    monkeypatch.setattr(runner, "_detect", detect)
    trace = ScanTraceCollector()
    try:
        with trace.job("redis"):
            outcome = runner._run_detect_with_state("memory.invalid", 6379, None, None)
        assert outcome.record.status == "fail" and attempts == [0.5, 7.0]
        assert args.timeout == 0.5
        phases = trace.snapshot()["modules"]["redis"]
        assert phases["detect_original"]["count"] == phases["detect_safety_retry"]["count"] == 1
        assert "detect_retry" not in phases
    finally:
        runner._close_all_lifecycle_states()
