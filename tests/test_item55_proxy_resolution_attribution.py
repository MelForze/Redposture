"""Opt-in end-to-end attribution through the production async detection path."""

from __future__ import annotations

import asyncio
import os
from types import SimpleNamespace

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run item 55 proxy attribution fixtures", allow_module_level=True)

from redposture_core.audit_models import AuditRecord  # noqa: E402
from redposture_core.detection_steps import with_async_http_detection  # noqa: E402
from redposture_core.stage_runtime import (  # noqa: E402
    AuditCommandRunner,
    AuditCredentialRun,
    AuditHookContext,
    ModuleAuditSpec,
)
from redposture_core.targeting import ScanTargetSpec  # noqa: E402
from tests.test_scan_proxy_framing_compat import MemoryProxyHttp  # noqa: E402


class _FixtureActions:
    @staticmethod
    def detect_record(ctx: AuditHookContext) -> AuditRecord:
        return AuditRecord(
            host=ctx.host, port=ctx.port, module="fixture-product", service="fixture-product", status="unverified"
        )

    @staticmethod
    def detect_requests(ctx: AuditHookContext):
        response = yield f"http://{ctx.host}:{ctx.port}", "/fingerprint"
        recognized = (
            response.status == 200
            and not response.error
            and not response.truncated
            and response.body == b"product:beta"
        )
        return {
            "host": ctx.host,
            "port": ctx.port,
            "module": "fixture-product",
            "service": "fixture-product",
            "status": "identified" if recognized else "unverified",
            "extra": {
                "response_status": response.status,
                "response_body": response.body.decode("ascii", errors="replace"),
                "response_error": response.error,
            },
        }

    _SYNC_DETECT_RECORD = detect_record


class _TargetMemoryHttp(MemoryProxyHttp):
    def __init__(self, *, target_host: str, wire: bytes, delay: float) -> None:
        super().__init__([wire], split=3)
        self.target_host = target_host
        self.delay = delay

    async def _open(self, host, port, tls, timeout):
        assert host == self.target_host
        if self.delay:
            # This is an inert stand-in for delayed target resolution. No resolver
            # or address outside the memory wire is consulted.
            await asyncio.sleep(self.delay)
        return await super()._open("memory.remote.test", port, tls, timeout)


def _runner() -> AuditCommandRunner:
    spec = ModuleAuditSpec(
        module="fixture-product",
        label="FIXTURE",
        default_port=8080,
        detect=_FixtureActions.detect_record,
    )
    spec = with_async_http_detection(
        spec,
        _FixtureActions,
        api_prefixes=("/fingerprint",),
    )
    return AuditCommandRunner(args=SimpleNamespace(), spec=spec, emit_line=lambda _line: None)


async def _run_fixture(*, delay: float) -> list[dict[str, object]]:
    wires = {
        "alpha.fixture.invalid": (b"HTTP/1.1 200 Partial\r\nContent-Length: 12\r\nX-Reply: alpha-partial\r\n\r\nprod"),
        "beta.fixture.invalid": (
            b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nX-Reply: beta-complete\r\n\r\nproduct:beta"
        ),
    }
    runner = _runner()
    clients = {
        host: _TargetMemoryHttp(target_host=host, wire=wire, delay=delay if host.startswith("alpha.") else 0)
        for host, wire in wires.items()
    }

    async def audit(host: str) -> AuditRecord:
        ctx = AuditHookContext(
            args=SimpleNamespace(),
            logger=SimpleNamespace(debug=lambda _message: None),
            host=host,
            port=8080,
            credential=AuditCredentialRun(),
            target=ScanTargetSpec(host=host, scheme="http", explicit_port=8080),
        )
        async with clients[host] as http:
            record = await runner._detect_async(ctx, http)
            assert len(http.wire.sent) == 1
            assert http._capture is None
        assert http.socket_free()
        return record

    # Alpha intentionally finishes after beta when delay is enabled. Results
    # are associated with their original contexts, not completion order.
    records = await asyncio.gather(audit("alpha.fixture.invalid"), audit("beta.fixture.invalid"))
    return [record.to_dict() for record in records]


def _projection(records: list[dict[str, object]]) -> dict[str, tuple[object, ...]]:
    return {
        str(row["host"]): (
            row["status"],
            row["extra"]["response_status"],
            row["extra"]["response_body"],
            row["extra"]["response_error"],
        )
        for row in records
    }


def test_delayed_partial_and_other_target_complete_reply_keep_production_attribution() -> None:
    async def run() -> None:
        delayed = _projection(await _run_fixture(delay=0.01))
        immediate = _projection(await _run_fixture(delay=0))
        expected = {
            "alpha.fixture.invalid": (
                "unverified",
                0,
                "",
                "unexpected EOF: incomplete HTTP response body (4 bytes received, 8 more expected)",
            ),
            "beta.fixture.invalid": ("identified", 200, "product:beta", None),
        }
        assert delayed == expected
        assert immediate == expected

    asyncio.run(run())
