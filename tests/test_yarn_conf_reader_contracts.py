"""YARN-local JSON-hook, encoding, ownership and real runner contracts."""

from __future__ import annotations

import gzip
import json
import time
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from redposture_core.clients.http_api import HttpResponse
from redposture_core.discovery_json import DiskJSONDocument
from redposture_core.discovery_values import iter_json_chunks
from redposture_core.modules.yarn import actions, discover_conf, stage
from redposture_core.scheduler import NestedSchedulerCancelled
from tests.test_yarn_rm_configuration import BASE, SECRET, Pool, plain, prop, setup, source


def test_base_attachment_and_closed_row_callback_are_once_only_through_finish_and_recovery() -> None:
    rows: list[Any] = []
    wire = json.dumps({"properties": [prop(), prop(key="second", value=None)]}).encode()
    document = discover_conf._PropertyDocument(
        deadline=time.monotonic() + 30, on_row=lambda row, index: rows.append((row, index))
    )
    base = DiskJSONDocument()
    try:
        for offset in range(0, len(wire), 3):
            document.feed(wire[offset : offset + 3])
            base.feed(wire[offset : offset + 3])
        actual, expected = document.finish(), base.finish()
        assert "".join(iter_json_chunks(actual)) == "".join(iter_json_chunks(expected))
        assert [index for _row, index in rows] == [0, 1]
        assert rows[0][0]["value"] == "password=" + SECRET
        document.partial_value(completed_arrays_only=True)
        assert len(rows) == 2
    finally:
        document.close()
        base.close()
    assert rows[0][0]["key"] == "qa.notes", "retained views own their codec after parser close"


def test_open_row_is_not_published_by_partial_recovery() -> None:
    rows: list[Any] = []
    document = discover_conf._PropertyDocument(
        deadline=time.monotonic() + 30, on_row=lambda row, index: rows.append((row, index))
    )
    try:
        document.feed(b'{"properties":[' + json.dumps(prop()).encode() + b',{"key":"password","value":"unfinished')
        document.partial_value(completed_arrays_only=True)
        assert len(rows) == 1 and rows[0][1] == 0
    finally:
        document.close()


@pytest.mark.parametrize("item", [None, "primitive", 42, [], ["array"]])
def test_nonmapping_property_never_calls_closed_mapping_hook(item: Any) -> None:
    rows: list[Any] = []
    document = discover_conf._PropertyDocument(
        deadline=time.monotonic() + 30, on_row=lambda row, index: rows.append((row, index))
    )
    try:
        document.feed(json.dumps({"properties": [item]}).encode())
        document.finish()
        assert not rows
        assert document.invalid_shape is True
    finally:
        document.close()


class EncodingPool(Pool):
    def __init__(self, body: bytes, *, encoding: str = "gzip") -> None:
        super().__init__(body)
        self.encoding = encoding

    def request_stream(self, method: str, url: str, *, on_response: Any, on_chunk: Any, **kwargs: Any) -> HttpResponse:
        return super().request_stream(
            method,
            url,
            on_response=lambda code, headers: on_response(code, {**headers, "Content-Encoding": self.encoding}),
            on_chunk=on_chunk,
            **kwargs,
        )


@pytest.mark.parametrize("fault", ["none", "utf8", "gzip-eof", "gzip-crc"])
def test_closed_row_survives_codec_faults_and_never_open_candidate(fault: str) -> None:
    ctx, prior, pool = setup()
    prefix = b'{"properties":[' + json.dumps(prop()).encode()
    if fault == "utf8":
        pool.body = prefix + b',{"key":"password","value":"broken\xff'
    elif fault == "none":
        pool.body = prefix + b"]}"
    else:
        wire = gzip.compress(prefix + b"]}")
        wire = wire[:-5] if fault == "gzip-eof" else wire[:-8] + bytes([wire[-8] ^ 0xFF]) + wire[-7:]
        pool = EncodingPool(wire)
        ctx.lifecycle_state.http = pool
    result = actions.data_record(ctx, prior)
    assert {plain(row["value"]) for row in result["content_discovery"]["findings"]} == {SECRET}
    assert source(result)["read"] == 1
    assert source(result)["complete"] is (fault == "none")
    if fault != "none":
        assert result["content_discovery"]["status"] == "partial"


def test_complete_gzip_keeps_source_complete() -> None:
    ctx, prior, _pool = setup()
    ctx.lifecycle_state.http = EncodingPool(gzip.compress(json.dumps({"properties": [prop()]}).encode()))
    result = actions.data_record(ctx, prior)
    assert source(result)["read"] == 1 and source(result)["complete"] is True
    assert SECRET in {plain(row["value"]) for row in result["content_discovery"]["findings"]}


def test_storage_failure_after_closed_row_preserves_report_and_full_debug(monkeypatch: pytest.MonkeyPatch) -> None:
    ctx, prior, pool = setup({"properties": [prop(), prop(key="next", value="password=later-not-owned")]})
    messages: list[str] = []
    ctx.debug_emit = messages.append
    original = discover_conf._PropertyDocument._put
    detail = "owned disk failure " + "full-storage-cause-" * 30 + "END"

    def fail(self: Any, path: Any, value: Any) -> None:
        if path == ("properties", 1) and isinstance(value, Mapping):
            raise OSError(detail)
        original(self, path, value)

    monkeypatch.setattr(discover_conf._PropertyDocument, "_put", fail)
    result = actions.data_record(ctx, prior)
    assert source(result)["read"] == 1 and source(result)["complete"] is False
    assert {plain(row["value"]) for row in result["content_discovery"]["findings"]} == {SECRET}
    assert any(detail in message for message in messages)
    assert len([c for c in pool.calls if c["stream"]]) == 1


def test_duplicate_key_is_partial_but_both_closed_values_are_owned() -> None:
    ctx, prior, _pool = setup({"properties": [prop(), prop(value="password=second-closed!42")]})
    result = actions.data_record(ctx, prior)
    assert source(result)["read"] == 2 and source(result)["complete"] is False
    assert {plain(row["value"]) for row in result["content_discovery"]["findings"]} == {SECRET, "second-closed!42"}


def test_foreign_confirmed_endpoint_does_not_receive_configuration_request() -> None:
    ctx, prior, pool = setup()
    prior["api_endpoint"] = "https://other.invalid:8088/proxy"
    result = actions.data_record(ctx, prior)
    assert not any(c["url"].endswith("/conf") for c in pool.calls)
    assert source(result)["requested"] == 0
    assert result["content_discovery"]["status"] == "partial"


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_actual_runner_saves_completed_configuration_on_nested_cancel(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, fmt: str
) -> None:
    from redposture_core.cli_args import parse_args
    from redposture_core.console import Console
    from redposture_core.modules import token_api
    from redposture_core.stage_runtime import AuditCommandRunner

    class RunnerPool(Pool):
        def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
            self.calls.append({"method": method, "url": url, "stream": False, **kwargs})
            if url.endswith("/ws/v1/cluster/info"):
                body = {
                    "clusterInfo": {
                        "state": "STARTED",
                        "haState": "ACTIVE",
                        "resourceManagerVersion": "3.3.6",
                        "hadoopVersion": "3.3.6",
                    }
                }
                return HttpResponse(200, json.dumps(body).encode(), {})
            assert method == "GET" and "/ws/v1/cluster/apps" in url
            return HttpResponse(200, b'{"apps":null}', {})

        def request_stream(
            self, method: str, url: str, *, on_response: Any, on_chunk: Any, **kwargs: Any
        ) -> HttpResponse:
            self.calls.append({"method": method, "url": url, "stream": True, **kwargs})
            assert method == "GET" and url.endswith("/proxy/conf")
            on_response(200, {"Content-Type": "application/json"})
            on_chunk(b'{"properties":[' + json.dumps(prop()).encode())
            raise NestedSchedulerCancelled("owned runner config cancellation FULL-END")

    pool = RunnerPool(b"")
    monkeypatch.setattr(token_api, "HttpSessionPool", lambda **_kwargs: pool)
    saved = tmp_path / ("actual." + fmt)
    args = parse_args(
        [
            "yarn",
            "-t",
            BASE,
            "--discover",
            "--probe-submit",
            "--execute",
            "must-not-run",
            "--timeout",
            "1",
            "--retries",
            "0",
            "--workers",
            "1",
            "--no-color",
            "-f",
            fmt,
            "-o",
            str(saved),
        ]
    )
    # Exercise the actual synchronous hook/plan with only the raw pool faked;
    # disabling its optional async adapter does not replace any phase hook.
    spec = replace(stage.build_yarn_spec(args), detect_async=None, async_detect_sync_hook=None)
    runner = AuditCommandRunner(args=args, spec=spec, logger=object(), console=Console(no_color=True))
    result = runner.run_plan(stage.build_yarn_plan(args))
    assert result.detected_count == 1
    raw = saved.read_text()
    assert SECRET in raw and "\x1b" not in raw
    assert all(c["method"] == "GET" for c in pool.calls)
    assert not any("new-application" in c["url"] for c in pool.calls)
    assert pool.closed is True
    if fmt == "json":
        record = json.loads(raw)
        assert record["is_yarn"] is True and record["status"] == "open_no_auth"
        assert record["cancelled"] is True and record["partial"] is True
        assert record["error"] == "owned runner config cancellation FULL-END"
        assert source(record)["read"] == 1 and source(record)["complete"] is False
    else:
        assert "rm_configuration.properties[0].value" in raw


def test_gzip_tail_is_recovered_before_transport_truncation_is_finalized() -> None:
    ctx, prior, _pool = setup()
    wire = gzip.compress(json.dumps({"properties": [prop()]}).encode())[:-8]
    pool = EncodingPool(wire)
    pool.error, pool.truncated = "owned truncated gzip HTTP response", True
    ctx.lifecycle_state.http = pool
    result = actions.data_record(ctx, prior)
    assert {plain(row["value"]) for row in result["content_discovery"]["findings"]} == {SECRET}
    assert source(result)["read"] == 1 and source(result)["complete"] is False


@pytest.mark.parametrize("member", ["key", "value", "isFinal", "resource"])
def test_duplicate_mandatory_property_member_is_not_a_read_or_finding(member: str) -> None:
    ctx, prior, pool = setup()
    bad = json.dumps(prop(key="password", value="duplicate-must-not-publish!42")).encode()
    extra = json.dumps(prop(key="password", value="duplicate-must-not-publish!42")[member]).encode()
    bad = bad[:-1] + b"," + json.dumps(member).encode() + b":" + extra + b"}"
    pool.body = b'{"properties":[' + json.dumps(prop()).encode() + b"," + bad + b"]}"
    result = actions.data_record(ctx, prior)
    assert source(result)["read"] == 1 and source(result)["complete"] is False
    assert {plain(row["value"]) for row in result["content_discovery"]["findings"]} == {SECRET}


def test_duplicate_properties_array_keeps_no_closed_row_tracking_state() -> None:
    rows: list[int] = []
    document = discover_conf._PropertyDocument(
        deadline=time.monotonic() + 30, on_row=lambda _row, index: rows.append(index)
    )
    try:
        document.feed(b'{"properties":[' + json.dumps(prop()).encode() + b'],"properties":[')
        assert rows == [0]
        for index in range(256):
            if index:
                document.feed(b",")
            document.feed(json.dumps(prop(key=f"duplicate.{index}")).encode())
            assert rows == [0], "duplicate root property cannot publish another accepted row"
            assert document._row_members == {} and document._invalid_rows == set()
        document.feed(b"]}")
        document.finish()
        assert document.invalid_shape is True
    finally:
        document.close()


def test_closed_row_tracking_is_released_when_callback_raises() -> None:
    def fail(_row: Any, _index: int) -> None:
        raise OSError("owned callback storage failure")

    document = discover_conf._PropertyDocument(deadline=time.monotonic() + 30, on_row=fail)
    try:
        with pytest.raises(OSError, match="owned callback storage failure"):
            document.feed(b'{"properties":[' + json.dumps(prop()).encode())
        assert document._row_members == {} and document._invalid_rows == set()
        assert document._closing is None
    finally:
        document.close()
