"""Optional output acknowledgement, isolation and legacy sink contracts."""

from __future__ import annotations

import json
import threading
from dataclasses import fields, replace
from pathlib import Path
from typing import Any

import pytest

from redposture_core import stage_runtime as runtime
from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.clients.http_api import HttpResponse
from redposture_core.console import Console
from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules import token_api
from redposture_core.modules.yarn import stage
from redposture_core.runtime_diagnostics import RuntimeDiagnostics

LINE = 'YARN\tqa.invalid\t8088\t [!] Pass Value="owned-ack!42" Place="$.owned"'


def disk(text: str) -> DiskBackedText:
    value = DiskBackedText()
    value.append_text(text)
    value.finish()
    return value


def test_ack_many_matches_legacy_bytes_and_retains_none_contract(tmp_path: Path) -> None:
    console: list[str] = []
    old = runtime.LineOutputSink(str(tmp_path / "old"), console.append)
    new = runtime.LineOutputSink(str(tmp_path / "new"), console.append)
    try:
        assert old.emit_many([LINE, ""]) is None
        assert new.emit_many_ack([LINE, ""]) is True
    finally:
        old.close()
        new.close()
    assert (tmp_path / "old").read_bytes() == (tmp_path / "new").read_bytes()
    assert console == [LINE, LINE]


@pytest.mark.parametrize("mode", ["empty", "closed"])
def test_ack_many_no_write_is_false(mode: str, tmp_path: Path) -> None:
    emitted: list[str] = []
    path = tmp_path / "saved"
    sink = runtime.LineOutputSink(str(path), emitted.append)
    if mode == "closed":
        sink.close()
    try:
        assert sink.emit_many_ack([] if mode == "empty" else [LINE]) is False
        assert not emitted and not sink.output_written
        assert not path.exists()
    finally:
        sink.close()


def test_ack_streamed_disk_matches_legacy_full_bytes_and_no_color(tmp_path: Path, capsys: Any) -> None:
    value = disk("Qa7-owned-" * 20000)
    observer = RuntimeDiagnostics()
    old = runtime.LineOutputSink(
        str(tmp_path / "old"), lambda _line: None, console=Console(no_color=True), observer=observer
    )
    new = runtime.LineOutputSink(
        str(tmp_path / "new"), lambda _line: None, console=Console(no_color=True), observer=observer
    )
    kwargs = {"finding_type": "password", "value": value, "place": "$.owned"}
    try:
        assert old.emit_discovery_value("YARN", "qa.invalid", 8088, **kwargs) is None
        old_console = capsys.readouterr().out
        assert new.emit_discovery_value_ack("YARN", "qa.invalid", 8088, **kwargs) is True
        assert capsys.readouterr().out == old_console
        assert observer.snapshot()["phases"]["write"]["calls"] == 2
    finally:
        old.close()
        new.close()
        value.close()
    raw = (tmp_path / "new").read_bytes()
    assert raw == (tmp_path / "old").read_bytes()
    assert b"\x1b" not in raw


@pytest.mark.parametrize("mode", ["empty", "closed"])
def test_ack_disk_reports_actual_output_for_empty_value_or_closed_sink(mode: str, tmp_path: Path, capsys: Any) -> None:
    value = disk("" if mode == "empty" else "owned-value!42")
    path = tmp_path / "saved"
    sink = runtime.LineOutputSink(str(path), lambda _line: None)
    if mode == "closed":
        sink.close()
    try:
        result = sink.emit_discovery_value_ack(
            "YARN", "qa.invalid", 8088, finding_type="password", value=value, place="$.owned"
        )
        output = capsys.readouterr().out
        if mode == "closed":
            assert result is False and not path.exists() and not output and not sink.output_written
        else:
            assert result is True and sink.output_written is True
            legacy_path = tmp_path / "legacy-empty"
            legacy = runtime.LineOutputSink(str(legacy_path), lambda _line: None)
            try:
                assert (
                    legacy.emit_discovery_value(
                        "YARN", "qa.invalid", 8088, finding_type="password", value=value, place="$.owned"
                    )
                    is None
                )
            finally:
                legacy.close()
            assert path.read_bytes() == legacy_path.read_bytes()
            assert output == capsys.readouterr().out
            assert 'Value="" Place="$.owned"' in path.read_text()
    finally:
        sink.close()
        value.close()


@pytest.mark.parametrize("kind", ["many", "disk"])
@pytest.mark.parametrize("phase", ["write", "flush"])
def test_ack_io_failure_propagates_full_cause_not_false(kind: str, phase: str, tmp_path: Path) -> None:
    detail = "owned output I/O cause " + "full-detail-" * 30 + "END"

    class Broken:
        def write(self, _text: str) -> None:
            if phase == "write":
                raise OSError(detail)

        def flush(self) -> None:
            if phase == "flush":
                raise OSError(detail)

        def close(self) -> None:
            pass

    sink = runtime.LineOutputSink(str(tmp_path / "unwritable"), lambda _line: None)
    sink._handle = Broken()
    value = disk("owned-value!42")
    try:
        with pytest.raises(OSError) as caught:
            if kind == "many":
                sink.emit_many_ack([LINE])
            else:
                sink.emit_discovery_value_ack(
                    "YARN", "qa.invalid", 8088, finding_type="password", value=value, place="$.owned"
                )
        assert str(caught.value) == detail
        assert sink.output_written is False
    finally:
        sink.close()
        value.close()


def test_ack_close_linearizes_after_successful_atomic_write(tmp_path: Path) -> None:
    entered, release, closing, closed = (threading.Event() for _ in range(4))
    returned: list[bool] = []
    errors: list[BaseException] = []

    def emit(_line: str) -> None:
        entered.set()
        assert release.wait(2)

    sink = runtime.LineOutputSink(str(tmp_path / "saved"), emit)

    def writer() -> None:
        try:
            returned.append(sink.emit_many_ack([LINE]))
        except BaseException as exc:
            errors.append(exc)

    def closer() -> None:
        closing.set()
        sink.close()
        closed.set()

    producer = threading.Thread(target=writer)
    consumer = threading.Thread(target=closer)
    producer.start()
    try:
        assert entered.wait(2)
        consumer.start()
        assert closing.wait(2)
        assert not closed.wait(0.05), "close cannot overtake the same locked output unit"
    finally:
        release.set()
        producer.join(2)
        if consumer.ident is not None:
            consumer.join(2)
        sink.close()
    assert not producer.is_alive() and not consumer.is_alive() and not errors
    assert returned == [True] and closed.is_set()
    assert (tmp_path / "saved").read_text() == LINE + "\n"
    assert sink.emit_many_ack([LINE]) is False


@pytest.mark.parametrize("output_format", ["txt", "json"])
def test_close_preserves_complete_report_when_flush_is_delayed(tmp_path: Path, output_format: str) -> None:
    path = tmp_path / "report"
    sink = runtime.LineOutputSink(str(path), lambda _line: None)
    sink.prepare()
    handle = sink._handle
    flushing = threading.Event()
    release_flush = threading.Event()
    closing = threading.Event()
    closed = threading.Event()
    saved: list[bytes] = []
    errors: list[BaseException] = []

    class DelayedFlush:
        def write(self, text: str) -> None:
            handle.write(text)

        def flush(self) -> None:
            flushing.set()
            assert release_flush.wait(timeout=5), "test did not release the report flush"
            handle.flush()

        def close(self) -> None:
            handle.close()

    sink._handle = DelayedFlush()

    def write_report() -> None:
        if output_format == "json":
            sink.emit_json_chunks(['{"records":[', '{"count":2}', "]}"])
        else:
            sink.emit_many_ack(["Report heading", "2 records"])

    def write_in_thread() -> None:
        try:
            write_report()
        except BaseException as exc:
            errors.append(exc)

    def close_and_read() -> None:
        closing.set()
        try:
            sink.close()
            saved.append(path.read_bytes())
        except BaseException as exc:
            errors.append(exc)
        finally:
            closed.set()

    writer = threading.Thread(target=write_in_thread, daemon=True)
    closer = threading.Thread(target=close_and_read, daemon=True)
    writer.start()
    try:
        assert flushing.wait(timeout=5)
        assert not sink.output_written
        closer.start()
        assert closing.wait(timeout=5)
        assert not closed.wait(timeout=0.05)
    finally:
        release_flush.set()
        writer.join(timeout=5)
        if closer.ident is not None:
            closer.join(timeout=5)
        if not writer.is_alive() and not closer.is_alive() and not handle.closed:
            handle.close()
    assert not writer.is_alive() and not closer.is_alive()
    assert not errors, errors
    assert sink.output_written
    (report,) = saved
    if output_format == "json":
        assert report.endswith(b"\n")
        assert json.loads(report) == {"records": [{"count": 2}]}
    else:
        assert report == b"Report heading\n2 records\n"
    write_report()
    assert path.read_bytes() == report


def test_optional_fields_append_without_changing_existing_context_positions() -> None:
    names = [field.name for field in fields(runtime.AuditHookContext)]
    assert names[-2:] == ["live_emit_ack", "live_discovery_value_ack"]
    assert names[:5] == ["args", "logger", "host", "port", "credential"]
    ctx = runtime.AuditHookContext(object(), object(), "qa.invalid", 8088, runtime.AuditCredentialRun())
    assert ctx.live_emit_ack is None and ctx.live_discovery_value_ack is None


def test_old_generation_callback_cannot_reach_same_runner_new_target_sink() -> None:
    args = parse_args(["yarn", "-t", "qa.invalid:8088", "--discover", "--no-color"])
    spec = replace(stage.build_yarn_spec(args), preserve_completed_frontier=True)
    runner = runtime.AuditCommandRunner(args=args, spec=spec, logger=object(), console=Console(no_color=True))
    key = runtime._credential_job_key()
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 8088, "is_yarn": True, "status": "open_no_auth"}, module="yarn"
    )
    calls: list[Any] = []
    frame = runtime._TargetOutputAck(
        owner=runner,
        host="qa.invalid",
        port=8088,
        target=None,
        lines=lambda lines: calls.append(list(lines)) is None,
        disk=lambda **kwargs: calls.append(kwargs) is None,
    )
    token = runtime._TARGET_OUTPUT_ACK.set(frame)
    runner._active_credential_ledgers[key] = {"generation": object(), "detect": record}
    try:
        old = runner._ctx(
            "qa.invalid", 8088, None, runtime.AuditCredentialRun(), phase="data", run_deep_checks=True, debug_emit=None
        )
        assert old.live_emit_ack is not None
        assert old.live_emit_ack([LINE]) is True
        runner._active_credential_ledgers[key] = {"generation": object(), "detect": record}
        runner._audit_cancelled.clear()
        assert old.live_emit_ack([LINE]) is False
        assert (
            old.live_discovery_value_ack is not None and old.live_discovery_value_ack(value="must-not-reach") is False
        )
        assert calls == [[LINE]]
    finally:
        runner._active_credential_ledgers.clear()
        runtime._TARGET_OUTPUT_ACK.reset(token)


@pytest.mark.parametrize(
    "flag,fmt,discover", [(False, "txt", True), (True, "json", True), (True, "txt", True), (True, "txt", False)]
)
def test_actual_target_callback_is_opt_in_and_cancel_gate_reports_false(
    flag: bool, fmt: str, discover: bool, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class Pool:
        def __init__(self) -> None:
            self.closed = False

        def request(self, method: str, url: str, **_kwargs: Any) -> HttpResponse:
            assert method == "GET"
            if url.endswith("/ws/v1/cluster/info"):
                return HttpResponse(
                    200,
                    b'{"clusterInfo":{"state":"STARTED","haState":"ACTIVE","resourceManagerVersion":"3.3.6","hadoopVersion":"3.3.6"}}',
                    {},
                )
            assert "/ws/v1/cluster/apps" in url
            return HttpResponse(200, b'{"apps":null}', {})

        def close(self) -> None:
            self.closed = True

    pool = Pool()
    monkeypatch.setattr(token_api, "HttpSessionPool", lambda **_kwargs: pool)
    path = tmp_path / ("saved." + fmt)
    discovery_flags = ["--discover"] if discover else ["--show-apps"]
    args = parse_args(
        [
            "yarn",
            "-t",
            "http://qa.invalid:8088",
            *discovery_flags,
            "--workers",
            "1",
            "--no-color",
            "-f",
            fmt,
            "-o",
            str(path),
        ]
    )
    spec = replace(
        stage.build_yarn_spec(args), preserve_completed_frontier=flag, detect_async=None, async_detect_sync_hook=None
    )
    results: list[Any] = []
    holder: list[Any] = []

    def data(ctx: Any, prior: AuditRecord) -> AuditRecord:
        results.append((ctx.live_emit_ack is not None, ctx.live_discovery_value_ack is not None))
        frame = runtime._TARGET_OUTPUT_ACK.get()
        if flag and discover and fmt == "txt":
            assert frame.owner is holder[0] and frame.host == ctx.host and frame.port == ctx.port
            assert frame.target is ctx.target
            assert ctx.live_emit_ack([LINE]) is True
            holder[0]._audit_cancelled.set()
            try:
                assert ctx.live_emit_ack([LINE]) is False
            finally:
                holder[0]._audit_cancelled.clear()
        else:
            assert frame is None, "inherited parent TXT sink must be masked"
        return prior

    spec = replace(spec, data=data)
    runner = runtime.AuditCommandRunner(args=args, spec=spec, logger=object(), console=Console(no_color=True))
    holder.append(runner)
    leaked: list[Any] = []
    inherited = runtime._TargetOutputAck(
        owner=object(),
        host="parent.invalid",
        port=9443,
        target=None,
        lines=lambda lines: leaked.append(list(lines)) is None,
        disk=lambda **kwargs: leaked.append(kwargs) is None,
    )
    token = runtime._TARGET_OUTPUT_ACK.set(inherited)
    try:
        runner.run_plan(stage.build_yarn_plan(args))
        assert runtime._TARGET_OUTPUT_ACK.get() is inherited
    finally:
        runtime._TARGET_OUTPUT_ACK.reset(token)
    assert not leaked
    assert results == [((flag and discover and fmt == "txt"), (flag and discover and fmt == "txt"))]
    assert path.read_text().count("owned-ack!42") == int(flag and discover and fmt == "txt")
    assert pool.closed is True


def test_legacy_empty_callbacks_keep_none_and_existing_disk_empty_line(tmp_path: Path, capsys: Any) -> None:
    value = disk("")
    path = tmp_path / "legacy-empty"
    sink = runtime.LineOutputSink(str(path), lambda _line: None)
    try:
        assert sink.emit_many([]) is None and not path.exists()
        assert (
            sink.emit_discovery_value("YARN", "qa.invalid", 8088, finding_type="password", value=value, place="$.owned")
            is None
        )
    finally:
        sink.close()
        value.close()
    assert 'Value="" Place="$.owned"' in path.read_text()
    assert 'Value="" Place="$.owned"' in capsys.readouterr().out


@pytest.mark.parametrize("different", ["runner", "host", "port", "target"])
def test_context_rejects_foreign_ack_frame(different: str) -> None:
    args = parse_args(["yarn", "-t", "qa.invalid:8088", "--discover", "--no-color"])
    spec = replace(stage.build_yarn_spec(args), preserve_completed_frontier=True)
    runner = runtime.AuditCommandRunner(args=args, spec=spec, logger=object(), console=Console(no_color=True))
    foreign = runtime.AuditCommandRunner(args=args, spec=spec, logger=object(), console=Console(no_color=True))
    key = runtime._credential_job_key()
    record = AuditRecord.from_mapping(
        {"host": "qa.invalid", "port": 8088, "is_yarn": True, "status": "open_no_auth"}, module="yarn"
    )
    runner._active_credential_ledgers[key] = {"generation": object(), "detect": record}
    calls: list[Any] = []
    frame = runtime._TargetOutputAck(
        owner=foreign if different == "runner" else runner,
        host="other.invalid" if different == "host" else "qa.invalid",
        port=9443 if different == "port" else 8088,
        target=runtime.ScanTargetSpec("qa.invalid", path="/other") if different == "target" else None,
        lines=lambda lines: calls.append(list(lines)) is None,
        disk=lambda **kwargs: calls.append(kwargs) is None,
    )
    token = runtime._TARGET_OUTPUT_ACK.set(frame)
    try:
        ctx = runner._ctx(
            "qa.invalid", 8088, None, runtime.AuditCredentialRun(), phase="data", run_deep_checks=True, debug_emit=None
        )
        assert ctx.live_emit_ack is None and ctx.live_discovery_value_ack is None
        assert not calls
    finally:
        runner._active_credential_ledgers.clear()
        runtime._TARGET_OUTPUT_ACK.reset(token)


@pytest.mark.parametrize("child_mode", ["json", "no-discover", "non-frontier"])
def test_nested_runner_masks_parent_txt_ack_and_restores_own_frame(
    child_mode: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pools: list[Any] = []

    class Pool:
        def __init__(self) -> None:
            self.closed = False
            pools.append(self)

        def request(self, method: str, url: str, **_kwargs: Any) -> HttpResponse:
            assert method == "GET"
            if url.endswith("/ws/v1/cluster/info"):
                return HttpResponse(
                    200,
                    b'{"clusterInfo":{"state":"STARTED","haState":"ACTIVE","resourceManagerVersion":"3.3.6","hadoopVersion":"3.3.6"}}',
                    {},
                )
            assert "/ws/v1/cluster/apps" in url
            return HttpResponse(200, b'{"apps":null}', {})

        def close(self) -> None:
            self.closed = True

    monkeypatch.setattr(token_api, "HttpSessionPool", lambda **_kwargs: Pool())
    parent_path, child_path = tmp_path / "parent.txt", tmp_path / "child.saved"
    parent_args = parse_args(
        ["yarn", "-t", "http://qa.invalid:8088", "--discover", "--workers", "1", "--no-color", "-o", str(parent_path)]
    )
    parent_spec = replace(
        stage.build_yarn_spec(parent_args),
        preserve_completed_frontier=True,
        detect_async=None,
        async_detect_sync_hook=None,
    )
    seen: list[str] = []

    def parent_data(ctx: Any, prior: AuditRecord) -> AuditRecord:
        outer = runtime._TARGET_OUTPUT_ACK.get()
        assert outer is not None and ctx.live_emit_ack is not None
        assert ctx.live_emit_ack([LINE]) is True
        fmt = "json" if child_mode == "json" else "txt"
        flags = ["--show-apps"] if child_mode == "no-discover" else ["--discover"]
        child_args = parse_args(
            [
                "yarn",
                "-t",
                "http://qa.invalid:8088",
                *flags,
                "--workers",
                "1",
                "--no-color",
                "-f",
                fmt,
                "-o",
                str(child_path),
            ]
        )
        child_spec = replace(
            stage.build_yarn_spec(child_args),
            preserve_completed_frontier=child_mode != "non-frontier",
            detect_async=None,
            async_detect_sync_hook=None,
        )

        def child_data(inner: Any, record: AuditRecord) -> AuditRecord:
            assert runtime._TARGET_OUTPUT_ACK.get() is None
            assert inner.live_emit_ack is None and inner.live_discovery_value_ack is None
            seen.append(child_mode)
            return record

        child_spec = replace(child_spec, data=child_data)
        child_runner = runtime.AuditCommandRunner(
            args=child_args,
            spec=child_spec,
            logger=object(),
            console=Console(no_color=True, structured_output=fmt == "json"),
        )
        child_runner.run_plan(stage.build_yarn_plan(child_args))
        assert runtime._TARGET_OUTPUT_ACK.get() is outer
        assert ctx.live_emit_ack([LINE]) is True
        return prior

    parent_spec = replace(parent_spec, data=parent_data)
    parent_runner = runtime.AuditCommandRunner(
        args=parent_args, spec=parent_spec, logger=object(), console=Console(no_color=True)
    )
    parent_runner.run_plan(stage.build_yarn_plan(parent_args))
    assert seen == [child_mode]
    assert parent_path.read_text().count("owned-ack!42") == 2
    assert "owned-ack!42" not in child_path.read_text()
    assert len(pools) == 2 and all(pool.closed for pool in pools)
