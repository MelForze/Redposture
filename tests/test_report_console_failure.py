"""Opt-in regression for report persistence when terminal output fails."""

from __future__ import annotations

import json
import os
from contextlib import closing, redirect_stdout
from io import StringIO
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline report console failure cases", allow_module_level=True)

from redposture_core.stage_runtime import LineOutputSink  # noqa: E402


@pytest.mark.parametrize("previous_ack", [False, True])
def test_console_failure_keeps_flushed_rows_and_fresh_rerun_is_exact(previous_ack: bool, tmp_path: Path) -> None:
    path = tmp_path / "report.txt"
    rows = ("DEMO\tlocal\t7000\t record=first", "DEMO\tlocal\t7000\t record=second")
    expected = "".join(row + "\n" for row in rows)
    acknowledged: list[str] = []
    failed_batch: list[str] = []
    failure = BrokenPipeError("terminal closed")

    def fail_after_reading(line: str) -> None:
        failed_batch.append(line)
        # emit_many_ack flushes all rows in the batch before calling the terminal.
        assert path.read_text(encoding="utf-8") == expected
        raise failure

    with closing(LineOutputSink(str(path), fail_after_reading)) as sink:
        if previous_ack:
            # A prior acknowledged batch remains visible on both destinations.
            sink.emit_line = acknowledged.append
            assert sink.emit_many_ack([rows[0]]) is True
            assert sink.output_written is True
            sink.emit_line = fail_after_reading
            failing_rows = [rows[1]]
        else:
            failing_rows = list(rows)

        with pytest.raises(BrokenPipeError) as raised:
            sink.emit_many_ack(failing_rows)

        assert raised.value is failure
        assert failed_batch == [failing_rows[0]]
        assert acknowledged == ([rows[0]] if previous_ack else [])
        assert path.read_text(encoding="utf-8") == expected
        assert sink.output_written is previous_ack

    rerun_console: list[str] = []
    with closing(LineOutputSink(str(path), rerun_console.append)) as rerun:
        assert rerun.emit_many_ack(rows) is True

    assert path.read_text(encoding="utf-8") == expected
    assert rerun_console == list(rows)


@pytest.mark.parametrize("previous_ack", [False, True])
def test_json_console_failure_mid_record_rolls_back_file_and_next_row_is_readable(
    tmp_path: Path, previous_ack: bool
) -> None:
    path = tmp_path / "report.jsonl"
    first = {"type": "record", "id": "first", "value": "complete"}
    later = {"type": "record", "id": "later", "value": "complete"}
    failure = BrokenPipeError("terminal closed in record")

    class PartialThenFail(StringIO):
        calls = 0

        def write(self, text: str) -> int:
            self.calls += 1
            if self.calls == 2:
                super().write(text[:2])
                raise failure
            return super().write(text)

    with closing(LineOutputSink(str(path), lambda _line: None)) as sink:
        if previous_ack:
            with redirect_stdout(StringIO()):
                sink.emit_json_chunks([json.dumps(first, separators=(",", ":"))])
        previous_written = sink.output_written
        broken_stdout = PartialThenFail()
        with redirect_stdout(broken_stdout):
            with pytest.raises(BrokenPipeError) as raised:
                sink.emit_json_chunks(['{"type":"record",', '"id":"partial"}'])
        assert raised.value is failure
        assert sink.output_written is previous_written
        expected_prefix = (json.dumps(first, separators=(",", ":")) + "\n") if previous_ack else ""
        assert path.read_text(encoding="utf-8") == expected_prefix

        with redirect_stdout(StringIO()):
            sink.emit_json_chunks([json.dumps(later, separators=(",", ":"))])

    expected_records = [first, later] if previous_ack else [later]
    assert [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] == expected_records
    assert broken_stdout.getvalue().endswith("\n")


@pytest.mark.parametrize("previous_ack", [False, True])
def test_json_console_failure_after_file_commit_preserves_sticky_ack(tmp_path: Path, previous_ack: bool) -> None:
    path = tmp_path / "report.jsonl"
    first = {"type": "record", "id": "first", "value": "complete"}
    record = {"type": "record", "id": "complete", "value": "π"}
    failure = BrokenPipeError("terminal closed after file flush")

    class FailFinalNewline(StringIO):
        def write(self, text: str) -> int:
            if text == "\n":
                raise failure
            return super().write(text)

    with closing(LineOutputSink(str(path), lambda _line: None)) as sink:
        if previous_ack:
            with redirect_stdout(StringIO()):
                sink.emit_json_chunks([json.dumps(first, separators=(",", ":"))])
        broken_stdout = FailFinalNewline()
        with redirect_stdout(broken_stdout):
            with pytest.raises(BrokenPipeError) as raised:
                sink.emit_json_chunks([json.dumps(record, ensure_ascii=False, separators=(",", ":"))])
        assert raised.value is failure
        assert sink.output_written is previous_ack

    saved = path.read_text(encoding="utf-8")
    assert [json.loads(line) for line in saved.splitlines()] == ([first, record] if previous_ack else [record])
    assert saved.endswith("\n")
