"""Opt-in stateful local report lifecycle checks using inert records."""

from __future__ import annotations

import gc
import json
import os
import tempfile
from collections.abc import Iterator
from contextlib import closing, redirect_stdout
from io import StringIO
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline report lifecycle fuzz cases", allow_module_level=True)

from hypothesis import example, given  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from redposture_core.discovery_values import DiskBackedText  # noqa: E402
from redposture_core.stage_runtime import LineOutputSink  # noqa: E402

_VALUE = st.text(alphabet="abcXYZ012_-", min_size=1, max_size=32)


def _record_line(context: str, value: str) -> str:
    return f"DEMO\tlocal\t7000\t record=shared source={context} value={value}"


def _json_record(context: str, value: str) -> dict[str, str]:
    return {"display_id": "shared", "source_context": context, "value": value}


def _write(sink: LineOutputSink, output_format: str, context: str, value: str) -> None:
    if output_format == "txt":
        assert sink.emit_many_ack([_record_line(context, value)]) is True
    else:
        sink.emit_json_chunks([json.dumps(_json_record(context, value), separators=(",", ":"), ensure_ascii=False)])


def _ledger_bytes(output_format: str, records: list[tuple[str, str]]) -> bytes:
    if output_format == "txt":
        return "".join(_record_line(context, value) + "\n" for context, value in records).encode()
    return "".join(
        json.dumps(_json_record(context, value), separators=(",", ":"), ensure_ascii=False) + "\n"
        for context, value in records
    ).encode()


@pytest.mark.parametrize("writer", ["text", "discovery"])
@pytest.mark.parametrize("mode", ["new-report", "same-run", "append"])
def test_interrupted_txt_stream_rolls_back_only_its_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, writer: str, mode: str
) -> None:
    path = tmp_path / "txt-report"
    baseline = _record_line("existing", "café")
    later = _record_line("following", "complete")
    before = "" if mode == "new-report" else baseline + "\n"
    if mode == "append":
        path.write_text(before, encoding="utf-8")
    console = StringIO()

    def broken_chunks(*, max_chars: int = 65_536) -> Iterator[str]:
        yield "DEMO\tlocal\t7000\t partial-prefix" if writer == "text" else '"partial'
        raise OSError("controlled TXT producer interruption")

    with (
        closing(LineOutputSink(str(path), lambda _line: None, append=mode == "append")) as sink,
        redirect_stdout(console),
    ):
        if mode == "same-run":
            assert sink.emit_many_ack([baseline]) is True
        previous_written = sink.output_written
        if writer == "text":
            with pytest.raises(OSError, match="controlled TXT producer interruption"):
                sink.emit_text_chunks(broken_chunks())
            assert sink.output_written is previous_written
            assert path.read_text(encoding="utf-8") == before
            assert sink.emit_text_chunks([later]) is None
            row = later + "\n"
        else:
            with closing(DiskBackedText()) as value:
                value.append_text("neutral-value")
                value.finish()
                with monkeypatch.context() as patch:
                    patch.setattr(value, "iter_json_chunks", broken_chunks)
                    with pytest.raises(OSError, match="controlled TXT producer interruption"):
                        sink.emit_discovery_value_ack(
                            "DEMO", "local", 7000, finding_type="fixture", value=value, place="$.neutral"
                        )
                assert sink.output_written is previous_written
                assert path.read_text(encoding="utf-8") == before
                assert (
                    sink.emit_discovery_value_ack(
                        "DEMO", "local", 7000, finding_type="fixture", value=value, place="$.neutral"
                    )
                    is True
                )
                row = 'DEMO\tlocal\t7000\t [!] Fixture Value="neutral-value" Place="$.neutral"\n'
    assert path.read_bytes() == (before + row).encode()
    interrupted_console_fragment = "partial-prefix" if writer == "text" else "partial"
    assert interrupted_console_fragment + "\nDEMO" in console.getvalue()


def test_txt_iterator_finalized_after_sink_error_cannot_erase_later_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "txt-report"
    later = _record_line("later", "complete")
    with closing(LineOutputSink(str(path), lambda _line: None)) as sink, redirect_stdout(StringIO()):
        sink.prepare()
        handle = sink._handle
        assert handle is not None

        class FailWrite:
            def tell(self) -> int:
                return int(handle.tell())

            def write(self, _text: str) -> None:
                raise OSError("controlled sink write failure")

        with monkeypatch.context() as patch:
            patch.setattr(sink, "_handle", FailWrite())
            with pytest.raises(OSError, match="controlled sink write failure") as retained:
                sink.emit_text_chunks((_record_line("failed", "partial"),))
        assert not sink.output_written
        sink.emit_text_chunks((later,))
        del retained
        gc.collect()
        assert path.read_text(encoding="utf-8") == later + "\n"


@pytest.mark.parametrize("output_format", ["txt", "json"])
@given(
    values=st.lists(_VALUE, max_size=5),
    restart=st.sampled_from(("replace", "append", "empty")),
)
@example(values=["same", "same"], restart="replace")
@example(values=[], restart="append")
def test_report_failure_close_and_same_path_reuse_match_expected_ledger(
    output_format: str, values: list[str], restart: str
) -> None:
    with tempfile.TemporaryDirectory() as directory, redirect_stdout(StringIO()):
        path = Path(directory) / "report"
        first_records = [(f"source-{index}", value) for index, value in enumerate(values)]
        sink = LineOutputSink(str(path), lambda _line: None)
        with closing(sink):
            sink.prepare()
            for context, value in first_records:
                _write(sink, output_format, context, value)

            saved_handle = sink._handle
            assert saved_handle is not None

            class FailNextWrite:
                def write(self, _text: str) -> None:
                    raise OSError("controlled local report write failure")

                def flush(self) -> None:
                    saved_handle.flush()

                def close(self) -> None:
                    saved_handle.close()

            sink._handle = FailNextWrite()
            with pytest.raises(OSError, match="controlled local report write failure"):
                _write(sink, output_format, "interrupted", "neutral")
            assert sink.output_written is bool(first_records)

        assert path.read_bytes() == _ledger_bytes(output_format, first_records)

        # A closed sink cannot append late output to its completed run.
        if output_format == "txt":
            assert sink.emit_many_ack([_record_line("late", "ignored")]) is False
        else:
            sink.emit_json_chunks([json.dumps(_json_record("late", "ignored"))])
        assert path.read_bytes() == _ledger_bytes(output_format, first_records)

        new_records = [] if restart == "empty" else [("new-run", "fresh")]
        with closing(LineOutputSink(str(path), lambda _line: None, append=restart == "append")) as replacement:
            replacement.prepare()
            for context, value in new_records:
                _write(replacement, output_format, context, value)
        expected = first_records + new_records if restart == "append" else new_records
        assert path.read_bytes() == _ledger_bytes(output_format, expected)


def test_json_chunk_iterator_failure_does_not_corrupt_later_complete_record(tmp_path: Path) -> None:
    path = tmp_path / "report.jsonl"
    first = _json_record("first", "complete")
    following = _json_record("following", "complete")

    def interrupted_chunks() -> Iterator[str]:
        yield '{"display_id":"shared","source_context":"partial"'
        raise OSError("controlled JSON chunk interruption")

    with closing(LineOutputSink(str(path), lambda _line: None)) as sink:
        sink.emit_json_chunks([json.dumps(first, separators=(",", ":"))])
        assert sink.output_written is True
        with pytest.raises(OSError, match="controlled JSON chunk interruption"):
            sink.emit_json_chunks(interrupted_chunks())
        assert sink.output_written is True
        sink.emit_json_chunks([json.dumps(following, separators=(",", ":"))])

    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert rows == [first, following]
