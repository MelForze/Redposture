"""Opt-in local checks for streamed report line commit accounting."""

from __future__ import annotations

import builtins
import os
from collections.abc import Iterable
from contextlib import closing, redirect_stdout
from io import StringIO
from pathlib import Path
from typing import IO

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline report stream cases", allow_module_level=True)

import redposture_core.stage_runtime as stage_runtime  # noqa: E402
from redposture_core.stage_runtime import LineOutputSink  # noqa: E402


def _sink(path: Path) -> LineOutputSink:
    return LineOutputSink(str(path), lambda _line: None)


def _track_source_handles(source: Path, monkeypatch: pytest.MonkeyPatch) -> list[IO[str]]:
    source_handles: list[IO[str]] = []

    def capture_open(name: str, mode: str = "r", *, encoding: str | None = None) -> IO[str]:
        handle = builtins.open(name, mode, encoding=encoding)
        if name == str(source):
            source_handles.append(handle)
        return handle

    monkeypatch.setattr(stage_runtime, "open", capture_open, raising=False)
    return source_handles


def test_stream_missing_source_and_normal_success_are_preserved(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    path = tmp_path / "report"
    with redirect_stdout(StringIO()), closing(_sink(path)) as sink:
        assert sink.emit_stream_file(str(missing), batch=2) == 0
        source = tmp_path / "source"
        source.write_text("one\ntwo\nthree\n", encoding="utf-8")
        assert sink.emit_stream_file(str(source), batch=2) == 3
    assert path.read_text(encoding="utf-8") == "one\ntwo\nthree\n"


def test_stream_closed_before_read_returns_zero_and_preserves_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source"
    source.write_text("one\ntwo\n", encoding="utf-8")
    path = tmp_path / "report"

    def unexpected_open(*args: object, **kwargs: object) -> IO[str]:
        pytest.fail("a closed sink must not open either file")

    monkeypatch.setattr(stage_runtime, "open", unexpected_open, raising=False)
    with redirect_stdout(StringIO()):
        sink = _sink(path)
        sink.close()
        assert sink.emit_stream_file(str(source), batch=1) == 0
    assert not path.exists()


def test_stream_between_batches_counts_only_acknowledged_prefix_and_closes_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source"
    source.write_text("one\ntwo\nthree\n", encoding="utf-8")
    path = tmp_path / "report"
    with redirect_stdout(StringIO()), closing(_sink(path)) as sink:
        original_ack = sink.emit_many_ack
        calls = 0
        source_handles = _track_source_handles(source, monkeypatch)

        def close_after_first(lines: Iterable[str]) -> bool:
            nonlocal calls
            calls += 1
            committed = original_ack(lines)
            if calls == 1:
                sink.close()
            return committed

        monkeypatch.setattr(sink, "emit_many_ack", close_after_first)
        assert sink.emit_stream_file(str(source), batch=1) == 1
    assert calls == 2  # one committed batch, then one refused batch; never reads/emits the third
    assert source_handles and source_handles[0].closed
    assert path.read_text(encoding="utf-8") == "one\n"


def test_stream_long_row_refusal_counts_prefix_and_closes_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source"
    long_row = "x" * 70_000
    source.write_text(f"prefix\n{long_row}\nafter\n", encoding="utf-8")
    path = tmp_path / "report"
    with redirect_stdout(StringIO()), closing(_sink(path)) as sink:
        source_handles = _track_source_handles(source, monkeypatch)
        original_chunks = sink._write_text_chunks

        def close_then_write(chunks: Iterable[str]) -> bool:
            sink.close()
            return original_chunks(chunks)

        monkeypatch.setattr(sink, "_write_text_chunks", close_then_write)
        assert sink.emit_stream_file(str(source), batch=1) == 1
    assert source_handles and source_handles[0].closed
    assert path.read_text(encoding="utf-8") == "prefix\n"


def test_stream_long_row_success_counts_one_and_preserves_exact_output(tmp_path: Path) -> None:
    source = tmp_path / "source"
    long_row = "x" * 70_000
    source.write_text(f"prefix\n{long_row}\nafter\n", encoding="utf-8")
    path = tmp_path / "report"
    with redirect_stdout(StringIO()), closing(_sink(path)) as sink:
        assert sink.emit_stream_file(str(source), batch=1) == 3
    assert path.read_text(encoding="utf-8") == f"prefix\n{long_row}\nafter\n"


def test_stream_source_read_failure_preserves_committed_prefix_and_closes_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "report"
    following = tmp_path / "following"
    following.write_text("after\n", encoding="utf-8")
    failure = OSError("controlled source read failure")

    class ReadFailure:
        calls = 0
        closed = False

        def readline(self, _limit: int) -> str:
            self.calls += 1
            if self.calls == 1:
                return "committed\n"
            if self.calls == 2:
                return "x" * 65_536
            raise failure

        def close(self) -> None:
            self.closed = True

    source = ReadFailure()

    def open_source(name: str, mode: str = "r", *, encoding: str | None = None) -> IO[str] | ReadFailure:
        if name == "neutral-source":
            return source
        return builtins.open(name, mode, encoding=encoding)

    monkeypatch.setattr(stage_runtime, "open", open_source, raising=False)
    with redirect_stdout(StringIO()), closing(_sink(path)) as sink:
        with pytest.raises(OSError) as raised:
            sink.emit_stream_file("neutral-source", batch=1)
        assert path.read_bytes() == b"committed\n"
        assert sink.emit_stream_file(str(following), batch=1) == 1
    assert raised.value is failure
    assert source.closed is True
    assert path.read_bytes() == b"committed\nafter\n"
