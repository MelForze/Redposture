"""Opt-in local persistence boundaries for reports and QA handoff copies."""

from __future__ import annotations

import concurrent.futures
import errno
import json
import os
import subprocess
import sys
import threading
import time
from contextlib import closing, redirect_stdout
from io import StringIO
from pathlib import Path
from typing import Any, TextIO

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline report persistence defects", allow_module_level=True)

from redposture_core.stage_runtime import LineOutputSink  # noqa: E402
from scripts.run_qa_handoff import _write_report  # noqa: E402


class _FileWithFault:
    def __init__(self, handle: TextIO) -> None:
        self.handle = handle

    def __getattr__(self, name: str) -> Any:
        return getattr(self.handle, name)


def _report(status: str) -> dict[str, Any]:
    return {
        "revision": "fixture-revision",
        "started_utc": "2026-01-02T03:04:05Z",
        "status": status,
        "stages": {"offline-fixture": {"status": status}},
    }


@pytest.mark.parametrize("append", [False, True])
def test_txt_partial_write_error_preserves_prior_rows_and_allows_next_row(tmp_path: Path, append: bool) -> None:
    path = tmp_path / "report.txt"
    existing = "DEMO\tlocal\t7000\t record=existing"
    prior = "DEMO\tlocal\t7000\t record=prior"
    failed = "DEMO\tlocal\t7000\t record=partial-failure"
    later = "DEMO\tlocal\t7000\t record=later"
    console: list[str] = []
    failure = OSError(errno.ENOSPC, "controlled partial write")
    if append:
        path.write_text(existing + "\n", encoding="utf-8")

    with closing(LineOutputSink(str(path), console.append, append=append)) as sink:
        assert sink.emit_many_ack([prior]) is True
        handle = sink._handle
        assert handle is not None

        class PartialWriteThenFail(_FileWithFault):
            def write(self, text: str) -> int:
                self.handle.write(text[:10])
                self.handle.flush()
                raise failure

        sink._handle = PartialWriteThenFail(handle)
        with pytest.raises(OSError) as raised:
            sink.emit_many_ack([failed])
        assert raised.value is failure
        assert sink.output_written is True
        sink._handle = handle
        assert sink.emit_many_ack([later]) is True

    actual = (path.read_bytes(), console)
    rows = ([existing] if append else []) + [prior, later]
    expected = (("\n".join(rows) + "\n").encode(), [prior, later])
    assert actual == expected


def test_txt_write_error_before_any_file_bytes_keeps_prior_rows_and_continues(tmp_path: Path) -> None:
    path = tmp_path / "report.txt"
    prior = "DEMO\tlocal\t7000\t record=prior"
    later = "DEMO\tlocal\t7000\t record=later"
    console: list[str] = []

    with closing(LineOutputSink(str(path), console.append)) as sink:
        assert sink.emit_many_ack([prior]) is True
        handle = sink._handle
        assert handle is not None

        class FailBeforeWrite(_FileWithFault):
            def write(self, _text: str) -> int:
                raise OSError(errno.EIO, "controlled EIO before write")

        sink._handle = FailBeforeWrite(handle)
        with pytest.raises(OSError, match="controlled EIO before write"):
            sink.emit_many_ack(["DEMO\tlocal\t7000\t record=not-written"])
        assert sink.output_written is True
        sink._handle = handle
        assert sink.emit_many_ack([later]) is True

    assert path.read_text(encoding="utf-8") == prior + "\n" + later + "\n"
    assert console == [prior, later]


@pytest.mark.parametrize("previous_ack", [False, True])
def test_jsonl_flush_failure_rolls_back_record_and_preserves_sticky_ack(tmp_path: Path, previous_ack: bool) -> None:
    path = tmp_path / "report.jsonl"
    first = {"kind": "fixture", "id": "first"}
    later = {"kind": "fixture", "id": "later"}
    failure = OSError(errno.EIO, "controlled EIO after file flush")

    with closing(LineOutputSink(str(path), lambda _line: None)) as sink:
        sink.prepare()
        if previous_ack:
            with redirect_stdout(StringIO()):
                sink.emit_json_chunks([json.dumps(first, separators=(",", ":"))])
        previous_written = sink.output_written
        handle = sink._handle
        assert handle is not None

        class FailFirstFlush(_FileWithFault):
            flushes = 0

            def flush(self) -> None:
                self.flushes += 1
                self.handle.flush()
                if self.flushes == 1:
                    raise failure

        sink._handle = FailFirstFlush(handle)
        with redirect_stdout(StringIO()):
            with pytest.raises(OSError) as raised:
                sink.emit_json_chunks([json.dumps({"kind": "fixture", "id": "failed"}, separators=(",", ":"))])
        assert raised.value is failure
        assert sink.output_written is previous_written
        sink._handle = handle
        with redirect_stdout(StringIO()):
            sink.emit_json_chunks([json.dumps(later, separators=(",", ":"))])

    expected = [first, later] if previous_ack else [later]
    assert [json.loads(row) for row in path.read_text(encoding="utf-8").splitlines()] == expected


@pytest.mark.parametrize("persistent_failure", [False, True], ids=["transient", "persistent"])
def test_jsonl_rollback_failure_requires_recovery_before_next_write(tmp_path: Path, persistent_failure: bool) -> None:
    path = tmp_path / "report.jsonl"
    prefix = '{"kind":"fixture","id":"prior"}\n'
    later = '{"kind":"fixture","id":"later"}'
    failure = OSError(errno.ENOSPC, "controlled partial JSONL write")

    rollback_failure = OSError(errno.EIO, "controlled checkpoint restore failure")

    class FailedWriteAndSeek(_FileWithFault):
        fail_next_write = True
        fail_next_seek = True

        def write(self, text: str) -> int:
            if self.fail_next_write:
                self.fail_next_write = False
                self.handle.write(text[:8])
                self.handle.flush()
                raise failure
            return self.handle.write(text)

        def seek(self, *args: Any, **kwargs: Any) -> int:
            if self.fail_next_seek or persistent_failure:
                self.fail_next_seek = False
                raise rollback_failure
            return int(self.handle.seek(*args, **kwargs))

    with redirect_stdout(StringIO()), closing(LineOutputSink(str(path), lambda _line: None)) as sink:
        sink.emit_json_chunks([prefix.rstrip("\n")])
        sink._handle = FailedWriteAndSeek(sink._handle)
        with pytest.raises(OSError) as raised:
            sink.emit_json_chunks(['{"kind":"fixture","id":"interrupted"}'])
        assert raised.value is failure
        assert any("rollback failed" in note for note in getattr(failure, "__notes__", ()))
        if persistent_failure:
            before_retry = path.read_bytes()
            with pytest.raises(OSError, match="failed rollback"):
                sink.emit_json_chunks([later])
            assert path.read_bytes() == before_retry
        else:
            sink.emit_json_chunks([later])
            assert path.read_text(encoding="utf-8") == prefix + later + "\n"


def test_handoff_json_publication_failure_preserves_previous_json_and_markdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    destination = tmp_path / "handoff"
    destination.mkdir()
    previous = _report("failed")
    replacement = _report("passed")
    _write_report(destination, previous)
    old_json = (destination / "report.json").read_bytes()
    old_markdown = (destination / "report.md").read_bytes()
    real_write_text = Path.write_text
    failure = OSError("controlled report JSON write failure")

    def partial_json_then_fail(path: Path, data: str, *args: Any, **kwargs: Any) -> int:
        if data.lstrip().startswith("{"):
            real_write_text(path, data[: max(1, len(data) // 2)], *args, **kwargs)
            raise failure
        return real_write_text(path, data, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", partial_json_then_fail)
    with pytest.raises(OSError) as raised:
        _write_report(destination, replacement)
    assert raised.value is failure

    assert (destination / "report.json").read_bytes() == old_json
    assert (destination / "report.md").read_bytes() == old_markdown


def test_handoff_markdown_publication_failure_keeps_json_and_markdown_statuses_aligned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    destination = tmp_path / "handoff"
    destination.mkdir()
    previous = _report("failed")
    replacement = _report("passed")
    _write_report(destination, previous)
    old_json = (destination / "report.json").read_bytes()
    old_markdown = (destination / "report.md").read_bytes()
    real_write_text = Path.write_text
    failure = OSError("controlled report Markdown write failure")

    def markdown_failure(path: Path, data: str, *args: Any, **kwargs: Any) -> int:
        if data.startswith("# QA handoff"):
            raise failure
        return real_write_text(path, data, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", markdown_failure)
    with pytest.raises(OSError) as raised:
        _write_report(destination, replacement)
    assert raised.value is failure

    assert (destination / "report.json").read_bytes() == old_json
    assert (destination / "report.md").read_bytes() == old_markdown


def test_handoff_pointer_replace_failure_keeps_last_generation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    destination = tmp_path / "handoff"
    destination.mkdir()
    previous = _report("failed")
    _write_report(destination, previous)
    old_json = (destination / "report.json").read_bytes()
    old_markdown = (destination / "report.md").read_bytes()
    real_replace = os.replace
    previous_paths = set(destination.iterdir())
    failure = OSError("controlled generation pointer replace failure")

    def fail_pointer_replace(source: str | os.PathLike[str], target: str | os.PathLike[str]) -> None:
        if Path(target) == destination / ".report-current":
            raise failure
        real_replace(source, target)

    monkeypatch.setattr(os, "replace", fail_pointer_replace)
    with pytest.raises(OSError) as raised:
        _write_report(destination, _report("passed"))
    assert raised.value is failure

    assert (destination / "report.json").read_bytes() == old_json
    assert (destination / "report.md").read_bytes() == old_markdown
    assert set(destination.iterdir()) == previous_paths


def test_handoff_interrupt_after_publication_keeps_complete_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_report(tmp_path, _report("running"))
    previous = (tmp_path / ".report-current").resolve()
    updated = _report("passed")
    real_replace = os.replace

    def interrupt_after_replace(source: str | os.PathLike[str], target: str | os.PathLike[str]) -> None:
        real_replace(source, target)
        if Path(target) == tmp_path / ".report-current":
            raise KeyboardInterrupt

    monkeypatch.setattr(os, "replace", interrupt_after_replace)
    with pytest.raises(KeyboardInterrupt):
        _write_report(tmp_path, updated)

    assert json.loads((tmp_path / "report.json").read_text(encoding="utf-8")) == updated
    assert "Overall: **passed**" in (tmp_path / "report.md").read_text(encoding="utf-8")
    assert json.loads((previous / "report.json").read_text(encoding="utf-8")) == _report("running")


def test_handoff_writer_leaves_legacy_regular_paths_untouched(tmp_path: Path) -> None:
    destination = tmp_path / "legacy-handoff"
    destination.mkdir()
    json_path = destination / "report.json"
    markdown_path = destination / "report.md"
    json_path.write_text('{"status":"failed"}\n', encoding="utf-8")
    markdown_path.write_text("# Previous handoff\n", encoding="utf-8")
    old_json = json_path.read_bytes()
    old_markdown = markdown_path.read_bytes()

    with pytest.raises(FileExistsError, match="refusing to replace existing report file"):
        _write_report(destination, _report("passed"))

    assert json_path.read_bytes() == old_json
    assert markdown_path.read_bytes() == old_markdown


def test_handoff_report_publication_control_writes_matching_statuses(tmp_path: Path) -> None:
    destination = tmp_path / "handoff"
    destination.mkdir()
    report = _report("passed")

    _write_report(destination, report)

    assert json.loads((destination / "report.json").read_text(encoding="utf-8")) == report
    assert "Overall: **passed**" in (destination / "report.md").read_text(encoding="utf-8")
    assert (destination / "report.json").is_symlink()
    assert (destination / "report.md").is_symlink()


@pytest.mark.parametrize(
    "failure_point", ["second_link", "first_pointer"], ids=["between-links", "before-first-switch"]
)
def test_first_handoff_partial_setup_failure_is_clean_and_retryable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_point: str
) -> None:
    destination = tmp_path / "first-handoff"
    real_symlink = os.symlink
    real_replace = os.replace
    failed = False

    def fail_link_once(
        source: str | os.PathLike[str], target: str | os.PathLike[str], *args: Any, **kwargs: Any
    ) -> None:
        nonlocal failed
        if failure_point == "second_link" and Path(target) == destination / "report.md" and not failed:
            failed = True
            raise OSError("controlled second-link failure")
        real_symlink(source, target, *args, **kwargs)

    def fail_pointer_once(source: str | os.PathLike[str], target: str | os.PathLike[str]) -> None:
        nonlocal failed
        if failure_point == "first_pointer" and Path(target) == destination / ".report-current" and not failed:
            failed = True
            raise OSError("controlled first-pointer failure")
        real_replace(source, target)

    monkeypatch.setattr(os, "symlink", fail_link_once)
    monkeypatch.setattr(os, "replace", fail_pointer_once)
    with pytest.raises(OSError, match="controlled"):
        _write_report(destination, _report("failed"))

    assert failed
    assert not (destination / "report.json").exists()
    assert not (destination / "report.md").exists()
    assert not (destination / "report.json").is_symlink()
    assert not (destination / "report.md").is_symlink()
    assert not (destination / ".report-current").exists()
    assert not (destination / ".report-current").is_symlink()
    assert not list(destination.glob(".report-generation-*"))

    recovered = _report("passed")
    _write_report(destination, recovered)
    assert json.loads((destination / "report.json").read_text(encoding="utf-8")) == recovered
    assert "Overall: **passed**" in (destination / "report.md").read_text(encoding="utf-8")


def test_link_created_outside_lock_is_preserved_during_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    destination = tmp_path / "outside-lock-link"
    real_symlink = os.symlink
    raced = False

    def install_competing_link(source: str | os.PathLike[str], target: str | os.PathLike[str]) -> None:
        nonlocal raced
        if Path(target) == destination / "report.md" and not raced:
            raced = True
            real_symlink("unrelated-target", target)
            raise FileExistsError("controlled outside-lock link race")
        real_symlink(source, target)

    monkeypatch.setattr(os, "symlink", install_competing_link)
    with pytest.raises(FileExistsError, match="outside-lock"):
        _write_report(destination, _report("running"))

    assert raced
    assert not (destination / "report.json").exists()
    assert (destination / "report.md").is_symlink()
    assert os.readlink(destination / "report.md") == "unrelated-target"
    assert not (destination / ".report-current").exists()
    assert not list(destination.glob(".report-generation-*"))


def test_two_first_handoff_writers_publish_consistent_generations_serially(tmp_path: Path) -> None:
    destination = tmp_path / "concurrent-first-handoff"
    writers_ready = threading.Barrier(2)
    candidates = (_report("passed"), _report("failed"))

    def publish(report: dict[str, Any]) -> None:
        writers_ready.wait(timeout=5)
        _write_report(destination, report)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(publish, report) for report in candidates]
        for future in futures:
            future.result(timeout=10)
    actual = json.loads((destination / "report.json").read_text(encoding="utf-8"))
    markdown = (destination / "report.md").read_text(encoding="utf-8")
    assert actual in candidates
    assert f"Overall: **{actual['status']}**" in markdown
    assert (destination / ".report-current").resolve().is_dir()


def test_two_qa_cli_starts_share_one_initially_empty_destination(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    destination = tmp_path / "concurrent-cli-handoff"
    gate = tmp_path / "start"
    publication_release = tmp_path / "release-initial-publication"
    stage_release = tmp_path / "release-first-stage"
    publication_paused = tmp_path / "publication-paused"
    child = r"""
import os, pathlib, sys, time
from scripts import run_qa_handoff as handoff
destination, gate, publication_release, stage_release = map(pathlib.Path, sys.argv[1:5])
role = sys.argv[5]
publication_paused = pathlib.Path(sys.argv[6])
while not gate.exists():
    time.sleep(0.01)
real_flock = handoff.fcntl.flock
def mark_lock_attempt(fd, operation):
    pathlib.Path(str(gate) + "-" + str(os.getpid())).touch()
    return real_flock(fd, operation)
handoff.fcntl.flock = mark_lock_attempt
def fake_revision(*_args, **_kwargs):
    return "fixture-revision"
handoff.subprocess.check_output = fake_revision
if role == "first":
    real_mkdtemp = handoff.tempfile.mkdtemp
    def pause_initial_generation(*args, **kwargs):
        if kwargs.get("dir") == destination and not publication_paused.exists():
            publication_paused.touch()
            while not publication_release.exists():
                time.sleep(0.01)
        return real_mkdtemp(*args, **kwargs)
    handoff.tempfile.mkdtemp = pause_initial_generation
def fake_stage(_name, stage_dir, _prefix, _python):
    (stage_dir / ("started-" + str(os.getpid()))).touch()
    while not stage_release.exists():
        time.sleep(0.01)
    return {"status": "passed"}
handoff._run_stage = fake_stage
sys.argv = ["run_qa_handoff.py", str(destination), "--only", "full"]
raise SystemExit(handoff.main())
"""
    first = subprocess.Popen(
        [
            sys.executable,
            "-c",
            child,
            str(destination),
            str(gate),
            str(publication_release),
            str(stage_release),
            "first",
            str(publication_paused),
        ],
        cwd=root,
    )
    second: subprocess.Popen[bytes] | None = None
    try:
        gate.touch()
        deadline = time.monotonic() + 5
        first_attempt = Path(f"{gate}-{first.pid}")
        while time.monotonic() < deadline and not publication_paused.exists():
            time.sleep(0.01)
        assert publication_paused.exists(), "first CLI did not pause inside initial publication"
        assert first_attempt.exists(), "first CLI did not reach main()"
        assert list(destination.iterdir()) == []
        second = subprocess.Popen(
            [
                sys.executable,
                "-c",
                child,
                str(destination),
                str(gate),
                str(publication_release),
                str(stage_release),
                "second",
                str(publication_paused),
            ],
            cwd=root,
        )
        second_attempt = Path(f"{gate}-{second.pid}")
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not second_attempt.exists():
            time.sleep(0.01)
        assert second_attempt.exists(), "second CLI did not start before initial publication was released"
        assert second.poll() is None
        publication_release.touch()
        assert second.wait(timeout=5) == 2
        started_marker = destination / "full" / f"started-{first.pid}"
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not started_marker.exists():
            time.sleep(0.01)
        started = list(destination.glob("full/started-*"))
        assert started == [started_marker]
        report = json.loads((destination / "report.json").read_text(encoding="utf-8"))
        assert report["status"] == "running"
        assert "Overall: **running**" in (destination / "report.md").read_text(encoding="utf-8")
        stage_release.touch()
        assert first.wait(timeout=10) == 0
        report = json.loads((destination / "report.json").read_text(encoding="utf-8"))
        assert report["status"] == "passed"
        assert "Overall: **passed**" in (destination / "report.md").read_text(encoding="utf-8")
    finally:
        publication_release.touch()
        stage_release.touch()
        for worker in (first, second):
            if worker is not None and worker.poll() is None:
                worker.kill()
                worker.wait(timeout=3)


def test_handoff_failure_cannot_remove_another_writers_published_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    destination = tmp_path / "handoff-interleaved-failure"
    before_first_markdown = threading.Event()
    second_writer_started = threading.Event()
    release_first_writer = threading.Event()
    real_symlink = os.symlink
    failure = OSError("controlled first writer stopped before publishing Markdown")

    def interrupt_first_writer(source: str | os.PathLike[str], target: str | os.PathLike[str]) -> None:
        if Path(target) == destination / "report.md" and not before_first_markdown.is_set():
            before_first_markdown.set()
            if not release_first_writer.wait(timeout=5):
                raise TimeoutError("first writer was not allowed to continue")
            raise failure
        real_symlink(source, target)

    monkeypatch.setattr(os, "symlink", interrupt_first_writer)
    published = _report("passed")
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(_write_report, destination, _report("failed"))
        try:
            assert before_first_markdown.wait(timeout=5)

            def write_second() -> None:
                second_writer_started.set()
                _write_report(destination, published)

            second = pool.submit(write_second)
            assert second_writer_started.wait(timeout=5)
        finally:
            release_first_writer.set()
        with pytest.raises(OSError) as raised:
            first.result(timeout=5)
        assert raised.value is failure
        second.result(timeout=5)

    assert "Overall: **passed**" in (destination / "report.md").read_text(encoding="utf-8")
    assert json.loads((destination / "report.json").read_text(encoding="utf-8")) == published


def test_interrupt_after_creating_the_first_link_keeps_the_directory_reusable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    destination = tmp_path / "handoff-interrupted-first-link"
    real_symlink = os.symlink

    def interrupt_after_link(source: str | os.PathLike[str], target: str | os.PathLike[str]) -> None:
        real_symlink(source, target)
        if Path(target) == destination / "report.json":
            raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(os, "symlink", interrupt_after_link)
        with pytest.raises(KeyboardInterrupt):
            _write_report(destination, _report("running"))

    assert not (destination / "report.json").is_symlink()
    assert not (destination / "report.md").is_symlink()
    assert not (destination / ".report-current").exists()
    assert not list(destination.glob(".report-generation-*"))
    assert list(destination.iterdir()) == []
    completed = _report("passed")
    _write_report(destination, completed)
    assert json.loads((destination / "report.json").read_text(encoding="utf-8")) == completed
    assert "Overall: **passed**" in (destination / "report.md").read_text(encoding="utf-8")
