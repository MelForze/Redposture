"""Offline fault cases for durable UI export (opt in with REDPOSTURE_INPUT_FUZZ=1)."""

from __future__ import annotations

import errno
import json
import os
import sqlite3
import threading
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 to run offline UI export cases", allow_module_level=True)

from redposture_core import ui_export  # noqa: E402
from redposture_core.discovery_values import DiskBackedText  # noqa: E402
from redposture_core.ui_export import UIExport  # noqa: E402


def _closed(fd: int) -> bool:
    try:
        os.fstat(fd)
    except OSError as exc:
        return exc.errno == errno.EBADF
    return False


def test_ui_export_fdopen_failure_closes_payload_descriptor_and_removes_part(tmp_path, monkeypatch):
    """The descriptor must be closed even when fdopen itself fails."""
    value = DiskBackedText(directory=tmp_path)
    value.append_text("payload")
    value.finish()
    real_fdopen = ui_export.os.fdopen
    descriptors: list[int] = []

    def fail_fdopen(fd, *args, **kwargs):
        descriptors.append(fd)
        raise OSError("injected fdopen failure")

    monkeypatch.setattr(ui_export.os, "fdopen", fail_fdopen)
    try:
        with UIExport(str(tmp_path), "http://127.0.0.1:1", "offline", resume=False) as writer:
            with pytest.raises(OSError, match="injected fdopen"):
                writer.add("payload", "items", {"value": value})
            assert list(writer.database.with_suffix(".parts").glob("*.json")) == []
    finally:
        monkeypatch.setattr(ui_export.os, "fdopen", real_fdopen)
        value.close()
    assert len(descriptors) == 1
    assert _closed(descriptors[0])


def test_ui_export_fdopen_failure_during_publish_preserves_previous_jsonl(tmp_path, monkeypatch):
    """A failed publication leaves the last complete destination intact."""
    with UIExport(str(tmp_path), "http://127.0.0.1:1", "offline", resume=False) as writer:
        writer.add("one", "items", {"id": 1})
        output = Path(writer.finish(complete=True)["path"])
        previous = output.read_bytes()
        real_fdopen = ui_export.os.fdopen
        descriptors: list[int] = []

        def fail_fdopen(fd, *args, **kwargs):
            descriptors.append(fd)
            raise OSError("injected fdopen failure")

        monkeypatch.setattr(ui_export.os, "fdopen", fail_fdopen)
        try:
            with pytest.raises(OSError, match="injected fdopen"):
                writer.finish(complete=False, reason="injected")
        finally:
            monkeypatch.setattr(ui_export.os, "fdopen", real_fdopen)
        assert output.read_bytes() == previous
        assert len(descriptors) == 1
        assert _closed(descriptors[0])


@pytest.mark.parametrize("durable_before_error", [False, True])
def test_ui_export_sqlite_commit_failure_tracks_payload_ownership(tmp_path, monkeypatch, durable_before_error):
    """Keep a part only when the row survived an ambiguous commit error."""
    value = DiskBackedText(directory=tmp_path)
    value.append_text("payload")
    value.finish()
    try:
        original_connect = sqlite3.connect

        class FailNextCommit(sqlite3.Connection):
            fail_next_commit = False

            def commit(self):
                if self.fail_next_commit:
                    self.fail_next_commit = False
                    if durable_before_error:
                        super().commit()
                    raise sqlite3.OperationalError("injected commit failure")
                return super().commit()

        monkeypatch.setattr(
            sqlite3,
            "connect",
            lambda *args, **kwargs: original_connect(*args, factory=FailNextCommit, **kwargs),
        )
        with UIExport(str(tmp_path), "http://127.0.0.1:1", "offline", resume=False) as writer:
            parts = writer.database.with_suffix(".parts")
            writer.connection.fail_next_commit = True
            with pytest.raises(sqlite3.OperationalError, match="injected commit"):
                writer.add("payload", "items", {"value": value})
            stored = writer.connection.execute("SELECT 1 FROM records WHERE key='payload'").fetchone()
            payload_parts = list(parts.glob("*.json"))
            assert bool(stored) is durable_before_error
            assert len(payload_parts) == int(durable_before_error)
            if durable_before_error:
                result = writer.finish(complete=True)
                assert json.loads(Path(result["path"]).read_text())["value"]["value"] == "payload"
    finally:
        value.close()


def test_ui_export_two_open_writers_keep_unique_keys_and_resume_after_interruption(tmp_path):
    """Two local writers retain insert idempotency; an interrupted run resumes once."""
    args = (str(tmp_path), "http://127.0.0.1:1", "offline")
    first = UIExport(*args, resume=False)
    second = UIExport(*args, resume=True)
    try:
        assert first.add("same", "items", {"id": 1}) is True
        assert second.add("same", "items", {"id": 1}) is False
        assert first.add("next", "items", {"id": 2}) is True
        partial = first.finish(complete=False, reason="interrupted")
        rows = [json.loads(line) for line in Path(partial["path"]).read_text().splitlines()]
        assert [row["value"]["id"] for row in rows] == [1, 2]
    finally:
        first.close()
        second.close()

    with UIExport(*args, resume=True) as resumed:
        assert resumed.add("same", "items", {"id": 99}) is False
        assert resumed.add("last", "items", {"id": 3}) is True
        final = resumed.finish(complete=True)
    rows = [json.loads(line) for line in Path(final["path"]).read_text().splitlines()]
    assert [row["value"]["id"] for row in rows] == [1, 2, 3]
    assert final["count"] == 3


def test_ui_export_duplicate_spooled_write_does_not_remove_other_writers_part(tmp_path, monkeypatch):
    args = (str(tmp_path), "http://127.0.0.1:1", "offline")
    with UIExport(*args, resume=False) as first, UIExport(*args, resume=True) as second:
        first_value = DiskBackedText(directory=tmp_path)
        first_value.append_text("first")
        first_value.finish()
        value = DiskBackedText(directory=tmp_path)
        value.append_text("second")
        value.finish()
        try:
            assert first.add("same", "items", {"value": first_value}) is True
            monkeypatch.setattr(second, "has", lambda _key: False)
            assert second.add("same", "items", {"value": value}) is False
            assert not second.connection.in_transaction
            parts = second.database.with_suffix(".parts")
            assert len(list(parts.glob("*.json"))) == 1
            assert json.loads(Path(first.finish(complete=True)["path"]).read_text())["value"]["value"] == "first"
        finally:
            first_value.close()
            value.close()


def test_ui_export_new_write_reopens_a_completed_checkpoint_for_auto_resume(tmp_path):
    args = (str(tmp_path), "http://127.0.0.1:1", "offline")
    with UIExport(*args, resume=False) as writer:
        writer.add("one", "items", {"id": 1})
        original = writer.finish(complete=True)
    with UIExport(*args, resume=True) as resumed:
        assert resumed.add("two", "items", {"id": 2}) is True
    with UIExport(*args, resume=None) as recovered:
        assert recovered.database == Path(original["checkpoint"])
        assert recovered.has("one") and recovered.has("two")
        final = recovered.finish(complete=True)
    assert [json.loads(line)["value"]["id"] for line in Path(final["path"]).read_text().splitlines()] == [1, 2]


def test_ui_export_parallel_publishers_serialize_and_leave_complete_jsonl(tmp_path, monkeypatch):
    args = (str(tmp_path), "http://127.0.0.1:1", "offline")
    with UIExport(*args, resume=False) as seed:
        seed.add("one", "items", {"id": 1})
        seed.add("two", "items", {"id": 2})
        output = seed.output
    ready = threading.Barrier(3)
    start_first = threading.Event()
    start_second = threading.Event()
    second_started = threading.Event()
    first_at_replace = threading.Event()
    release_first = threading.Event()
    second_at_replace = threading.Event()
    real_replace = ui_export.os.replace

    def controlled_replace(source, destination):
        if threading.current_thread().name == "publisher-one":
            first_at_replace.set()
            assert release_first.wait(5)
        else:
            second_at_replace.set()
        return real_replace(source, destination)

    monkeypatch.setattr(ui_export.os, "replace", controlled_replace)
    errors: list[BaseException] = []

    def publish(start, mark_started=None):
        try:
            with UIExport(*args, resume=True) as writer:
                ready.wait(5)
                assert start.wait(5)
                if mark_started is not None:
                    mark_started.set()
                writer.finish(complete=True)
        except BaseException as exc:  # surfaced in the main thread below
            errors.append(exc)

    one = threading.Thread(target=publish, args=(start_first,), name="publisher-one")
    two = threading.Thread(target=publish, args=(start_second, second_started), name="publisher-two")
    try:
        one.start()
        two.start()
        ready.wait(5)
        start_first.set()
        assert first_at_replace.wait(5)
        start_second.set()
        assert second_started.wait(5)
        # A writer holding BEGIN IMMEDIATE must keep the second publisher away
        # from replace until its own publication and SQLite commit complete.
        assert not second_at_replace.wait(0.2)
        release_first.set()
        one.join(5)
        two.join(5)
        assert not one.is_alive() and not two.is_alive()
        assert errors == []
        rows = [json.loads(line) for line in output.read_text().splitlines()]
        assert [row["value"]["id"] for row in rows] == [1, 2]
    finally:
        release_first.set()
        start_first.set()
        start_second.set()
        one.join(5)
        two.join(5)


def test_ui_export_count_matches_published_snapshot_when_another_writer_appends(tmp_path, monkeypatch):
    original_connect = sqlite3.connect
    on_commit = []

    class InterleavedCommit(sqlite3.Connection):
        def commit(self):
            super().commit()
            if on_commit:
                on_commit.pop()()

    monkeypatch.setattr(
        sqlite3, "connect", lambda *args, **kwargs: original_connect(*args, factory=InterleavedCommit, **kwargs)
    )
    args = (str(tmp_path), "http://127.0.0.1:1", "offline")
    with UIExport(*args, resume=False) as first, UIExport(*args, resume=True) as second:
        first.add("first", "items", {"id": 1})
        on_commit.append(lambda: second.add("next", "items", {"id": 2}))
        published = first.finish(complete=True)
        rows = [json.loads(line) for line in Path(published["path"]).read_text().splitlines()]
        assert [row["value"]["id"] for row in rows] == [1]
        assert published["count"] == len(rows)
        assert first.count == 2
        assert first.connection.execute("SELECT value FROM meta WHERE key='complete'").fetchone() == ("False",)
        final = second.finish(complete=True)
        assert final["count"] == 2


@pytest.mark.parametrize("operation", ["fsync", "replace"])
def test_ui_export_publication_failure_preserves_previous_output_and_allows_retry(tmp_path, monkeypatch, operation):
    with UIExport(str(tmp_path), "http://127.0.0.1:1", "offline", resume=False) as writer:
        writer.add("one", "items", {"id": 1})
        published = writer.finish(complete=True)
        output = Path(published["path"])
        previous = output.read_bytes()
        writer.add("two", "items", {"id": 2})
        failure = OSError(f"controlled {operation} failure")

        def fail(*_args):
            raise failure

        with monkeypatch.context() as patch:
            patch.setattr(ui_export.os, operation, fail)
            with pytest.raises(OSError) as raised:
                writer.finish(complete=True)
            assert raised.value is failure
        assert output.read_bytes() == previous
        assert not list(tmp_path.glob("*.tmp"))
        assert not writer.connection.in_transaction
        assert writer.connection.execute("SELECT value FROM meta WHERE key='complete'").fetchone() == ("False",)
        final = writer.finish(complete=True)
        rows = [json.loads(line) for line in Path(final["path"]).read_text().splitlines()]
        assert [row["value"]["id"] for row in rows] == [1, 2]
        assert final["count"] == len(rows)
