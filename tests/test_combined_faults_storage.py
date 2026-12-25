"""Advanced-only offline JSON callback and disposable storage fault combinations."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

import pytest

if os.environ.get("REDPOSTURE_INPUT_FUZZ") != "1":
    pytest.skip("set REDPOSTURE_INPUT_FUZZ=1 for combined storage faults", allow_module_level=True)

from redposture_core.discovery_spool import SpoolingRecords  # noqa: E402
from redposture_core.json_stream import JSONScalarStream  # noqa: E402

REJECT_INSERT = "CREATE TRIGGER reject_row BEFORE INSERT ON records BEGIN SELECT RAISE(ABORT, 'fixture write'); END"


class Cancelled(RuntimeError):
    pass


@contextmanager
def owned_records():
    records = SpoolingRecords()
    directory = Path(records._temporary.name)
    try:
        yield records
    finally:
        try:
            records.finish()
        finally:
            records._temporary.cleanup()
    assert records._db is None
    assert not directory.exists()


def parser_for(accept):
    pending = {}

    def primitive(item):
        path, value = item
        assert len(path) == 2 and path[1] == "ordinal"
        pending[path[0]] = {"ordinal": value}

    def end(path, kind):
        if kind == "object":
            assert len(path) == 1
            accept(pending.pop(path[0]))

    return JSONScalarStream(lambda *_args: None, on_primitive=primitive, on_container_end=end)


def fragmented(parser, payload):
    for byte in payload:
        parser.feed(bytes([byte]))


def assert_neighbor():
    with owned_records() as neighbor:
        parser = parser_for(neighbor.append)
        fragmented(parser, b'[{"ordinal":90},{"ordinal":91}]')
        parser.finish()
        assert len(neighbor) == 2
        assert list(neighbor) == [{"ordinal": 90}, {"ordinal": 91}]


def test_fragmented_truncated_array_and_rejected_insert_keep_only_completed_row():
    with owned_records() as records:
        db = records._db
        failures = []

        def accept(row):
            if row["ordinal"] == 2:
                db.execute(REJECT_INSERT)
                try:
                    with pytest.raises(OSError, match="storage failure") as raised:
                        records.append(row)
                    failures.append(raised.value)
                finally:
                    db.execute("DROP TRIGGER reject_row")
            else:
                records.append(row)

        parser = parser_for(accept)
        fragmented(parser, b'[{"ordinal":1},{"ordinal":2},{"ordinal":3')
        with pytest.raises(ValueError, match="incomplete JSON"):
            parser.finish()
        assert len(failures) == 1
        assert parser.root_state == "failed"
        assert parser.stack == []
        assert len(records) == 1
        assert list(records) == [{"ordinal": 1}]
        assert_neighbor()


def test_sqlite_full_then_cancellation_does_not_count_failed_or_cancelled_rows():
    with owned_records() as records:
        db = records._db
        failures = []
        cancelled = Cancelled("fixture callback cancellation")

        def accept(row):
            if row["ordinal"] == 2:
                pages = db.execute("PRAGMA page_count").fetchone()[0]
                db.execute(f"PRAGMA max_page_count={pages}")
                with pytest.raises(OSError, match="storage failure") as raised:
                    records.append({**row, "padding": "neutral metadata " * 4096})
                failures.append(raised.value)
            elif row["ordinal"] == 3:
                raise cancelled
            else:
                records.append(row)

        parser = parser_for(accept)
        with pytest.raises(Cancelled) as raised:
            fragmented(parser, b'[{"ordinal":1},{"ordinal":2},{"ordinal":3},{"ordinal":4}]')
        assert raised.value is cancelled
        assert len(failures) == 1
        assert parser.stack == []
        assert len(records) == 1
        assert list(records) == [{"ordinal": 1}]
        assert_neighbor()


def test_callback_cancellation_and_finish_commit_fault_preserve_accepted_prefix():
    with owned_records() as records:
        cancelled = Cancelled("stop at second complete object")

        def accept(row):
            if row["ordinal"] == 2:
                raise cancelled
            records.append(row)

        parser = parser_for(accept)
        with pytest.raises(Cancelled) as raised:
            fragmented(parser, b'[{"ordinal":1},{"ordinal":2}]')
        assert raised.value is cancelled
        db = records._db
        failure = sqlite3.OperationalError("fixture commit failure")

        class CommitFault:
            def commit(self):
                raise failure

        records._db = CommitFault()
        try:
            with pytest.raises(sqlite3.OperationalError) as commit_raised:
                records.finish()
            assert commit_raised.value is failure
            assert len(records) == 1
        finally:
            records._db = db
        records.finish()
        assert list(records) == [{"ordinal": 1}]
        assert parser.stack == []
        assert_neighbor()


def test_rejected_record_then_invalid_utf8_does_not_leave_partial_row():
    with owned_records() as records:
        db = records._db
        failures = []

        def accept(row):
            if row["ordinal"] == 2:
                db.execute(REJECT_INSERT)
                try:
                    with pytest.raises(OSError, match="storage failure") as raised:
                        records.append(row)
                    failures.append(raised.value)
                finally:
                    db.execute("DROP TRIGGER reject_row")
            else:
                records.append(row)

        parser = parser_for(accept)
        with pytest.raises(UnicodeDecodeError):
            fragmented(parser, b'[{"ordinal":1},{"ordinal":2},{"ordinal":\xff}]')
        assert len(failures) == 1
        assert parser.root_state == "failed"
        assert parser.stack == []
        assert len(records) == 1
        assert list(records) == [{"ordinal": 1}]
        assert_neighbor()
