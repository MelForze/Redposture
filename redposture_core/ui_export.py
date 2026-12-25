"""Durable, append-only storage for explicitly requested full UI reads."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
import uuid
from contextlib import closing, suppress
from pathlib import Path
from typing import Any

from .discovery_spool import contains_spooled
from .discovery_values import contains_disk_backed, iter_json_chunks

_PAYLOAD_FILE = "\x00redposture_payload_file"


def _fdopen_owned(descriptor: int, *args: Any, **kwargs: Any):
    """Transfer descriptor ownership to a stream, closing it if transfer fails."""
    try:
        return os.fdopen(descriptor, *args, **kwargs)
    except BaseException:
        with suppress(OSError):
            os.close(descriptor)
        raise


class UIExport:
    """Keep page results on disk so a long UI read can resume without duplicates."""

    def __init__(
        self,
        directory: str,
        target: str,
        product: str,
        *,
        resume: bool | None,
        scope: dict[str, Any] | None = None,
    ) -> None:
        root = Path(directory).expanduser()
        root.mkdir(parents=True, exist_ok=True)
        identity = json.dumps(
            {"target": target, "product": product, "scope": scope or {}},
            sort_keys=True,
            separators=(",", ":"),
        )
        digest = hashlib.sha256(identity.encode()).hexdigest()[:16]
        stem = f"{product}-{digest}"
        self.database = root / f"{stem}.sqlite3"
        self.output = root / f"{stem}.jsonl"
        if resume is None:
            candidates = sorted(
                ([self.database] if self.database.exists() else []) + list(root.glob(f"{stem}-*.sqlite3")),
                key=lambda path: path.stat().st_mtime_ns,
                reverse=True,
            )
            if candidates:
                candidate = candidates[0]
                with closing(sqlite3.connect(candidate)) as previous_connection:
                    row = previous_connection.execute("SELECT value FROM meta WHERE key='complete'").fetchone()
                if row is None or row[0] != "True":
                    self.database = candidate
                    self.output = candidate.with_suffix(".jsonl")
                    resume = True
            if resume is None and candidates:
                stem += f"-{time.time_ns()}"
                self.database = root / f"{stem}.sqlite3"
                self.output = root / f"{stem}.jsonl"
        if self.database.exists() and resume is False:
            raise FileExistsError(f"UI export already exists: {self.database}")
        if not self.database.exists() and resume:
            raise FileNotFoundError(f"UI export checkpoint not found: {self.database}")
        self.connection = sqlite3.connect(self.database)
        try:
            os.chmod(self.database, 0o600)
            self.connection.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            self.connection.execute(
                "CREATE TABLE IF NOT EXISTS records ("
                "sequence INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT UNIQUE NOT NULL, payload TEXT NOT NULL)"
            )
            previous = self.connection.execute("SELECT value FROM meta WHERE key='identity'").fetchone()
            if previous is not None and previous[0] != identity:
                raise ValueError("UI export checkpoint belongs to another target or product")
            self.connection.execute("INSERT OR IGNORE INTO meta(key,value) VALUES ('identity',?)", (identity,))
            self.connection.commit()
        except BaseException:
            with suppress(sqlite3.Error):
                self.connection.rollback()
            self.connection.close()
            raise
        self.target = target
        self.product = product
        self.new_count = 0

    def has(self, key: str) -> bool:
        return self.connection.execute("SELECT 1 FROM records WHERE key=?", (key,)).fetchone() is not None

    def get_meta(self, key: str) -> Any:
        row = self.connection.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row is not None else None

    def set_meta(self, key: str, value: Any) -> None:
        self.connection.execute(
            "INSERT OR REPLACE INTO meta(key,value) VALUES (?,?)",
            (key, json.dumps(value, ensure_ascii=False, separators=(",", ":"))),
        )
        self.connection.commit()

    def add(self, key: str, collection: str, value: Any) -> bool:
        item = {"target": self.target, "ui_product": self.product, "collection": collection, "value": value}
        if self.has(key):
            return False
        payload_file: Path | None = None
        if contains_spooled(item) or contains_disk_backed(item):
            directory = self.database.with_suffix(".parts")
            directory.mkdir(mode=0o700, exist_ok=True)
            payload_file = directory / f"{uuid.uuid4().hex}.json"
            descriptor = os.open(payload_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                with _fdopen_owned(descriptor, "w", encoding="utf-8", newline="") as stream:
                    for chunk in iter_json_chunks(item):
                        stream.write(chunk)
            except BaseException:
                payload_file.unlink(missing_ok=True)
                raise
            serialized = json.dumps({_PAYLOAD_FILE: payload_file.name})
        else:
            serialized = json.dumps(item, ensure_ascii=False, separators=(",", ":"), default=str)
        try:
            cursor = self.connection.execute(
                "INSERT OR IGNORE INTO records(key,payload) VALUES (?,?)", (key, serialized)
            )
            if not cursor.rowcount:
                self.connection.rollback()
                if payload_file is not None:
                    payload_file.unlink(missing_ok=True)
                return False
            self.connection.execute("INSERT OR REPLACE INTO meta(key,value) VALUES ('complete','False')")
            self.connection.commit()
        except BaseException as error:
            # A commit error may be reported after SQLite made the transaction
            # durable. Roll back any remaining transaction, then retain the part
            # only when the committed row still references it.
            try:
                self.connection.rollback()
            except sqlite3.Error as cleanup_error:
                error.add_note(f"UI export rollback failed: {cleanup_error}")
            try:
                persisted = self.connection.execute("SELECT payload FROM records WHERE key=?", (key,)).fetchone()
                if payload_file is not None and (persisted is None or persisted[0] != serialized):
                    payload_file.unlink(missing_ok=True)
            except (sqlite3.Error, OSError) as cleanup_error:
                error.add_note(f"UI export payload cleanup failed: {cleanup_error}")
            raise
        self.new_count += 1
        return True

    @property
    def count(self) -> int:
        row = self.connection.execute("SELECT count(*) FROM records").fetchone()
        return int(row[0]) if row is not None else 0

    def finish(self, *, complete: bool, reason: str | None = None) -> dict[str, Any]:
        temporary = self.output.with_name(f"{self.output.name}.{uuid.uuid4().hex}.tmp")
        try:
            # Serialize publishers for this checkpoint. The SELECT below then
            # observes all rows committed before this writer acquires the lock.
            self.connection.execute("BEGIN IMMEDIATE")
            descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with _fdopen_owned(descriptor, "w", encoding="utf-8") as stream:
                os.fchmod(stream.fileno(), 0o600)
                for (payload,) in self.connection.execute("SELECT payload FROM records ORDER BY sequence"):
                    reference = json.loads(payload) if "\\u0000redposture_payload_file" in payload else None
                    if isinstance(reference, dict) and _PAYLOAD_FILE in reference:
                        name = reference[_PAYLOAD_FILE]
                        if not isinstance(name, str) or Path(name).name != name:
                            raise ValueError("invalid UI export payload reference")
                        with (self.database.with_suffix(".parts") / name).open(
                            "r", encoding="utf-8", newline=""
                        ) as source:
                            while chunk := source.read(65536):
                                stream.write(chunk)
                        stream.write("\n")
                    else:
                        stream.write(payload + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            published_count = self.count
            os.replace(temporary, self.output)
            self.connection.execute("INSERT OR REPLACE INTO meta(key,value) VALUES ('complete',?)", (str(complete),))
            self.connection.commit()
        except BaseException:
            with suppress(sqlite3.Error):
                self.connection.rollback()
            temporary.unlink(missing_ok=True)
            raise
        return {
            "count": published_count,
            "items": [str(self.output)],
            "path": str(self.output),
            "checkpoint": str(self.database),
            "partial": not complete,
            "reason": reason,
        }

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> UIExport:
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()
