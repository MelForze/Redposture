"""Conservative identity of a confirmed product, before credentials/actions."""

from __future__ import annotations

import pickle
import sqlite3
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .audit_models import AuditRecord
from .targeting import ScanTargetSpec, normalize_scan_host


class ConfirmedTargetClaims:
    """Exact, command-local claims; large confirmed inventories spill to disk.

    The runtime serializes callers with its ledger lock. Pickle is used only
    as a key encoding: the temporary database is never deserialized.
    """

    def __init__(self, memory_limit: int = 4096):
        self.memory_limit = memory_limit
        self._memory: set[bytes] = set()
        self._temporary: tempfile.TemporaryDirectory[str] | None = None
        self._db: sqlite3.Connection | None = None
        self._closed = False

    def claim(self, key: object) -> bool:
        if self._closed:
            return False
        encoded = pickle.dumps(key, protocol=5)
        if self._db is None and len(self._memory) < self.memory_limit:
            if encoded in self._memory:
                return False
            self._memory.add(encoded)
            return True
        if self._db is None:
            self._temporary = tempfile.TemporaryDirectory(prefix="redposture-target-claims-")
            self._db = sqlite3.connect(
                Path(self._temporary.name) / "claims.sqlite3", check_same_thread=False, isolation_level=None
            )
            self._db.execute("PRAGMA journal_mode=OFF")
            self._db.execute("PRAGMA synchronous=OFF")
            self._db.execute("PRAGMA cache_size=-1024")
            self._db.execute("CREATE TABLE claims (identity BLOB PRIMARY KEY) WITHOUT ROWID")
            self._db.executemany("INSERT INTO claims VALUES (?)", ((value,) for value in self._memory))
            self._memory.clear()
        return self._db.execute("INSERT OR IGNORE INTO claims VALUES (?)", (encoded,)).rowcount == 1

    def clear(self) -> None:
        if self._db is not None:
            self._db.close()
            self._db = None
        if self._temporary is not None:
            self._temporary.cleanup()
            self._temporary = None
        self._memory.clear()
        self._closed = False

    def close(self) -> None:
        self.clear()
        self._closed = True


def confirmed_target_key(record: AuditRecord, target: ScanTargetSpec | None, state: Any) -> object:
    """Merge proven aliases, retaining distinct mounts, transports and selectors.

    An endpoint supplied by a detector is evidence; a shared IP or a shared
    version alone is not. Unknown routing retains the original target identity.
    """
    extra = record.extra
    ui = extra.get("ui")
    endpoint = extra.get("api_endpoint")
    if extra.get("surface") == "ui" and isinstance(ui, dict):
        endpoint = ui.get("endpoint") or endpoint
    surface = extra.get("surface") or (
        "ui" if extra.get("is_ui") else (target.surface_hint if target else None) or "backend"
    )
    scope = (
        record.module,
        record.service,
        surface,
        extra.get("ui_product"),
        extra.get("gitlab_surface"),
        extra.get("kafka_interface"),
    )
    query = target.query if target else ""
    if isinstance(endpoint, str) and endpoint.startswith(("http://", "https://")):
        parsed = urlsplit(endpoint)
        if parsed.hostname:
            path = str(
                getattr(
                    state,
                    "_http_effective_base_path",
                    getattr(state, "_http_target_base_path", parsed.path or (target.path if target else "")),
                )
            )
            if path == "/":
                path = ""
            return (
                *scope,
                parsed.scheme,
                normalize_scan_host(parsed.hostname),
                parsed.port or (443 if parsed.scheme == "https" else 80),
                path,
                parsed.query,
                query,
            )
    native_product = record.module in {"redis", "postgres", "mongodb", "oracle", "kafka", "keeper", "zookeeper", "grpc"}
    if record.module == "clickhouse" and extra.get("protocol") == "native":
        native_product = True
    if (
        native_product
        and extra.get("surface") != "ui"
        and not extra.get("is_ui")
        and extra.get("kafka_interface") != "http_surface"
    ):
        return (
            *scope,
            "native",
            normalize_scan_host(record.host),
            record.port,
            record.transport,
            extra.get("tls"),
            extra.get("protocol"),
            extra.get("transport_mode"),
            query,
        )
    if state is not None and hasattr(state, "_http_target_base_path"):
        scheme = getattr(state, "origin_scheme", None) or getattr(state, "scheme", None)
        if scheme not in {"http", "https"}:
            use_https = getattr(state, "use_https", None)
            if type(use_https) is bool:
                scheme = "https" if use_https else "http"
        # Without a resolved transport do not equate a bare authority with an
        # explicitly selected HTTP/HTTPS target.
        scheme = scheme or (target.scheme if target else None)
        path = getattr(state, "_http_effective_base_path", state._http_target_base_path)
        return (*scope, scheme, normalize_scan_host(record.host), record.port, path, query)
    return (
        *scope,
        normalize_scan_host(record.host),
        record.port,
        target.scheme if target else None,
        target.path if target else "",
        query,
    )
