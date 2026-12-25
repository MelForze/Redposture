"""Bounded, credential-only verification on confirmed audit products."""

from __future__ import annotations

import copy
import hashlib
import importlib
import ipaddress
import json
import math
import os
import pickle
import re
import sqlite3
import sys
import tempfile
import threading
import time
from bisect import bisect_right
from collections.abc import Generator, Iterable, Iterator, Sequence
from contextlib import nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, replace
from itertools import zip_longest
from pathlib import Path
from typing import Any, overload
from urllib.parse import urlsplit

from . import web_panels
from .audit_models import AuditRecord
from .cli_args import build_parser
from .console import Console
from .detect_failures import detect_failure_scope
from .detect_fallback import DetectFallback
from .module_registry import AUDIT_MODULE_NAMES
from .network_proxy import RuntimeNetworkConfig
from .progress import make_command_progress
from .rendering import BooleanColorRule, collect_boolean_spans, format_report_line_for_console
from .runtime_diagnostics import RuntimeDiagnostics, observe_phase
from .scheduler import BoundedScheduler
from .spray_diagnostics import SprayDiagnostics
from .spray_render import render_spray_line
from .stage_runtime import (
    AuditCommandRunner,
    AuditCredentialRun,
    AuditHookContext,
    ModuleAuditSpec,
    is_pre_detect_operational_failure,
    render_record_with_module,
)
from .target_identity import confirmed_target_key
from .targeting import TargetParsePolicy, collect_target_input_files, paths_refer_to_same_file, stream_scan_target_specs

_PREFETCHED_SPRAY: ContextVar[Any] = ContextVar("prefetched_spray", default=None)

_COOPERATIVE_SPRAY: ContextVar[bool] = ContextVar("cooperative_spray", default=False)

_PAIR_MODULES = frozenset(AUDIT_MODULE_NAMES) - {
    "keycloak",
    "qdrant",
    "vault",
    "nomad",
    "jupyter",
    "spark",
    "yarn",
    "docker",
}
_TOKEN_MODULES = frozenset(
    {
        "consul",
        "docker-registry",
        "harbor",
        "nexus",
        "elastic",
        "gitlab",
        "grafana",
        "grpc",
        "keycloak",
        "kubeapi",
        "proxmox",
        "qdrant",
        "vault",
        "nomad",
        "jupyter",
        "portainer",
    }
)
# These keys are auth/transport settings only.  Never copy arbitrary JSON keys
# onto a module Namespace: that would expose inventory or mutating operations.
_COMMON_CONFIG = frozenset({"tls", "secure", "ca_file", "tls_ca", "tls_cert", "tls_key", "cert_file", "key_file"})
_MODULE_CONFIG: dict[str, frozenset[str]] = {
    "postgres": frozenset({"sslmode", "ssl_ca", "ssl_cert", "ssl_key", "ssl_server_name"}),
    "keycloak": frozenset({"realm"}),
    "nomad": frozenset({"namespace"}),
    "oracle": frozenset({"sid", "service", "protocol", "wallet", "ssl_server_dn"}),
    "kafka": frozenset({"plaintext", "tls_server_name", "sasl_mechanism", "security_protocol"}),
    "mongodb": frozenset({"auth_db"}),
    "zookeeper": frozenset({"znode"}),
    "keeper": frozenset({"znode"}),
    "grpc": frozenset({"plaintext", "tls_server_name"}),
    "proxmox": frozenset({"realm"}),
}
_LOCK_MARKERS = ("captcha", "account locked", "account has been locked", "too many requests", "too many login attempts")
_PRODUCT_AUTH_SUCCESS_STATUSES = frozenset(
    {"valid_credentials", "weak_default_creds", "auth_valid", "token_ok", "valid_token", "token_accepted"}
)
_SPRAY_READ_ONLY_DATA_MODULES = frozenset({"grafana", "redis"})
_DISPLAY_NAMES = {
    "clickhouse": "ClickHouse",
    "docker": "Docker Engine",
    "docker-registry": "Docker Registry",
    "elastic": "Elasticsearch/OpenSearch",
    "etcd": "etcd",
    "gitlab": "GitLab",
    "grafana": "Grafana",
    "grpc": "gRPC",
    "jenkins": "Jenkins",
    "keeper": "ClickHouse Keeper",
    "kubeapi": "Kubernetes API",
    "minio": "MinIO",
    "mongodb": "MongoDB",
    "postgres": "PostgreSQL",
    "qdrant": "Qdrant",
    "rabbitmq": "RabbitMQ",
    "zookeeper": "ZooKeeper",
    "vault": "HashiCorp Vault",
    "nomad": "HashiCorp Nomad",
    "jupyter": "Jupyter Server",
    "spark": "Apache Spark Standalone Master",
    "yarn": "Hadoop YARN ResourceManager",
    "portainer": "Portainer",
}


@dataclass(frozen=True)
class Candidate:
    kind: str
    username: str | None = None
    password: str | None = None
    token: str | None = None

    @property
    def display(self) -> str:
        return (self.token or "") if self.kind == "token" else f"{self.username}:{self.password}"

    @property
    def account(self) -> str:
        return self.username or hashlib.sha256((self.token or "").encode()).hexdigest()


class CandidateCatalog(Sequence[Candidate]):
    """Stable indexed credentials without materializing a user/password product."""

    def __init__(
        self, pairs: tuple[Candidate, ...], users: tuple[str, ...], passwords: tuple[str, ...], tokens: tuple[str, ...]
    ) -> None:
        self.pairs, self.users, self.passwords, self.tokens = pairs, users, passwords, tokens
        user_positions = {value: index for index, value in enumerate(users)}
        pass_positions = {value: index for index, value in enumerate(passwords)}
        self.excluded = tuple(
            sorted(
                {
                    pass_positions[pair.password] * len(users) + user_positions[pair.username]
                    for pair in pairs
                    if pair.username in user_positions and pair.password in pass_positions
                }
            )
        )
        self.product_size = len(users) * len(passwords) - len(self.excluded)

    def __len__(self) -> int:
        return len(self.pairs) + self.product_size + len(self.tokens)

    @overload
    def __getitem__(self, index: int) -> Candidate: ...

    @overload
    def __getitem__(self, index: slice) -> tuple[Candidate, ...]: ...

    def __getitem__(self, index: int | slice) -> Candidate | tuple[Candidate, ...]:
        if isinstance(index, slice):
            return tuple(self[i] for i in range(*index.indices(len(self))))
        if index < 0:
            index += len(self)
        if not 0 <= index < len(self):
            raise IndexError(index)
        if index < len(self.pairs):
            return self.pairs[index]
        index -= len(self.pairs)
        if index >= self.product_size:
            return Candidate("token", token=self.tokens[index - self.product_size])
        low, high = index, index + len(self.excluded)
        while low < high:
            middle = (low + high) // 2
            if middle - bisect_right(self.excluded, middle) < index:
                low = middle + 1
            else:
                high = middle
        password, user = divmod(low, len(self.users))
        return Candidate("pair", self.users[user], self.passwords[password])

    def __iter__(self) -> Iterator[Candidate]:
        yield from self.pairs
        excluded = set(self.excluded)
        for p_index, password in enumerate(self.passwords):
            for u_index, user in enumerate(self.users):
                if p_index * len(self.users) + u_index not in excluded:
                    yield Candidate("pair", user, password)
        for value in self.tokens:
            yield Candidate("token", token=value)


def _read_lines(path: str) -> list[str]:
    with open(path, encoding="utf-8-sig") as stream:
        return [line.rstrip("\r\n") for line in stream if line.rstrip("\r\n") and not line.startswith("#")]


def _source_file(value: str) -> Path | None:
    """Accept a literal, an existing legacy file, or an explicit @file."""
    if value.startswith("@"):
        path = Path(value[1:])
        if not path.is_file():
            raise ValueError(f"credential source file does not exist: {path}")
        return path
    try:
        path = Path(value)
        return path if path.is_file() else None
    except (OSError, ValueError):
        # An unusually long or non-path credential is still a literal.
        return None


def _validate_output_input_paths(
    destinations: Iterable[str | None], protected_inputs: Iterable[str | None], *, targets: str | None
) -> None:
    """Reject output paths that alias any explicit or nested target input file."""
    inputs = [str(path) for path in protected_inputs if path]
    inputs.extend(collect_target_input_files(targets))
    input_paths = set(inputs)
    if any(
        paths_refer_to_same_file(str(destination), source)
        for destination in destinations
        if destination
        for source in input_paths
    ):
        raise ValueError("output/checkpoint must not overwrite an input file")


def _source_values(value: str, *, passwords: bool = False) -> list[str]:
    path = _source_file(value)
    if path is None:
        return [value]
    if not passwords:
        return _read_lines(str(path))
    with path.open(encoding="utf-8-sig") as stream:
        return [line.rstrip("\r\n") for line in stream if not line.startswith("#")]


def load_candidates(args: Any) -> Sequence[Candidate]:
    if bool(args.users) != (args.passwords is not None):
        raise ValueError("--users and --passwords must be supplied together")
    if not any((args.pairs, args.users, args.tokens)):
        raise ValueError("at least one of --pairs, --users/--passwords or --tokens is required")
    values: list[Candidate] = []
    if args.pairs:
        for line in _read_lines(args.pairs):
            if ":" not in line:
                raise ValueError("--pairs requires user:password on each line")
            user, password = line.split(":", 1)
            if not user:
                raise ValueError("--pairs contains an empty username")
            values.append(Candidate("pair", user, password))
    users = tuple(dict.fromkeys(_source_values(args.users))) if args.users else ()
    passwords = tuple(dict.fromkeys(_source_values(args.passwords, passwords=True))) if args.users else ()
    tokens = tuple(dict.fromkeys(_read_lines(args.tokens))) if args.tokens else ()
    return CandidateCatalog(tuple(dict.fromkeys(values)), users, passwords, tokens)


def _modules(raw: str) -> tuple[str, ...]:
    if raw.strip().lower() == "all":
        return AUDIT_MODULE_NAMES
    names = tuple(dict.fromkeys(item.strip().lower() for item in raw.split(",") if item.strip()))
    if not names or any(name not in AUDIT_MODULE_NAMES for name in names):
        raise ValueError(f"--modules must be all or a comma-separated subset of: {', '.join(AUDIT_MODULE_NAMES)}")
    return names


def _config(path: str | None, modules: tuple[str, ...]) -> dict[str, dict[str, Any]]:
    if not path:
        return {}
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict) or any(name not in modules for name in value):
        raise ValueError("--module-config must map selected module names to settings")
    for name, settings in value.items():
        if not isinstance(settings, dict):
            raise ValueError(f"--module-config {name} must be an object")
        invalid = set(settings) - (_COMMON_CONFIG | _MODULE_CONFIG.get(name, frozenset()))
        if invalid:
            raise ValueError(f"--module-config {name} rejects: {', '.join(sorted(invalid))}")
        for key, item in settings.items():
            if key in {"tls", "secure", "plaintext"}:
                if not isinstance(item, bool):
                    raise ValueError(f"--module-config {name}.{key} must be a boolean")
            elif not isinstance(item, str) or not item:
                raise ValueError(f"--module-config {name}.{key} must be a nonempty string")
    return value


def _input_fingerprint(args: Any, modules: tuple[str, ...], config: dict[str, Any]) -> str:
    files: dict[str, str] = {}
    literals: dict[str, str] = {}
    for name in ("targets", "pairs", "users", "passwords", "tokens", "module_config"):
        value = getattr(args, name, None)
        if value:
            if name in {"users", "passwords"}:
                path = _source_file(str(value))
                if path is None:
                    literals[name] = hashlib.sha256(str(value).encode()).hexdigest()
                    continue
            else:
                path = Path(str(value))
            if path.is_file():
                files[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    payload = {
        "targets": args.targets,
        "modules": modules,
        "files": files,
        "literals": literals,
        "config": config,
        "timeout": args.timeout,
        "retries": args.retries,
        "workers": getattr(args, "workers", None),
        "output_format": getattr(args, "output_format", None),
        "origin_rate": args.origin_rate,
        "account_interval": args.account_interval,
        "proxy": args.proxy,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def _private_file(path: str) -> None:
    parent = Path(path).expanduser().parent
    parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    os.close(fd)
    os.chmod(path, 0o600)


class AttemptJournal:
    def __init__(self, path: str, fingerprint: str, resume: bool) -> None:
        existed = Path(path).exists()
        if resume and not existed:
            raise ValueError("--resume requires an existing --checkpoint")
        if existed and not resume:
            raise ValueError("checkpoint already exists; use --resume or another path")
        _private_file(path)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA temp_store=FILE")
        self.db.execute("CREATE TEMP TABLE confirmed_targets (identity BLOB PRIMARY KEY) WITHOUT ROWID")
        self.db.execute(
            "CREATE TEMP TABLE replayed_targets (module TEXT, host TEXT, port INTEGER, "
            "PRIMARY KEY (module, host, port))"
        )
        self.lock = threading.RLock()
        self.closed = False
        self.on_result: Any = None
        self.db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS finished_jobs (id TEXT PRIMARY KEY)")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS results (id TEXT PRIMARY KEY, module TEXT NOT NULL, host TEXT NOT NULL, "
            "port INTEGER NOT NULL, candidate INTEGER, status TEXT NOT NULL, evidence TEXT NOT NULL, "
            "detail TEXT NOT NULL DEFAULT '')"
        )
        if not any(row[1] == "detail" for row in self.db.execute("PRAGMA table_info(results)")):
            self.db.execute("ALTER TABLE results ADD COLUMN detail TEXT NOT NULL DEFAULT ''")
        self.db.execute("CREATE INDEX IF NOT EXISTS results_target ON results (module, host, port)")
        self.db.execute("CREATE INDEX IF NOT EXISTS results_endpoint ON results (host, port)")
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS rate_state (origin TEXT NOT NULL, account TEXT NOT NULL, "
            "ready REAL NOT NULL, reason TEXT NOT NULL DEFAULT '', PRIMARY KEY (origin, account))"
        )
        previous = self.db.execute("SELECT value FROM meta WHERE key='fingerprint'").fetchone()
        self.legacy_pacing = (
            bool(previous) and not self.db.execute("SELECT 1 FROM meta WHERE key='pacing_version'").fetchone()
        )
        if previous and previous[0] != fingerprint:
            self.db.close()
            raise ValueError("checkpoint inputs or settings changed; refusing resume")
        if not previous:
            self.db.execute("INSERT INTO meta VALUES ('fingerprint', ?)", (fingerprint,))
            self.db.execute("INSERT INTO meta VALUES ('pacing_version', '1')")
            self.db.commit()
        elif resume:
            self.db.execute(
                "UPDATE results SET status='inconclusive', evidence='request began before interruption; not retried' "
                "WHERE status='started'"
            )
            self.db.commit()

    def get(self, key: str) -> tuple[str, str] | None:
        with self.lock:
            if self.closed:
                return None
            row = self.db.execute("SELECT status, evidence FROM results WHERE id=?", (key,)).fetchone()
            return (row[0], row[1]) if row else None

    def claim_confirmed_target(self, key: object) -> bool:
        # Command-local only: reopening a checkpoint must still be able to
        # finish candidates interrupted in an earlier run.
        with self.lock:
            if self.closed:
                return False
            return (
                self.db.execute(
                    "INSERT OR IGNORE INTO confirmed_targets VALUES (?)", (pickle.dumps(key, protocol=5),)
                ).rowcount
                == 1
            )

    def job_finished(self, key: str) -> bool:
        with self.lock:
            if self.closed:
                return False
            return self.db.execute("SELECT 1 FROM finished_jobs WHERE id=?", (key,)).fetchone() is not None

    def finish_job(self, key: str) -> None:
        with self.lock:
            if self.closed:
                return
            self.db.execute("INSERT OR IGNORE INTO finished_jobs (id) VALUES (?)", (key,))
            self.db.commit()

    def put(
        self,
        key: str,
        module: str,
        host: str,
        port: int,
        candidate: int | None,
        status: str,
        evidence: str,
        detail: str = "",
    ) -> None:
        with self.lock:
            if self.closed:
                return
            self.db.execute(
                "INSERT OR REPLACE INTO results (id, module, host, port, candidate, status, evidence, detail) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (key, module, host, port, candidate, status, evidence, detail),
            )
            self.db.commit()
            if self.on_result is not None:
                self.on_result(module, host, port, candidate, status, evidence, detail)

    def _iter_query(self, query: str, parameters: tuple[Any, ...] = ()) -> Iterator[Any]:
        with self.lock:
            cursor = self.db.execute(query, parameters)
        try:
            while True:
                with self.lock:
                    page = cursor.fetchmany(128)
                if not page:
                    return
                yield from page
        finally:
            with self.lock:
                cursor.close()

    def rows(self) -> Iterator[tuple[str, str, int, int | None, str, str, str]]:
        return self._iter_query(
            "SELECT module, host, port, candidate, status, evidence, detail FROM results ORDER BY rowid"
        )

    def last_rowid(self) -> int:
        with self.lock:
            return int(self.db.execute("SELECT COALESCE(MAX(rowid), 0) FROM results").fetchone()[0])

    def target_rows(self, module: str, host: str, port: int, *, max_rowid: int | None = None) -> Iterator[Any]:
        return self._iter_query(
            "SELECT module, host, port, candidate, status, evidence, detail FROM results "
            "WHERE module=? AND host=? AND port=? AND rowid<=? ORDER BY rowid",
            (module, host, port, self.last_rowid() if max_rowid is None else max_rowid),
        )

    def endpoint_rows(self, host: str, port: int) -> Iterator[Any]:
        return self._iter_query(
            "SELECT module, host, port, candidate, status, evidence, detail FROM results "
            "WHERE host=? AND port=? ORDER BY rowid",
            (host, port),
        )

    def complete_rows(self, candidates: int) -> Iterator[Any]:
        """Replay completed targets in first-seen order, without Python grouping."""
        return self._iter_query(
            "WITH targets AS (SELECT module, host, port, MIN(rowid) AS first_seen FROM results "
            "GROUP BY module, host, port HAVING COUNT(DISTINCT candidate)=? "
            "AND MIN(candidate)>=0 AND MAX(candidate)<?) "
            "SELECT r.module, r.host, r.port, r.candidate, r.status, r.evidence, r.detail "
            "FROM targets t JOIN results r USING (module, host, port) ORDER BY t.first_seen, r.rowid",
            (candidates, candidates),
        )

    def target_complete(
        self, module: str, host: str, port: int, candidates: int, *, max_rowid: int | None = None
    ) -> bool:
        with self.lock:
            row = self.db.execute(
                "SELECT COUNT(DISTINCT candidate), MIN(candidate), MAX(candidate) FROM results "
                "WHERE module=? AND host=? AND port=? AND rowid<=?",
                (module, host, port, self.last_rowid() if max_rowid is None else max_rowid),
            ).fetchone()
        return row[0] == candidates and row[1] is not None and row[1] >= 0 and row[2] < candidates

    def claim_target_replay(self, module: str, host: str, port: int) -> bool:
        with self.lock:
            return (
                self.db.execute(
                    "INSERT OR IGNORE INTO replayed_targets VALUES (?, ?, ?)", (module, host, port)
                ).rowcount
                == 1
            )

    def save_dispatch(self, origin: str, account: str, origin_ready: float, account_ready: float) -> None:
        with self.lock:
            self.db.executemany(
                "INSERT OR REPLACE INTO rate_state VALUES (?, ?, ?, '')",
                ((origin, "", origin_ready), (origin, account, account_ready)),
            )
            self.db.commit()

    def save_stop(self, origin: str, reason: str) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO rate_state VALUES (?, '', 0, ?)", (origin, reason))
            self.db.commit()

    def close(self) -> None:
        with self.lock:
            if not self.closed:
                self.closed = True
                self.db.close()


class RateGate:
    def __init__(self, origin_rate: float, account_interval: float, *, journal: AttemptJournal | None = None) -> None:
        if (
            not math.isfinite(origin_rate)
            or origin_rate <= 0
            or not math.isfinite(account_interval)
            or account_interval < 0
        ):
            raise ValueError("spray pacing must be finite, with positive origin rate and non-negative account interval")
        self.origin_interval = 1 / origin_rate
        self.account_interval = account_interval
        self.next_origin: dict[str, float] = {}
        self.next_account: dict[tuple[str, str], float] = {}
        self.stopped: dict[str, str] = {}
        self.sent_origin: dict[str, float] = {}
        self.sent_account: dict[tuple[str, str], float] = {}
        self.lock = threading.Lock()
        self.cancelled = threading.Event()
        self.journal = journal
        if journal is not None:
            wall, monotonic = time.time(), time.monotonic()
            for origin, account, ready, reason in journal._iter_query(
                "SELECT origin, account, ready, reason FROM rate_state"
            ):
                deadline = monotonic + max(0.0, ready - wall)
                if account:
                    self.sent_account[(origin, account)] = deadline
                    self.next_account[(origin, account)] = deadline
                else:
                    self.sent_origin[origin] = deadline
                    self.next_origin[origin] = deadline
                    if reason:
                        self.stopped[origin] = reason

    def restore_legacy(self, origin: str, rows: Iterable[Any], candidates: Sequence[Candidate]) -> None:
        if self.journal is None or not self.journal.legacy_pacing:
            return
        with self.lock:
            if origin in self.stopped:
                return
            now, wall = time.monotonic(), time.time()
            for _module, _host, _port, index, status, evidence, _detail in rows:
                if index is None or not 0 <= index < len(candidates) or status == "unsupported":
                    continue
                if status == "rate_limited":
                    self.journal.save_stop(origin, evidence)
                    self.stopped[origin] = evidence
                    return
                account = candidates[index].account
                if (origin, account) in self.sent_account:
                    continue
                origin_ready = max(self.sent_origin.get(origin, now), now + self.origin_interval)
                self.journal.save_dispatch(origin, account, wall + origin_ready - now, wall + self.account_interval)
                self.sent_origin[origin] = origin_ready
                self.next_origin[origin] = max(self.next_origin.get(origin, now), origin_ready)
                self.sent_account[(origin, account)] = self.next_account[(origin, account)] = (
                    now + self.account_interval
                )

    def reserve(self, origin: str, account: str) -> tuple[bool, str | float]:
        with self.lock:
            if self.cancelled.is_set():
                return False, "interrupted"
            if origin in self.stopped:
                return False, self.stopped[origin]
            now = time.monotonic()
            start = max(now, self.next_origin.get(origin, now), self.next_account.get((origin, account), now))
            self.next_origin[origin] = start + self.origin_interval
            self.next_account[(origin, account)] = start + self.account_interval
            return True, max(0.0, start - now)

    def claim(self, origin: str, account: str) -> float:
        """Recheck actual dispatch, so late resumptions cannot bunch attempts."""
        with self.lock:
            if origin in self.stopped or self.cancelled.is_set():
                return 0.0
            now = time.monotonic()
            ready = max(now, self.sent_origin.get(origin, now), self.sent_account.get((origin, account), now))
            if ready > now:
                return ready - now
            if self.journal is not None:
                wall = time.time()
                self.journal.save_dispatch(origin, account, wall + self.origin_interval, wall + self.account_interval)
            self.sent_origin[origin] = now + self.origin_interval
            self.sent_account[(origin, account)] = now + self.account_interval
            return 0.0

    def stop(self, origin: str, reason: str) -> None:
        with self.lock:
            if self.journal is not None:
                self.journal.save_stop(origin, reason)
            self.stopped[origin] = reason

    def cancel(self) -> None:
        self.cancelled.set()

    def paused(self, delay: float) -> bool:
        return not self.cancelled.wait(delay)


def _clean(value: Any) -> str:
    return "".join(character if character.isprintable() else f"\\u{ord(character):04x}" for character in str(value))


def classify(record: AuditRecord, credential: AuditCredentialRun, runner: AuditCommandRunner) -> tuple[str, str]:
    payload = record.to_dict()
    status = str(record.status or "").lower()
    detail = " ".join(
        str(payload.get(name) or "")
        for name in (
            "error",
            "auth_error",
            "login_error",
            "auth_error_detail",
            "credential_verification_reason",
            "reason",
        )
    ).lower()
    if (
        status in {"rate_limited", "account_locked", "locked_out", "captcha"}
        or any(
            str(payload.get(name) or "") == "429"
            for name in ("http_status", "auth_http_status", "auth_probe_http_status", "auth_probe_status")
        )
        or any(marker in detail for marker in _LOCK_MARKERS)
    ):
        return "rate_limited", "server rate limit, CAPTCHA, or account lockout"
    # A module-specific credential gate is the authoritative positive proof.
    accepted, why = runner._credential_gate(credential, record)
    ui_product = str(payload.get("ui_product") or "") if payload.get("surface") == "ui" else ""
    if ui_product:
        why = f"{web_panels.UI_PRODUCTS.get(ui_product, ui_product)} UI: {why}"
    credential_state = str(payload.get("credential_state") or "").lower()
    if credential_state in {"unknown", "unverified", "verification_unavailable", "inconclusive"}:
        return "inconclusive", _clean(why or credential_state)
    negative_proofs = (
        "provided_credentials_ok",
        "credential_verified",
        "auth_valid",
        "token_valid",
        "credentials_valid",
        "login_success",
    )
    if any(record.extra.get(field) is False for field in negative_proofs) or credential_state == "invalid":
        return "invalid", "credential rejected by product verifier"
    if status == "invalid_credentials":
        return "invalid", "credential rejected by product verifier"
    if status in {"access_denied", "forbidden"} and (
        payload.get("identity_verified") is True or record.extra.get("auth_valid") is True
    ):
        return "access_denied", "identity verified; resource denied"
    if accepted and (
        any(
            record.extra.get(field) is True
            for field in (
                "provided_credentials_ok",
                "credential_verified",
                "auth_valid",
                "token_valid",
                "credentials_valid",
                "login_success",
            )
        )
        or status in _PRODUCT_AUTH_SUCCESS_STATUSES
    ):
        return "valid", why
    if status == "auth_required" and why == "status=auth_required":
        return "inconclusive", "credential not verified; authentication still required"
    return "inconclusive", _clean(why or status or "verification unavailable")


def _supported(module: str, candidate: Candidate, detection: AuditRecord) -> bool:
    if detection.extra.get("surface") == "ui" and candidate.kind != "pair" and module != "portainer":
        return False
    if candidate.kind == "pair":
        if detection.extra.get("surface") == "ui" and (
            detection.extra.get("credential_verification_status") != "available"
        ):
            return False
        if module == "kubeapi":
            return detection.extra.get("credential_verification_status") == "available"
        return module in _PAIR_MODULES
    return module in _TOKEN_MODULES


def _attempt_id(module: str, target: Any, port: int, candidate: int | None, *, surface: str | None = None) -> str:
    # A CIDR or IPv4 range keeps its source expression in ``raw`` for every
    # expanded host. Keying by that expression silently skips all but the
    # first address. Keep the old key shape for individual targets so their
    # existing checkpoints still resume.
    identity = str(target.raw or target.host)
    if "/" in identity:
        try:
            ipaddress.ip_network(identity, strict=False)
        except ValueError:
            pass
        else:
            identity = str(target.host)
    elif re.fullmatch(r"[0-9.\s]+-[0-9.\s]+", identity):
        identity = str(target.host)
    value = f"{module}\0{identity}\0{port}\0{candidate}"
    if surface is not None:
        value += f"\0{surface}"
    return hashlib.sha256(value.encode()).hexdigest()


def _effective_origin(record: AuditRecord, target: Any, host: str, port: int) -> str:
    for key in ("api_endpoint", "base_url", "resolved_origin"):
        value = record.extra.get(key)
        if isinstance(value, str) and value.startswith(("http://", "https://")):
            parsed = urlsplit(value)
            if parsed.hostname:
                return f"{parsed.scheme}://{parsed.netloc}"
    return f"{target.scheme or 'tcp'}://{host}:{port}"


def _module_runtime_args(module: str, args: Any, config: dict[str, Any]) -> Any:
    ns = build_parser().parse_args([module, "-t", args.targets])
    ns.timeout = args.timeout
    ns.retries = args.retries
    ns.workers = args.workers
    ns.proxy = args.proxy
    ns.debug = args.debug
    ns.no_color = args.no_color
    ns.enum_cve = False
    ns._spray_capabilities = module in {"grafana", "postgres", "redis"}
    # KubeAPI advertises Basic only when its detect hook is asked to inspect
    # the WWW-Authenticate challenge. No default credentials are attempted.
    ns.defcreds = module == "kubeapi"
    ns.output = None
    ns.output_format = "txt"
    ns._proxy_config = getattr(args, "_proxy_config", None)
    for key, value in config.items():
        if module == "kafka" and key == "sasl_mechanism":
            if value.upper() != "PLAIN":
                raise ValueError("--module-config kafka.sasl_mechanism supports PLAIN only")
            continue
        if module == "kafka" and key == "security_protocol":
            if value not in {"SASL_SSL", "SASL_PLAINTEXT"}:
                raise ValueError("--module-config kafka.security_protocol supports SASL_SSL or SASL_PLAINTEXT")
            continue
        if not hasattr(ns, key):
            raise ValueError(f"--module-config {module}.{key} is not supported by this module")
        if module == "keycloak" and key == "realm":
            if not isinstance(value, str) or not value:
                raise ValueError("--module-config keycloak.realm must be a nonempty string")
            value = [value]
        setattr(ns, key, value)
    if module == "kafka" and "security_protocol" in config:
        use_tls = config["security_protocol"] == "SASL_SSL"
        if "tls" in config and config["tls"] != use_tls:
            raise ValueError("--module-config kafka.tls conflicts with security_protocol")
        if "plaintext" in config and config["plaintext"] == use_tls:
            raise ValueError("--module-config kafka.plaintext conflicts with security_protocol")
        ns.tls = use_tls
        ns.plaintext = not use_tls
    ns._runtime_network = RuntimeNetworkConfig.from_args(ns, proxy=ns._proxy_config)
    return ns


def _job_targets(module: str, ns: Any) -> Iterator[tuple[str, int, Any]]:
    plan = getattr(ns, "_spray_target_plan", None)
    if plan is None:
        stage = importlib.import_module(f"redposture_core.modules.{module.replace('-', '_')}.stage")
        plan = getattr(stage, f"build_{module.replace('-', '_')}_plan")(ns)
    for _, host, port, target in plan.iter_target_specs():
        if target is not None:
            yield host, port, target


def _spray_jobs(modules: tuple[str, ...], module_args: dict[str, Any]) -> Iterator[tuple[str, Any, str, int, Any]]:
    """Give every selected detector an early turn without materializing targets."""

    def module_jobs(module: str) -> Iterator[tuple[str, Any, str, int, Any]]:
        ns = module_args[module]
        for host, port, target in _job_targets(module, ns):
            yield module, ns, host, port, target

    sources = (module_jobs(module) for module in modules)
    for round_items in zip_longest(*sources):
        for item in round_items:
            if item is not None:
                yield item


def _readonly_keeper_detection(ctx: AuditHookContext, args: Any) -> AuditRecord:
    from .modules.keeper.stage import _build_keeper_lifecycle_options
    from .modules.zookeeper import engine

    options = _build_keeper_lifecycle_options(args)
    payload = engine.enforce_expected_implementation(
        engine.detect_zookeeper_implementation(ctx, options), expected_is_keeper=True
    )
    payload.update(module="keeper", service="keeper")
    return AuditRecord.from_mapping(payload, module="keeper", service="keeper")


def _oracle_spray_preflight(host: str, port: int, args: Any) -> bool:
    """Keep the original synchronous hook and monkeypatch boundary intact."""
    from .detection_io import run_sync

    return run_sync(_oracle_spray_preflight_steps(host, port, args))


def _oracle_spray_preflight_steps(host: str, port: int, args: Any) -> Any:
    """Avoid the Oracle driver on unrelated ports; its connect can outlive --timeout."""
    from .clients.oracle import tns_listener_command, tns_service_fingerprint
    from .detection_io import DetectCall
    from .modules.oracle.actions import _protocols, _status_confirms_oracle, _target_candidates

    protocols = _protocols(str(getattr(args, "protocol", "auto")), port)
    candidates = _target_candidates(
        getattr(args, "service", None),
        getattr(args, "sid", None),
        getattr(args, "service_list", None),
        getattr(args, "sid_list", None),
    )
    timeout = min(max(float(getattr(args, "timeout", 1.0)), 0.1), 1.0)
    insecure = not bool(getattr(args, "secure", False))
    for protocol in protocols:
        status = yield DetectCall(
            tns_listener_command,
            (host, port, "status"),
            {"timeout": timeout, "protocol": protocol, "insecure": insecure},
        )
        if _status_confirms_oracle(status):
            return True
        if candidates:
            candidate = candidates[0]
            if (
                yield DetectCall(
                    tns_service_fingerprint,
                    (host, port),
                    {
                        "service": candidate.get("service"),
                        "sid": candidate.get("sid"),
                        "timeout": timeout,
                        "protocol": protocol,
                        "insecure": insecure,
                    },
                )
            ):
                return True
    return False


_ORACLE_SPRAY_PREFLIGHT_IMPL = _oracle_spray_preflight
_ORACLE_SPRAY_PREFLIGHT_STEPS = _oracle_spray_preflight_steps


def _credential_detail(spec: ModuleAuditSpec, record: AuditRecord, candidate: Candidate) -> str:
    """Reuse only the matching credential suffix from the module's normal TXT row."""
    try:
        if spec.render_module is not None:
            lines = render_record_with_module(spec.render_module, record, "txt")
        elif spec.render is not None:
            lines = list(spec.render(record))
        else:
            return ""
    except Exception:
        return ""
    for line in lines:
        body = str(line).split("\t", 3)[-1].strip()
        if not body.startswith("[+] "):
            continue
        credential = body[4:]
        if not credential.startswith(candidate.display):
            continue
        suffix = credential[len(candidate.display) :]
        if not suffix.startswith(" ("):
            continue
        detail = suffix.strip()
        for secret in (candidate.password, candidate.token):
            if secret:
                detail = detail.replace(secret, "<redacted>")
        return _clean(detail[:512])
    return ""


def _record_version(record: AuditRecord) -> str | None:
    fields = record.extra
    if fields.get("surface") == "ui" and isinstance(fields.get("ui"), dict):
        value = fields["ui"].get("version")
        if isinstance(value, str) and value.strip().lower() not in {"", "-", "unknown", "none"}:
            return _clean(value.strip()[:80])
    for key in ("version", "server_version", "redis_version", "valkey_version"):
        value = fields.get(key)
        if isinstance(value, str) and value.strip().lower() not in {"", "-", "unknown", "none"}:
            return _clean(value.strip()[:80])
    for key, version_keys in (
        ("harbor_info", ("harbor_version", "version")),
        ("nexus_info", ("version", "release")),
        ("gitlab_info", ("version", "release")),
    ):
        info = fields.get(key)
        if isinstance(info, dict):
            for version_key in version_keys:
                value = info.get(version_key)
                if isinstance(value, str) and value.strip().lower() not in {"", "-", "unknown", "none"}:
                    return _clean(value.strip()[:80])
    return None


def _spray_credential_detail(module: str, record: AuditRecord, detail: str) -> str:
    error = str(record.extra.get("error") or "").lower()
    if module == "grafana" and "(datasources:unknown)" in detail and "authentication required" in error:
        return detail.replace("(datasources:unknown)", "(datasources:Access Denied)")
    if (
        module == "redis"
        and "(keys:unknown)" in detail
        and any(marker in error for marker in ("noperm", "noauth", "permission denied"))
    ):
        return detail.replace("(keys:unknown)", "(keys:Access Denied)")
    return detail


def _run_target(
    module: str,
    base_ns: Any,
    host: str,
    port: int,
    target: Any,
    candidates: Sequence[Candidate],
    journal: AttemptJournal,
    gate: RateGate,
    logger: Any,
    *,
    _surface_id: str | None = None,
) -> Any:
    steps = _run_target_steps(
        module, base_ns, host, port, target, candidates, journal, gate, logger, _surface_id=_surface_id
    )
    if _COOPERATIVE_SPRAY.get():
        return steps
    try:
        while True:
            try:
                delay = next(steps)
            except StopIteration as done:
                return bool(done.value)
            if not gate.paused(delay):
                return False
    finally:
        steps.close()


def _run_target_steps(
    module: str,
    base_ns: Any,
    host: str,
    port: int,
    target: Any,
    candidates: Sequence[Candidate],
    journal: AttemptJournal,
    gate: RateGate,
    logger: Any,
    *,
    _surface_id: str | None = None,
) -> Generator[float, None, bool]:
    prepared = _PREFETCHED_SPRAY.get()
    _PREFETCHED_SPRAY.set(None)
    if (
        prepared is not None
        and isinstance(prepared[4], DetectFallback)
        and not prepared[4].matches(module, host, port, target)
    ):
        prepared[2]._close_all_lifecycle_states()
        prepared = None
    if prepared is None:
        ns = copy.copy(base_ns)
        if module == "oracle" and not _oracle_spray_preflight(host, port, ns):
            return True
        stage = importlib.import_module(f"redposture_core.modules.{module.replace('-', '_')}.stage")
        spec = getattr(stage, f"build_{module.replace('-', '_')}_spec")(ns)
        runner = AuditCommandRunner(args=ns, spec=spec, logger=logger, emit_line=lambda _line: None)
        anonymous = AuditCredentialRun(source="anonymous")
        context = AuditHookContext(
            ns,
            logger,
            host,
            port,
            anonymous,
            target=target,
            run_deep_checks=False,
            phase="detect",
            reuse_http=True,
            session_budget=runner._http_handoff_budget,
        )
        state = None
    else:
        ns, spec, runner, context, native = prepared
        state = None if isinstance(native, DetectFallback) else native.lifecycle_state
    failure_seed = native if prepared is not None and isinstance(native, DetectFallback) else None
    detection: AuditRecord | None = None
    try:
        if (prepared is None or failure_seed is not None) and spec.lifecycle_state_factory is not None:
            state = spec.lifecycle_state_factory(context)
            context = replace(context, lifecycle_state=state)
            runner._register_lifecycle_state(state)
        try:
            if failure_seed is not None:
                # Compatibility fallback retains spray's one original sync
                # detect; carrying proof must not add audit safety retries.
                with detect_failure_scope(module) as failures:
                    detection = (
                        _readonly_keeper_detection(context, ns) if module == "keeper" else runner._detect(context)
                    )
                if failures is not None:
                    detection = failures.attach(detection)
                detection = failure_seed.attach(detection, target=target)
            else:
                detection = (
                    native.record
                    if prepared is not None
                    else (_readonly_keeper_detection(context, ns) if module == "keeper" else runner._detect(context))
                )
        except Exception as exc:
            if getattr(ns, "debug", False):
                print(f"[d] spray detection {module} {host}:{port}: {type(exc).__name__}", file=sys.stderr)
            return False
        if not runner._is_detected(detection):
            # A transport failure does not prove that this target is a
            # different product. Leave its job open so --resume can retry the
            # detector when the network or service recovers.
            return not (
                is_pre_detect_operational_failure(detection)
                or str(detection.status or "").lower() == "connection_failed"
            )
        output_surface = _surface_id or ("ui" if module == "portainer" else None)
        if not journal.claim_confirmed_target((module, confirmed_target_key(detection, target, state))):
            return True
        detection_key = _attempt_id(module, target, port, None, surface=_surface_id)
        prior_detection = journal.get(detection_key)
        detection_version = _record_version(detection)
        if prior_detection is None or prior_detection[0] != "confirmed":
            version = detection_version or "unknown"
            auth_required = detection.auth_required
            evidence = f"auth required:{auth_required if auth_required is not None else 'unknown'}; version:{version}"
            ui_product = detection.extra.get("ui_product")
            if isinstance(ui_product, str) and ui_product:
                evidence += f"; ui product:{ui_product}"
            if output_surface is not None:
                evidence += f"; surface:{output_surface}"
            journal.put(detection_key, module, host, port, None, "confirmed", _clean(evidence))
        origin = _effective_origin(detection, target, host, port)
        gate.restore_legacy(origin, journal.endpoint_rows(host, port), candidates)
        for index, candidate in enumerate(candidates):
            key = _attempt_id(module, target, port, index, surface=_surface_id)
            if journal.get(key) is not None:
                continue
            if not _supported(module, candidate, detection):
                reason = "no trustworthy verifier for this credential type"
                if output_surface is not None:
                    reason += f"; surface:{output_surface}"
                journal.put(key, module, host, port, index, "unsupported", reason)
                continue
            allowed, delay_or_reason = gate.reserve(origin, candidate.account)
            if not allowed:
                reason = str(delay_or_reason)
                if output_surface is not None:
                    reason += f"; surface:{output_surface}"
                journal.put(key, module, host, port, index, "rate_limited", reason)
                continue
            if delay_or_reason:
                yield float(delay_or_reason)
            while not gate.cancelled.is_set() and (dispatch_delay := gate.claim(origin, candidate.account)):
                yield dispatch_delay
            if gate.cancelled.is_set():
                return False
            with gate.lock:
                stopped_reason = gate.stopped.get(origin)
            if stopped_reason:
                reason = stopped_reason + (f"; surface:{output_surface}" if output_surface is not None else "")
                journal.put(key, module, host, port, index, "rate_limited", reason)
                continue
            credential = AuditCredentialRun(candidate.username, candidate.password, candidate.token, "provided")
            ns.username = candidate.username
            ns.password = candidate.password
            for name in ("token", "api_token", "apitoken", "api_key", "pve_api_token", "_keycloak_token"):
                if hasattr(ns, name):
                    setattr(ns, name, candidate.token)
            started_reason = "request begun; no automatic retry"
            if output_surface is not None:
                started_reason += f"; surface:{output_surface}"
            journal.put(key, module, host, port, index, "started", started_reason)
            detail = ""
            try:
                result = runner._auth(replace(context, credential=credential, phase="auth"), detection)
                status, evidence = classify(result, credential, runner)
                if status == "valid":
                    if spec.capabilities is not None:
                        try:
                            result = runner._capabilities(
                                replace(context, credential=credential, phase="capabilities"), result
                            )
                        except Exception:
                            pass  # The verified authentication result remains valid.
                    if module in _SPRAY_READ_ONLY_DATA_MODULES and spec.data is not None:
                        try:
                            result = runner._data(
                                replace(context, credential=credential, phase="data", run_deep_checks=True), result
                            )
                        except Exception:
                            pass  # A capability read must not erase a verified credential.
                    detail = _credential_detail(spec, result, candidate)
                    detail = _spray_credential_detail(module, result, detail)
                    auth_version = _record_version(result)
                    if auth_version and not detection_version and "(version:" not in detail:
                        detail = f"(version:{auth_version}) {detail}".strip()
            except Exception as exc:  # an individual verifier must not abort other products
                status, evidence = "inconclusive", f"verifier error: {type(exc).__name__}"
            safe_evidence = _clean(evidence)
            for secret in (candidate.password, candidate.token):
                if secret:
                    safe_evidence = safe_evidence.replace(secret, "<redacted>")
            if output_surface is not None:
                safe_evidence += f"; surface:{output_surface}"
            if status == "rate_limited":
                gate.stop(origin, safe_evidence)
            journal.put(key, module, host, port, index, status, safe_evidence, detail)
    finally:
        if prepared is not None:
            runner._close_all_lifecycle_states()
        elif state is not None:
            runner._close_all_lifecycle_states()
    if (
        detection is not None
        and runner._is_detected(detection)
        and _surface_id is None
        and module in web_panels.MODULE_PRODUCTS
        and module != "portainer"
        and (getattr(target, "scheme", None) in {"http", "https"} or getattr(target, "explicit_port", None) is not None)
        and not gate.cancelled.is_set()
    ):
        other_surface = "backend" if detection.extra.get("surface") == "ui" else "ui"
        return (
            yield from _run_target_steps(
                module,
                base_ns,
                host,
                port,
                replace(target, surface_hint=other_surface),
                candidates,
                journal,
                gate,
                logger,
                _surface_id=other_surface,
            )
        )
    return True


def _render_rows(
    rows: Iterable[tuple[str, str, int, int | None, str, str] | tuple[str, str, int, int | None, str, str, str]],
    candidates: Sequence[Candidate],
    fmt: str,
    *,
    debug: bool = False,
) -> list[str]:
    lines: list[str] = []
    markers = {
        "valid": "[+]",
        "invalid": "[-]",
        "access_denied": "[-]",
        "rate_limited": "[!]",
        "inconclusive": "[-]",
        "unsupported": "[*]",
    }
    for row in rows:
        module, host, port, index, status, evidence = row[:6]
        detail = _clean(row[6]) if len(row) == 7 else ""
        surface = next((part.partition(":")[2] for part in evidence.split("; ") if part.startswith("surface:")), None)
        if status == "started":
            status, evidence = "inconclusive", "request began before interruption; not retried"
            if surface:
                evidence += f"; surface:{surface}"
        elif status == "inconclusive" and evidence == "status=auth_required":
            evidence = "credential not verified; authentication still required"
        if index is None:
            if status == "confirmed":
                fields = dict(part.split(":", 1) for part in evidence.split("; ") if ":" in part)
                ui_product = fields.get("ui product", "")
                name = web_panels.UI_PRODUCTS.get(ui_product) if ui_product else None
                name = name or _DISPLAY_NAMES.get(module, module.title())
                text = f"[*] {name} (auth required:{fields.get('auth required', 'unknown')}) (version:{fields.get('version', 'unknown')})"
            else:
                text = f"[!] {module} detection {status} (evidence:{_clean(evidence)})"
            payload = {"module": module, "host": host, "port": port, "status": status, "evidence": evidence}
            if surface:
                payload["surface"] = surface
        else:
            candidate = candidates[index]
            payload = {
                "module": module,
                "host": host,
                "port": port,
                "status": status,
                "evidence": evidence,
                "credential_type": candidate.kind,
                "username": candidate.username,
                "password": candidate.password,
                "token": candidate.token,
            }
            if surface:
                payload["surface"] = surface
            if status == "valid" and detail:
                payload["credential_detail"] = detail
            suffix = f" {detail}" if status == "valid" and detail else ""
            if surface and f"({'UI' if surface == 'ui' else 'backend'})" not in suffix:
                suffix += f" ({'UI' if surface == 'ui' else 'backend'})"
            diagnostic = f" (evidence:{_clean(evidence)})" if debug else ""
            text = f"{markers.get(status, '[!]')} {_clean(candidate.display)}{suffix}{diagnostic}"
        lines.append(
            json.dumps(payload, ensure_ascii=False) if fmt == "json" else f"{module.upper()}\t{host}\t{port}\t {text}"
        )
    return lines


class SpraySink:
    """Live JSON output and target-grouped TXT output, replayed on resume."""

    def __init__(
        self,
        output: str | None,
        fmt: str,
        candidates: Sequence[Candidate],
        console: Console,
        *,
        debug: bool = False,
        group_targets: bool = False,
        observer: RuntimeDiagnostics | None = None,
    ) -> None:
        self._runtime_stats = observer
        self.output = output
        self.fmt = fmt
        self.candidates = candidates
        self.console = console
        self.debug = debug
        self.group_targets = group_targets
        self._replay_journal: AttemptJournal | None = None
        self._replay_rowid = 0
        self.lock = threading.Lock()
        self._target_buffer: ContextVar[Any] = ContextVar("spray_target_buffer", default=None)
        self._deferred_rows: dict[tuple[str, str, int], list[tuple[str, str, int, int | None, str, str, str]]] = {}
        self.closed = False
        self.handle: Any = None
        if output:
            _private_file(output)
            self.handle = open(output, "w", encoding="utf-8")

    def defer_replay_rows(
        self,
        key: tuple[str, str, int],
        rows: list[tuple[str, str, int, int | None, str, str, str]],
    ) -> None:
        self._deferred_rows[key] = rows

    @property
    def replay_journal(self) -> AttemptJournal | None:
        return self._replay_journal

    @replay_journal.setter
    def replay_journal(self, journal: AttemptJournal | None) -> None:
        self._replay_journal = journal
        self._replay_rowid = journal.last_rowid() if journal is not None else 0

    def begin_target(self, module: str = "", host: str = "", port: int = 0) -> None:
        if self.fmt == "txt" and self.group_targets:
            # Large password lists spill to a private temporary file instead
            # of retaining every pending row for every concurrent target.
            self._target_buffer.set(tempfile.SpooledTemporaryFile(max_size=256 * 1024, mode="w+t", encoding="utf-8"))
            if (
                self.replay_journal is not None
                and not self.replay_journal.target_complete(
                    module, host, port, len(self.candidates), max_rowid=self._replay_rowid
                )
                and self.replay_journal.claim_target_replay(module, host, port)
            ):
                for row in self.replay_journal.target_rows(module, host, port, max_rowid=self._replay_rowid):
                    self._buffer_row(self._target_buffer.get(), row)
            for row in self._deferred_rows.pop((module, host, port), ()):
                self._buffer_row(self._target_buffer.get(), row)

    @staticmethod
    def _buffer_row(stream: Any, row: tuple[str, str, int, int | None, str, str, str]) -> None:
        stream.write(json.dumps(row, ensure_ascii=False) + "\n")

    def end_target(self) -> None:
        stream = self._target_buffer.get()
        if stream is None:
            return
        self._target_buffer.set(None)
        try:
            stream.seek(0)
            with self.lock:
                for line in stream:
                    self._emit_locked(*json.loads(line))
        finally:
            stream.close()

    def emit(
        self, module: str, host: str, port: int, index: int | None, status: str, evidence: str, detail: str = ""
    ) -> None:
        if status == "started":
            return
        if index is None and status != "confirmed" and self.fmt == "txt":
            return
        stream = self._target_buffer.get()
        if stream is not None:
            self._buffer_row(stream, (module, host, port, index, status, evidence, detail))
            return
        with self.lock:
            self._emit_locked(module, host, port, index, status, evidence, detail)

    @observe_phase("write")
    def _emit_locked(
        self, module: str, host: str, port: int, index: int | None, status: str, evidence: str, detail: str
    ) -> None:
        if self.closed:
            return
        line = _render_rows(
            [(module, host, port, index, status, evidence, detail)], self.candidates, self.fmt, debug=self.debug
        )[0]
        if self.handle is not None:
            self.handle.write(line + "\n")
            self.handle.flush()
        if self.fmt == "json":
            self.console.plain(line)
            return
        aligned = format_report_line_for_console(line)
        spans: list[tuple[int, int, str]] = []
        if index is not None:
            display = _clean(self.candidates[index].display)
            if status == "valid":
                spans.append((0, len(display), "true_red"))
            if status == "valid" and detail:
                for match in re.finditer(r"\([^()]*\)", detail):
                    value = match.group()[1:-1].partition(":")[2].strip().lower()
                    if value in {"access denied", "denied", "false", "0"}:
                        color = "bright_green"
                    elif value == "true" or re.fullmatch(r"[1-9]\d*", value):
                        color = "true_red"
                    else:
                        color = "orange"
                    offset = len(display) + 1
                    spans.append((offset + match.start(), offset + match.end(), color))
        elif status == "confirmed":
            payload = aligned.split(" [*] ", 1)[-1]
            spans.extend(
                collect_boolean_spans(
                    payload,
                    (BooleanColorRule("auth required", true_color="bright_green", false_color="true_red"),),
                )
            )
            unknown = "(version:unknown)"
            at = payload.find(unknown)
            if at >= 0:
                spans.append((at, at + len(unknown), "orange"))
        render_spray_line(self.console, aligned, tag=module.upper(), spans=spans)

    def close(self) -> None:
        with self.lock:
            self.closed = True
            if self.handle is not None:
                self.handle.close()
                self.handle = None


def _group_txt_replay_rows(
    rows: list[tuple[str, str, int, int | None, str, str, str]],
) -> list[tuple[str, str, int, int | None, str, str, str]]:
    """Keep each target's journal rows together without reordering its attempts."""
    order: dict[tuple[str, str, int], int] = {}
    for row in rows:
        order.setdefault((row[0], row[1], row[2]), len(order))
    return sorted(rows, key=lambda row: order[(row[0], row[1], row[2])])


def run_spray_stage(args: Any, logger: Any) -> int:
    try:
        if any(
            not math.isfinite(value) or value <= 0 for value in (args.timeout, args.origin_rate, args.account_interval)
        ):
            raise ValueError("--timeout, --origin-rate and --account-interval must be finite and positive")
        if args.workers < 1 or args.retries < 0:
            raise ValueError("--workers must be positive and --retries non-negative")
        modules = _modules(args.modules)
        if "clickhouse" in modules:
            from .modules.clickhouse import actions as clickhouse_actions

            clickhouse_actions._configure_clickhouse_loggers()
        candidates = load_candidates(args)
        config = _config(args.module_config, modules)
        target_plan = stream_scan_target_specs(
            args.targets,
            policy=TargetParsePolicy(url_mode="preserve", path_policy="preserve"),
        )
        module_args = {module: _module_runtime_args(module, args, config.get(module, {})) for module in modules}
        planned_work = 0
        for ns in module_args.values():
            ns._preparsed_target_plan = target_plan
        for module, ns in module_args.items():
            stage = importlib.import_module(f"redposture_core.modules.{module.replace('-', '_')}.stage")
            build_plan = getattr(stage, f"build_{module.replace('-', '_')}_plan", None)
            if build_plan is not None:
                plan = build_plan(ns)
                ns._spray_target_plan = plan
                surfaces = 2 if module in web_panels.MODULE_PRODUCTS and module != "portainer" else 1
                planned_work += plan.target_count * surfaces * (len(candidates) + 1)
        if not candidates:
            raise ValueError("credential files contain no candidates")
        if args.resume and not args.checkpoint:
            raise ValueError("--resume requires --checkpoint")
        temporary_checkpoint = None
        checkpoint = args.checkpoint or (str(args.output) + ".checkpoint.sqlite3" if args.output else None)
        if checkpoint is None:
            descriptor, checkpoint = tempfile.mkstemp(prefix="redposture-spray-", suffix=".sqlite3")
            os.close(descriptor)
            os.unlink(checkpoint)
            temporary_checkpoint = checkpoint
        if args.output and paths_refer_to_same_file(str(args.output), str(checkpoint)):
            raise ValueError("--output and --checkpoint must be different files")
        protected_inputs = [args.pairs, args.tokens, args.module_config]
        for source in (args.users, args.passwords):
            if source:
                path = _source_file(str(source))
                if path is not None:
                    protected_inputs.append(str(path))
        destinations = [checkpoint, args.output]
        _validate_output_input_paths(destinations, protected_inputs, targets=args.targets)
        journal = AttemptJournal(checkpoint, _input_fingerprint(args, modules, config), args.resume)
        try:
            gate = RateGate(args.origin_rate, args.account_interval, journal=journal)

            console = Console(debug=args.debug, no_color=args.no_color, structured_output=args.output_format == "json")
            diagnostics = SprayDiagnostics(console.debug) if args.debug else None
            if diagnostics is not None:
                for ns in module_args.values():
                    ns._runtime_observer = diagnostics.work
            group_targets = args.output_format == "txt" and len(modules) > 1
            sink = SpraySink(
                args.output,
                args.output_format,
                candidates,
                console,
                debug=bool(args.debug),
                group_targets=group_targets,
                observer=diagnostics.work if diagnostics is not None else None,
            )
            progress = make_command_progress(
                "SPRAY",
                planned_work,
                enabled=args.output_format == "txt" and planned_work > 0,
                render_initial=True,
                unit="check",
            )
            progress_stop = threading.Event()
            progress_thread: threading.Thread | None = None
            if progress.enabled:

                def refresh_progress() -> None:
                    while not progress_stop.wait(1.0):
                        progress.refresh()

                progress_thread = threading.Thread(
                    target=refresh_progress, name="redposture-spray-progress", daemon=True
                )
                progress_thread.start()
            completed_normally = False
            try:
                if group_targets:
                    for row in journal.complete_rows(len(candidates)):
                        sink.emit(*row)
                    sink.replay_journal = journal
                else:
                    for row in journal.rows():
                        sink.emit(*row)
                progress_done: ContextVar[int] = ContextVar("spray_progress_done", default=0)

                def emit_result(
                    module: str,
                    host: str,
                    port: int,
                    index: int | None,
                    status: str,
                    evidence: str,
                    detail: str = "",
                ) -> None:
                    sink.emit(module, host, port, index, status, evidence, detail)
                    if status != "started":
                        progress.advance()
                        progress_done.set(progress_done.get() + 1)

                journal.on_result = emit_result
                # The shared scheduler bounds the queue and uses daemon workers,
                # so Ctrl+C cannot be held up by a blocked socket.
                scheduler: BoundedScheduler[tuple[str, Any, str, int, Any], None] = BoundedScheduler(
                    max_workers=args.workers,
                    max_inflight=args.workers * 2,
                    observer=diagnostics.work if diagnostics is not None else None,
                )

                def work(job: tuple[str, Any, str, int, Any]) -> Generator[float, None, None]:
                    module, ns, host, port, target = job
                    progress_done.set(0)
                    job_key = _attempt_id(module, target, port, -1)
                    surfaces = 2 if module in web_panels.MODULE_PRODUCTS and module != "portainer" else 1
                    budget = surfaces * (len(candidates) + 1)
                    if journal.job_finished(job_key):
                        sink.begin_target(module, host, port)
                        sink.end_target()
                        progress.advance(budget)
                        return
                    sink.begin_target(module, host, port)
                    token = _COOPERATIVE_SPRAY.set(True)
                    try:
                        operation = _run_target(module, ns, host, port, target, candidates, journal, gate, logger)
                        complete = (yield from operation) if isinstance(operation, Generator) else operation
                        if complete:
                            journal.finish_job(job_key)
                    finally:
                        _COOPERATIVE_SPRAY.reset(token)
                        sink.end_target()
                        if not gate.cancelled.is_set():
                            progress.advance(max(0, budget - progress_done.get()))

                from .async_detection import async_detection_allowed, automatic_detect_concurrency
                from .spray_async_detect import PreparedSource

                target_count = sum(
                    getattr(getattr(ns, "_spray_target_plan", None), "target_count", 0) for ns in module_args.values()
                )
                limit = (
                    automatic_detect_concurrency(target_count, deep_workers=args.workers)
                    if target_count >= 32 and async_detection_allowed(args)
                    else 0
                )
                if limit:
                    source = PreparedSource(
                        _spray_jobs(modules, module_args),
                        logger,
                        gate,
                        journal,
                        limit,
                        args.workers,
                        observer=diagnostics.detect if diagnostics is not None else None,
                    )

                    def prepared_work(pair: Any) -> Generator[float, None, None]:
                        job, prepared = pair
                        token = _PREFETCHED_SPRAY.set(prepared)
                        try:
                            yield from work(job)
                        finally:
                            _PREFETCHED_SPRAY.reset(token)
                            source.release(prepared)

                    outcomes = scheduler.iter_paused(source, prepared_work, cancelled=gate.cancelled, poll_source=True)
                else:
                    outcomes = scheduler.iter_paused(_spray_jobs(modules, module_args), work, cancelled=gate.cancelled)
                reporting = (
                    diagnostics.reporting(targets=target_count, detect_limit=limit, workers=args.workers)
                    if diagnostics is not None
                    else nullcontext()
                )
                with reporting:
                    try:
                        for _job, _result in outcomes:
                            pass
                        completed_normally = True
                    except KeyboardInterrupt:
                        gate.cancel()
                        raise
                    finally:
                        close = getattr(outcomes, "close", None)
                        if callable(close):
                            close()
            finally:
                journal.on_result = None
                progress_stop.set()
                if progress_thread is not None:
                    progress_thread.join(timeout=2.0)
                if completed_normally:
                    progress.close()
                else:
                    progress.abort()
                sink.close()
        finally:
            journal.close()
            if temporary_checkpoint:
                Path(temporary_checkpoint).unlink(missing_ok=True)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[error] spray: {exc}", file=sys.stderr)
        return 2
    return 0


__all__ = ["Candidate", "RateGate", "classify", "load_candidates", "run_spray_stage"]
