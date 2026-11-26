"""YARN-only completed discovery ownership across coordinator cancellation."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
import weakref
from collections.abc import Callable, Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
from typing import Any

from ...audit_models import AuditRecord
from ...discovery_occurrences import OccurrenceRegistry
from ...discovery_spool import SpoolingRecords
from ...http_headers import merge_custom_http_headers
from ...scheduler import NestedSchedulerCancelled
from ...storage_discovery import DiscoveryCollector
from .discover_conf import SOURCE, _url

PRIVATE_CONTEXT = "_yarn_completed_discovery_context"
_FAMILIES = frozenset({"yarn.application_collection", SOURCE})
_PUBLIC_PROOF = (
    "host",
    "port",
    "module",
    "service",
    "status",
    "is_yarn",
    "auth_required",
    "anonymous_access",
    "api_endpoint",
    "version",
    "hadoop_version",
)


def _public_proof(payload: Mapping[str, Any]) -> dict[str, Any]:
    return {key: payload.get(key) for key in _PUBLIC_PROOF}


_INVENTORY = frozenset(
    {
        "apps",
        "nodes",
        "metrics",
        "app_specs",
        "app_discovery_partial",
        "apps_access",
        "apps_partial",
        "apps_error",
        "nodes_access",
        "nodes_partial",
        "nodes_error",
        "metrics_access",
        "metrics_partial",
        "metrics_error",
        "inventory_requested",
        "inventory_status",
        "discovery_budget_reason",
    }
)
_METADATA = frozenset(
    {
        "host",
        "port",
        "module",
        "service",
        "is_yarn",
        "status",
        "version",
        "hadoop_version",
        "cluster_state",
        "ha_state",
        "anonymous_apps_access",
        "apps_access",
        "anonymous_access",
        "auth_required",
        "rce_potential",
        "submit_access",
        "allocation_access",
        "api_endpoint",
        "detection_status",
        "detection_signals",
    }
)


class _Journal(SpoolingRecords):
    def __init__(self) -> None:
        super().__init__()
        assert self._db is not None
        self._db.execute(
            "CREATE TABLE emitted(detector TEXT, fingerprint TEXT, written INTEGER NOT NULL, PRIMARY KEY(detector,fingerprint))"
        )

    def append_event(self, event: Mapping[str, Any]) -> int:
        db = self._db
        if db is None:
            raise RuntimeError("completed discovery journal is sealed")
        pending: dict[str, Any] = {}
        transaction = False
        try:
            # The codec stages only this event's reference changes. Never
            # walk/copy all references retained by previous events.
            encoded = self._encode_disk_refs(dict(event), pending)
            payload = json.dumps(encoded, ensure_ascii=False)
            db.execute("BEGIN")
            transaction = True
            db.execute("INSERT INTO records(sort_key,payload) VALUES ('',?)", (payload,))
            identity = event.get("identity")
            if identity is not None:
                db.execute("INSERT OR IGNORE INTO emitted VALUES(?,?,0)", tuple(identity))
            db.execute("COMMIT")
            transaction = False
            self._commit_refs(pending)
        except BaseException:
            if transaction:
                db.execute("ROLLBACK")
            self._abort_refs(pending)
            raise
        self._count += 1
        return self._count

    def acknowledge(self, identity: tuple[str, str], written: bool) -> None:
        if written:
            assert self._db is not None
            self._db.execute("UPDATE emitted SET written=1 WHERE detector=? AND fingerprint=?", identity)

    def was_written(self, identity: tuple[str, str]) -> bool:
        if self._db is not None:
            row = self._db.execute(
                "SELECT written FROM emitted WHERE detector=? AND fingerprint=?", identity
            ).fetchone()
        else:
            with closing(sqlite3.connect(self._path)) as reader:
                row = reader.execute(
                    "SELECT written FROM emitted WHERE detector=? AND fingerprint=?", identity
                ).fetchone()
        return row is not None and row[0] == 1

    def prefix(self, high_water: int) -> Iterator[Mapping[str, Any]]:
        with closing(sqlite3.connect(self._path)) as reader:
            for (payload,) in reader.execute(
                "SELECT payload FROM records WHERE ordinal<=? ORDER BY ordinal", (high_water,)
            ):
                event = self._load_record(payload)
                if not isinstance(event, Mapping):
                    raise ValueError("completed discovery event must be a mapping")
                yield event


@dataclass(frozen=True)
class _Snapshot:
    owner: _Journal
    high_water: int
    sources: tuple[dict[str, Any], ...]
    reasons: tuple[str, ...]
    bytes_read: int
    bytes_inspected: int
    error: str | None
    written_supplement: tuple[str, str] | None


class Capsule:
    def __init__(
        self, context: Mapping[str, Any], stopped: Callable[[], bool], source: str, proof: Mapping[str, Any]
    ) -> None:
        self.context = json.loads(json.dumps(dict(context)))
        self.proof = json.loads(json.dumps(_public_proof(proof)))
        self.stopped = stopped
        self.source = source
        self.emission_lock = threading.Lock()
        self.store_lock = threading.Lock()
        self._owner: _Journal | None = _Journal()
        self._high_water = 0
        self._sources: tuple[dict[str, Any], ...] = ()
        self._reasons: tuple[str, ...] = ()
        self._bytes_read = self._bytes_inspected = 0
        self.error: str | None = None
        self._sealed = False
        self._snapshot: _Snapshot | None = None
        self._closed = False
        self._last_written: tuple[str, str] | None = None
        self._unpersisted_written: tuple[str, str] | None = None

    def _failure_locked(self, exc: BaseException) -> None:
        self.error = self.error or str(exc) or type(exc).__name__

    def _append_locked(self, event: Mapping[str, Any]) -> None:
        if self.error is not None:
            return
        owner = self._owner
        if owner is None:
            return
        try:
            self._high_water = owner.append_event(event)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            self._failure_locked(exc)

    def commit(self, registry: _CheckpointRegistry, finding: Mapping[str, Any], kwargs: Mapping[str, Any]) -> bool:
        # The real registry transaction and journal acknowledgement are one
        # local ordered unit. Seal cannot see the gap between those commits.
        with self.store_lock:
            if self._sealed or self._closed or self.stopped():
                raise NestedSchedulerCancelled("discovery cancelled before finding commit")
            created = super(_CheckpointRegistry, registry).add(finding, **dict(kwargs))
            identity = kwargs.get("identity") or (str(finding.get("type") or ""), str(finding.get("fingerprint") or ""))
            self._append_locked(
                {
                    "kind": "finding",
                    "finding": dict(finding),
                    "location": dict(kwargs.get("location") or {}),
                    "identity": list(identity),
                }
            )
            return created

    def emit(self, identity: tuple[str, str] | None, writer: Callable[[], bool]) -> bool:
        if identity is None:
            raise ValueError("completed finding emission has no owned identity")
        # No store/finding/ledger lock is held across the actual callback/I/O.
        with self.emission_lock:
            with self.store_lock:
                if self._sealed or self._closed or self.stopped():
                    return False
            written = writer()
            if type(written) is not bool:
                raise TypeError("acknowledged output callback must return bool")
            with self.store_lock:
                if written:
                    self._last_written = identity
                owner = self._owner
                if owner is not None and self.error is None:
                    try:
                        owner.acknowledge(identity, written)
                    except (OSError, RuntimeError, sqlite3.Error) as exc:
                        if written and self._unpersisted_written is None:
                            self._unpersisted_written = identity
                        self._failure_locked(exc)
            return written

    def was_written(self, identity: tuple[str, str]) -> bool:
        with self.store_lock:
            written = identity in {self._last_written, self._unpersisted_written}
            if self._sealed or self._closed:
                return written
            return written or (self._owner is not None and self._owner.was_written(identity))

    def sources(self, rows: list[dict[str, Any]]) -> None:
        with self.store_lock:
            if not self._sealed and not self._closed:
                self._sources = tuple(dict(row) for row in rows if row["id"] in _FAMILIES)

    def property_read(self, count: int, status: int) -> None:
        with self.store_lock:
            if self._sealed or self._closed:
                return
            rows = [dict(row) for row in self._sources]
            for row in rows:
                if row["id"] == SOURCE:
                    row.update(read=count, complete=False, denied=int(status in {401, 403}))
            self._sources = tuple(rows)

    def progress(self, collector: Any) -> None:
        with self.store_lock:
            if not self._sealed and not self._closed:
                self._bytes_read = collector.bytes_read
                self._bytes_inspected = collector.bytes_inspected
                self._reasons = tuple(collector.partial_reasons)

    def inventory(self, result: Mapping[str, Any]) -> None:
        with self.store_lock:
            if not self._sealed and not self._closed:
                self._append_locked(
                    {"kind": "inventory", "value": {key: value for key, value in result.items() if key in _INVENTORY}}
                )

    def seal(self) -> _Snapshot | None:
        with self.emission_lock:
            with self.store_lock:
                if self._snapshot is not None:
                    return self._snapshot
                self._sealed = True
                if self._owner is None:
                    return None
                snapshot = _Snapshot(
                    self._owner,
                    self._high_water,
                    self._sources,
                    self._reasons,
                    self._bytes_read,
                    self._bytes_inspected,
                    self.error,
                    self._unpersisted_written,
                )
                self._snapshot = snapshot
        # Writer ownership is sealed; close outside both local locks before
        # lazy projection/serialization, never inside the runtime ledger lock.
        try:
            snapshot.owner.finish()
        except (OSError, RuntimeError, sqlite3.Error) as exc:
            with self.store_lock:
                self._failure_locked(exc)
                snapshot = replace(snapshot, error=self.error)
                self._snapshot = snapshot
        return snapshot

    def close(self) -> None:
        snapshot = self.seal()
        with self.store_lock:
            self._closed = True
            self._snapshot = None
            self._owner = None
        _ = snapshot


class _CheckpointRegistry(OccurrenceRegistry):
    def __init__(self, capsule: Capsule) -> None:
        super().__init__()
        self.capsule = capsule
        self.current_identity: tuple[str, str] | None = None

    def add(self, finding: Mapping[str, Any], **kwargs: Any) -> bool:
        self.current_identity = kwargs.get("identity") or (
            str(finding.get("type") or ""),
            str(finding.get("fingerprint") or ""),
        )
        return self.capsule.commit(self, finding, kwargs)

    def mark_emitted(self, detector: str, fingerprint: str) -> None:
        if self.capsule.was_written((detector, fingerprint)):
            super().mark_emitted(detector, fingerprint)


class _CheckpointCollector(DiscoveryCollector):
    def __init__(self, ctx: Any, prior: Mapping[str, Any], capsule: Capsule) -> None:
        self.capsule = capsule
        current_collector = weakref.ref(self)
        wrapped = ctx
        updates: dict[str, Any] = {}
        if callable(getattr(ctx, "live_emit_ack", None)):

            def lines(values: Any) -> None:
                current = current_collector()
                registry = current._spool if current is not None else None
                identity = registry.current_identity if isinstance(registry, _CheckpointRegistry) else None
                capsule.emit(identity, lambda: ctx.live_emit_ack(values))

            updates["live_emit"] = lines
        if callable(getattr(ctx, "live_discovery_value_ack", None)):

            def value(*args: Any, **kwargs: Any) -> None:
                current = current_collector()
                registry = current._spool if current is not None else None
                identity = registry.current_identity if isinstance(registry, _CheckpointRegistry) else None
                capsule.emit(identity, lambda: ctx.live_discovery_value_ack(*args, **kwargs))

            updates["live_discovery_value"] = value
        if updates:
            wrapped = replace(ctx, **updates)
        super().__init__("yarn", wrapped, prior)

    def add(self, path: Any, value: Any, **kwargs: Any) -> bool:
        if self._spool is None:
            self._spool = _CheckpointRegistry(self.capsule)
            self.findings = self._spool
        result = super().add(path, value, **kwargs)
        self.capsule.progress(self)
        return result

    def partial(self, source: Any, reason: str) -> None:
        super().partial(source, reason)
        self.capsule.progress(self)

    def charge(self, length: int) -> bool:
        result = super().charge(length)
        self.capsule.progress(self)
        return result

    def declare_sources(self, *classes: str) -> None:
        super().declare_sources(*classes)
        if self.source_manifest is not None:
            self.capsule.sources(self.source_manifest.result())

    @contextmanager
    def source_attempt(self, source: str, *, scope: str | None = None, content: bool = True) -> Iterator[Any]:
        try:
            with super().source_attempt(source, scope=scope, content=content) as evidence:
                if self.source_manifest is not None:
                    rows = self.source_manifest.result()
                    for row in rows:
                        if row["id"] == source:
                            row["complete"] = False
                    self.capsule.sources(rows)
                yield evidence
        finally:
            if self.source_manifest is not None:
                self.capsule.sources(self.source_manifest.result())
            self.capsule.progress(self)

    def checkpoint_property(self, count: int, status: int) -> None:
        self.capsule.property_read(count, status)

    def checkpoint_inventory(self, result: Mapping[str, Any]) -> None:
        self.capsule.inventory(result)
        self.capsule.progress(self)

    def checkpoint_cancelled(self, result: dict[str, Any]) -> None:
        result[PRIVATE_CONTEXT] = dict(self.capsule.context)
        if self.capsule.error is not None:
            result["data_checkpoint_error"] = self.capsule.error

    def result(self) -> dict[str, Any]:
        if self.source_manifest is not None:
            self.capsule.sources(self.source_manifest.result())
        if self.capsule.error is not None:
            super().partial("yarn/checkpoint", "storage_failure")
            debug = getattr(self.ctx, "debug_emit", None)
            if callable(debug):
                debug("YARN discovery checkpoint error=" + self.capsule.error)
        self.capsule.progress(self)
        result = super().result()
        if self.capsule.error is not None:
            result["data_checkpoint_error"] = self.capsule.error
        return result


def build_collector(ctx: Any, prior: Mapping[str, Any]) -> DiscoveryCollector:
    publisher = getattr(ctx, "publish_completed_frontier", None)
    opener = getattr(ctx, "open_completed_data_checkpoint", None)
    credential = getattr(ctx, "credential", None)
    if (
        not callable(publisher)
        or not callable(opener)
        or _url(ctx, prior) is None
        or any(getattr(credential, key, None) is not None for key in ("username", "password", "token"))
        or (getattr(ctx.args, "output_format", "txt") == "txt" and not callable(getattr(ctx, "live_emit_ack", None)))
    ):
        return DiscoveryCollector("yarn", ctx, prior)
    context = {
        "invocation": uuid.uuid4().hex,
        "origin": prior["api_endpoint"],
        "request_context": "configured_headers" if merge_custom_http_headers({}) else "anonymous",
    }
    metadata = {key: value for key, value in prior.items() if key in _METADATA}
    metadata.update(host=ctx.host, port=ctx.port, module="yarn", service="yarn", **{PRIVATE_CONTEXT: context})
    if not publisher(metadata):
        return DiscoveryCollector("yarn", ctx, prior)
    source = (
        "anonymous"
        if prior.get("status") == "open_no_auth" or prior.get("anonymous_access") is True
        else "authenticated"
        if prior.get("provided_credentials_ok") is True
        or prior.get("status") in {"valid_credentials", "weak_default_creds", "auth_valid", "open_auth"}
        else "access_unverified"
    )
    capsule = opener(metadata, lambda stopped: Capsule(context, stopped, source, metadata))
    return (
        _CheckpointCollector(ctx, prior, capsule)
        if isinstance(capsule, Capsule)
        else DiscoveryCollector("yarn", ctx, prior)
    )


def _event_identity(event: Mapping[str, Any]) -> tuple[str, str]:
    value = event.get("identity")
    if not isinstance(value, (list, tuple)) or len(value) != 2 or not all(isinstance(item, str) for item in value):
        raise ValueError("invalid completed discovery finding identity")
    return value[0], value[1]


def materialize_checkpoint(resource: Any, record: AuditRecord, output_format: str) -> AuditRecord:
    if not isinstance(resource, Capsule) or record.extra.get(PRIVATE_CONTEXT) != resource.context:
        raise ValueError("YARN completed discovery request context mismatch")
    actual = _public_proof(record.to_dict())
    if any(type(actual[key]) is not type(value) or actual[key] != value for key, value in resource.proof.items()):
        raise ValueError("YARN completed discovery public target/access proof mismatch")
    snapshot = resource.seal()
    if snapshot is None:
        return record
    registry = OccurrenceRegistry()
    payload = record.to_dict()
    projection_error = snapshot.error
    live_emitted = False
    try:
        for event in snapshot.owner.prefix(snapshot.high_water):
            if event["kind"] == "inventory":
                payload.update(event["value"])
            elif event["kind"] == "finding":
                identity = _event_identity(event)
                written = output_format == "txt" and (
                    identity == snapshot.written_supplement or snapshot.owner.was_written(identity)
                )
                registry.add(
                    event["finding"],
                    location=event["location"],
                    identity=identity,
                    emitted=written,
                    merge_emission=True,
                )
                live_emitted |= written
    except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
        projection_error = projection_error or str(exc) or type(exc).__name__
    registry.finish()
    findings = registry.bounded_inline_view()
    reasons = list(snapshot.reasons)
    reasons.append("discovery: cancelled")
    if projection_error is not None:
        reasons.append("yarn/checkpoint: storage_failure")
        payload["data_checkpoint_error"] = projection_error
    payload.update(
        partial=True,
        cancelled=True,
        content_discovery={
            "status": "partial",
            "source": resource.source,
            "findings": findings,
            "sources": list(snapshot.sources),
            "partial_reasons": reasons,
            "bytes_read": snapshot.bytes_read,
            "bytes_inspected": snapshot.bytes_inspected,
            "live_emitted": live_emitted,
            "emitted_fingerprints": registry.emitted_fingerprints()
            if findings is registry
            else list(registry.emitted_fingerprints()),
        },
    )
    return AuditRecord.from_mapping(payload, module="yarn", service=record.service)


def close_checkpoint(resource: Any) -> None:
    if isinstance(resource, Capsule):
        resource.close()
