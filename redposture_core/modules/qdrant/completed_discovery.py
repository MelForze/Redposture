"""Qdrant-owned completed findings across command coordinator cancellation."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from ...audit_models import AuditRecord
from ...discovery_occurrences import OccurrenceRegistry
from ...discovery_spool import SpoolingStrings
from ...discovery_values import iter_json_chunks
from ...scheduler import NestedSchedulerCancelled
from ...stage_runtime import _copy_completed_frontier_metadata
from ...storage_discovery import DiscoveryCollector
from .response_reader import actor_stamp

PRIVATE_CONTEXT = "_qdrant_completed_discovery_context"
_PROOF = (
    "host",
    "port",
    "module",
    "service",
    "status",
    "is_qdrant",
    "auth_required",
    "anonymous_access",
    "provided_credentials_ok",
    "credential_state",
)
_METADATA = frozenset(
    (
        *_PROOF,
        "version",
        "collections_count",
        "collections_source",
        "collections_list_error",
        "show_collections",
        "dump",
        "dump_limit",
        "collection_name",
    )
)


def actor_digest(ctx: Any, state: Any) -> str:
    credential = ctx.credential
    proxy = getattr(ctx.args, "_proxy_config", getattr(ctx.args, "proxy", None))
    descriptor = (
        str(ctx.host),
        int(ctx.port),
        state.scheme,
        state.host,
        state.port,
        id(state.http),
        state.closed,
        state.reader_nonce,
        state.action_source,
        actor_stamp(state.action_headers),
        tuple(getattr(credential, name, None) for name in ("username", "password", "token", "source")),
        str(getattr(ctx.args, "collection", "") or ""),
        proxy if isinstance(proxy, str) else getattr(proxy, "raw_url", None),
    )
    digest = hashlib.sha256()
    for part in iter_json_chunks(descriptor):
        digest.update(part.encode())
    return digest.hexdigest()


class _Findings(OccurrenceRegistry):
    def __init__(self, capsule: Capsule) -> None:
        self.capsule = capsule
        self.current = threading.local()
        super().__init__()

    def add(self, finding: Mapping[str, Any], **kwargs: Any) -> bool:
        with self.capsule.admission:
            self.capsule.check_writer()
            identity = kwargs.get("identity") or (str(finding["type"]), str(finding["fingerprint"]))
            result = super().add(finding, **kwargs)
            self.current.identity = identity
            return result

    def mark_emitted(self, detector: str, fingerprint: str) -> None:
        # The generic collector invokes this after callbacks without an ACK.
        # Only Capsule.emit can acknowledge a completed output operation.
        pass

    def finish(self) -> None:
        with self.capsule.admission:
            super().finish()


class Capsule:
    def __init__(
        self,
        payload: Mapping[str, Any],
        verify: Callable[[], str],
        stopped: Callable[[], bool],
        *,
        catalogue: Any = None,
    ) -> None:
        self.context = payload[PRIVATE_CONTEXT]
        self.proof = {key: payload.get(key) for key in _PROOF}
        self.metadata = _copy_completed_frontier_metadata(
            {key: value for key, value in payload.items() if key in _METADATA}
        )
        # The runtime frontier deliberately accepts plain, bounded metadata.
        # An already sealed producer-owned catalogue belongs to this capsule,
        # not to that copier; retain the lease without making a Python list.
        if type(catalogue) is SpoolingStrings:
            catalogue.finish()
            self.metadata["collections"] = catalogue
        elif catalogue is None or type(catalogue) is list:
            self.metadata["collections"] = _copy_completed_frontier_metadata(catalogue)
        else:
            raise ValueError("unexpected Qdrant catalogue owner")
        self.verify = verify
        self.digest = verify()
        self.stopped = stopped
        self.admission = threading.RLock()
        self.emission = threading.Lock()
        self.sealed = False
        self.closed = False
        self.error: str | None = None
        self.error_reason: str | None = None
        self.written_supplement: tuple[str, str] | None = None
        self.source = "access_unverified"
        self.sources: tuple[dict[str, Any], ...] = ()
        self.reasons: tuple[str, ...] = ()
        self.bytes_read = self.bytes_inspected = 0
        self.findings = _Findings(self)

    def check_writer(self) -> None:
        if self.sealed or self.closed or self.stopped():
            raise NestedSchedulerCancelled("Qdrant discovery checkpoint sealed")
        if self.verify() != self.digest:
            self.error = "Qdrant discovery actor/origin/lifecycle changed before commit"
            self.error_reason = "context_mismatch"
            raise ValueError(self.error)

    def progress(self, collector: DiscoveryCollector, pending: frozenset[str] = frozenset()) -> None:
        with self.admission:
            if self.sealed or self.closed or self.stopped():
                return
            self.check_writer()
            self.source = collector.source
            self.bytes_read, self.bytes_inspected = collector.bytes_read, collector.bytes_inspected
            self.reasons = tuple(collector.partial_reasons)
            if collector.source_manifest is not None:
                rows = collector.source_manifest.result()
                for row in rows:
                    if row["id"] in pending:
                        row["complete"] = False
                self.sources = tuple(dict(row) for row in rows)

    def emit(self, writer: Callable[[], bool]) -> bool:
        identity = getattr(self.findings.current, "identity", None)
        if identity is None:
            raise ValueError("Qdrant completed finding has no owned identity")
        with self.emission:
            with self.admission:
                if self.sealed or self.closed or self.stopped() or self.error is not None:
                    return False
                self.check_writer()
            written = writer()
            if type(written) is not bool:
                raise TypeError("Qdrant output acknowledgement must be Boolean")
            if written:
                with self.admission:
                    try:
                        super(_Findings, self.findings).mark_emitted(*identity)
                    except (OSError, RuntimeError, sqlite3.Error) as exc:
                        self.written_supplement = identity
                        self.error = str(exc) or type(exc).__name__
                        self.error_reason = "storage_failure"
            return written

    def seal(self) -> None:
        with self.emission:
            with self.admission:
                if self.sealed:
                    return
                self.sealed = True
                self.findings.finish()
                self.verify = lambda: self.digest
                self.stopped = lambda: True

    def close(self) -> None:
        self.seal()
        self.closed = True


class _Context:
    def __init__(self, ctx: Any, capsule: Capsule) -> None:
        self._ctx = ctx
        lines, disk = getattr(ctx, "live_emit_ack", None), getattr(ctx, "live_discovery_value_ack", None)
        self.live_emit = (lambda values: capsule.emit(lambda: lines(values))) if callable(lines) else None
        self.live_discovery_value = (
            (lambda *args, **kwargs: capsule.emit(lambda: disk(*args, **kwargs))) if callable(disk) else None
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._ctx, name)


class _Collector(DiscoveryCollector):
    def __init__(self, ctx: Any, record: Mapping[str, Any], capsule: Capsule) -> None:
        self.capsule = capsule
        self.pending: set[str] = set()
        super().__init__("qdrant", _Context(ctx, capsule), record)
        self._spool = capsule.findings
        self.findings = capsule.findings
        self._snapshot()

    def _snapshot(self) -> None:
        self.capsule.progress(self, frozenset(self.pending))

    def partial(self, source: Any, reason: str) -> None:
        super().partial(source, reason)
        self._snapshot()

    def charge(self, length: int) -> bool:
        result = super().charge(length)
        self._snapshot()
        return result

    def add(self, path: Any, value: Any, **kwargs: Any) -> bool:
        try:
            return super().add(path, value, **kwargs)
        finally:
            self._snapshot()

    def declare_sources(self, *classes: str) -> None:
        super().declare_sources(*classes)
        self._snapshot()

    @contextmanager
    def source_attempt(self, source: str, *, scope: str | None = None, content: bool = True) -> Iterator[Any]:
        self.pending.add(source)
        try:
            with super().source_attempt(source, scope=scope, content=content) as evidence:
                self._snapshot()
                yield evidence
        finally:
            self.pending.discard(source)
            self._snapshot()

    def result(self) -> dict[str, Any]:
        self._snapshot()
        if self.capsule.error is not None:
            super().partial("qdrant/checkpoint", self.capsule.error_reason or "checkpoint_failure")
        return super().result()


def build_collector(ctx: Any, record: Mapping[str, Any], state: Any) -> DiscoveryCollector:
    publisher, opener = (
        getattr(ctx, "publish_completed_frontier", None),
        getattr(ctx, "open_completed_data_checkpoint", None),
    )
    if not callable(publisher) or not callable(opener) or record.get("is_qdrant") is not True:
        return DiscoveryCollector("qdrant", ctx, record)
    if getattr(ctx.args, "output_format", "txt") == "txt" and not callable(getattr(ctx, "live_emit_ack", None)):
        return DiscoveryCollector("qdrant", ctx, record)
    payload = {key: value for key, value in record.items() if key in _METADATA}
    payload.update(
        host=ctx.host, port=ctx.port, module="qdrant", service="qdrant", **{PRIVATE_CONTEXT: uuid.uuid4().hex}
    )
    if not publisher(payload):
        return DiscoveryCollector("qdrant", ctx, record)
    catalogue = record.get("collections")
    capsule = opener(
        payload, lambda stopped: Capsule(payload, lambda: actor_digest(ctx, state), stopped, catalogue=catalogue)
    )
    return (
        _Collector(ctx, record, capsule) if isinstance(capsule, Capsule) else DiscoveryCollector("qdrant", ctx, record)
    )


def materialize_checkpoint(resource: Any, record: AuditRecord, output_format: str) -> AuditRecord:
    if not isinstance(resource, Capsule) or record.extra.get(PRIVATE_CONTEXT) != resource.context:
        raise ValueError("Qdrant checkpoint invocation context mismatch")
    payload = record.to_dict()
    if any(
        type(payload.get(key)) is not type(value) or payload.get(key) != value for key, value in resource.proof.items()
    ):
        raise ValueError("Qdrant checkpoint target/access proof mismatch")
    resource.seal()
    reasons = [*resource.reasons, "discovery: cancelled"]
    findings: OccurrenceRegistry = resource.findings
    if resource.written_supplement is not None:
        # A successful output followed by a failed SQLite ACK must not repeat.
        # Reproject only on this exceptional path, keeping values disk-backed.
        findings = OccurrenceRegistry()
        for finding, written in resource.findings.iter_with_emission():
            identity = ("value", finding["fingerprint"])
            for location in finding["locations"]:
                findings.add(
                    finding,
                    location=location,
                    identity=identity,
                    emitted=written or identity == resource.written_supplement,
                    merge_emission=True,
                )
        findings.finish()
    if resource.error is not None:
        reasons.append("qdrant/checkpoint: " + (resource.error_reason or "checkpoint_failure"))
        payload["data_checkpoint_error"] = resource.error
    payload.update(resource.metadata)
    payload.update(
        partial=True,
        cancelled=True,
        content_discovery={
            "status": "partial",
            "source": resource.source,
            "findings": findings,
            "sources": list(resource.sources),
            "partial_reasons": reasons,
            "bytes_read": resource.bytes_read,
            "bytes_inspected": resource.bytes_inspected,
            "live_emitted": output_format == "txt",
            "emitted_fingerprints": findings.emitted_fingerprints(),
        },
    )
    if output_format == "txt" and payload.get("show_collections"):
        from .discovery_output import write_views

        try:
            path = write_views(payload)
        except (OSError, RuntimeError) as exc:
            payload["data_checkpoint_error"] = str(exc) or type(exc).__name__
            payload["content_discovery"]["partial_reasons"].append("qdrant/output: storage_failure")
        else:
            payload.update(_stream_lines_file=path, _qdrant_views_streamed=True)
    return AuditRecord.from_mapping(payload, module="qdrant", service=record.service)


def close_checkpoint(resource: Any) -> None:
    if isinstance(resource, Capsule):
        resource.close()
