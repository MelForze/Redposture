"""Vault-owned completed findings across command coordinator cancellation."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from ...audit_models import AuditRecord
from ...clients.http_api import current_http_target_binding
from ...discovery_occurrences import OccurrenceRegistry
from ...discovery_values import iter_json_chunks
from ...http_headers import merge_custom_http_headers
from ...scheduler import NestedSchedulerCancelled
from ...stage_runtime import _copy_completed_frontier_metadata
from ...storage_discovery import DiscoveryCollector

PRIVATE_CONTEXT = "_vault_completed_discovery_context"
_PROOF = (
    "host",
    "port",
    "module",
    "service",
    "status",
    "is_vault",
    "api_endpoint",
    "auth_required",
    "anonymous_access",
    "token_valid",
    "provided_credentials_ok",
    "credential_state",
)
_METADATA = frozenset((*_PROOF, "version", "initialized", "sealed", "inventory_source"))
_INVENTORY = frozenset(
    {
        "mounts_access",
        "mounts_count",
        "mounts_observation_phase",
        "inventory_source",
        "inventory_requested",
        "inventory_status",
        "kv_secrets_read",
        "kv_snapshot_partial",
        "kv_discovery_partial",
        "kv_discovery_reasons",
        "discovery_budget_reason",
    }
)


def actor_digest(ctx: Any, record: Mapping[str, Any]) -> str:
    credential = getattr(ctx, "credential", None)
    state = getattr(ctx, "lifecycle_state", None)
    binding = current_http_target_binding()
    proxy = getattr(ctx.args, "_proxy_config", getattr(ctx.args, "proxy", None))
    token = getattr(credential, "token", None) if record.get("token_valid") is True else None
    descriptor = (
        str(ctx.host),
        int(ctx.port),
        record.get("api_endpoint"),
        id(getattr(state, "http", None)),
        bool(getattr(state, "closed", False)),
        binding.scheme,
        binding.base_path,
        merge_custom_http_headers({"X-Vault-Token": token} if token else {}),
        tuple(getattr(credential, name, None) for name in ("username", "password", "token", "source")),
        str(getattr(ctx.args, "mount", "") or ""),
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
    ) -> None:
        self.context = payload[PRIVATE_CONTEXT]
        self.proof = {key: payload.get(key) for key in _PROOF}
        self.metadata = _copy_completed_frontier_metadata(
            {key: value for key, value in payload.items() if key in _METADATA}
        )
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
            raise NestedSchedulerCancelled("Vault discovery checkpoint sealed")
        if self.verify() != self.digest:
            self.error = "Vault discovery actor/origin/lifecycle changed before commit"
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
            raise ValueError("Vault completed finding has no owned identity")
        with self.emission:
            with self.admission:
                if self.sealed or self.closed or self.stopped() or self.error is not None:
                    return False
                self.check_writer()
            written = writer()
            if type(written) is not bool:
                raise TypeError("Vault output acknowledgement must be Boolean")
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
        self.pending: dict[str, Any] = {}
        super().__init__("vault", _Context(ctx, capsule), record)
        self._spool = capsule.findings
        self.findings = capsule.findings
        self._snapshot()

    def _snapshot(self) -> None:
        self.capsule.progress(self, frozenset(self.pending))
        with self.capsule.admission:
            if self.capsule.sealed or self.capsule.closed or self.capsule.stopped():
                return
            rows = [dict(row) for row in self.capsule.sources]
            for row in rows:
                evidence = self.pending.get(row["id"])
                if evidence is not None:
                    row["read"] += evidence.count
                    row["denied"] += int(evidence.status in {401, 403})
            self.capsule.sources = tuple(rows)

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
        try:
            with super().source_attempt(source, scope=scope, content=content) as evidence:
                self.pending[source] = evidence
                self._snapshot()
                try:
                    yield evidence
                finally:
                    self.pending.pop(source, None)
        finally:
            self._snapshot()

    def checkpoint_configuration(self) -> None:
        self._snapshot()

    def checkpoint_inventory(self, result: Mapping[str, Any]) -> None:
        with self.capsule.admission:
            if not self.capsule.sealed and not self.capsule.closed and not self.capsule.stopped():
                self.capsule.check_writer()
                self.capsule.metadata.update(
                    _copy_completed_frontier_metadata(
                        {key: value for key, value in result.items() if key in _INVENTORY}
                    )
                )
        self._snapshot()

    def result(self) -> dict[str, Any]:
        self._snapshot()
        if self.capsule.error is not None:
            super().partial("vault/checkpoint", self.capsule.error_reason or "checkpoint_failure")
        return super().result()


def build_collector(ctx: Any, record: Mapping[str, Any], fallback: Any = DiscoveryCollector) -> DiscoveryCollector:
    publisher, opener = (
        getattr(ctx, "publish_completed_frontier", None),
        getattr(ctx, "open_completed_data_checkpoint", None),
    )
    if not callable(publisher) or not callable(opener) or record.get("is_vault") is not True:
        return fallback("vault", ctx, record)
    if getattr(ctx.args, "output_format", "txt") == "txt" and not callable(getattr(ctx, "live_emit_ack", None)):
        return fallback("vault", ctx, record)
    payload = {key: value for key, value in record.items() if key in _METADATA}
    payload.update(host=ctx.host, port=ctx.port, module="vault", service="vault", **{PRIVATE_CONTEXT: uuid.uuid4().hex})
    if not publisher(payload):
        return fallback("vault", ctx, record)
    capsule = opener(payload, lambda stopped: Capsule(payload, lambda: actor_digest(ctx, record), stopped))
    return _Collector(ctx, record, capsule) if isinstance(capsule, Capsule) else fallback("vault", ctx, record)


def materialize_checkpoint(resource: Any, record: AuditRecord, output_format: str) -> AuditRecord:
    if not isinstance(resource, Capsule) or record.extra.get(PRIVATE_CONTEXT) != resource.context:
        raise ValueError("Vault checkpoint invocation context mismatch")
    payload = record.to_dict()
    if any(
        type(payload.get(key)) is not type(value) or payload.get(key) != value for key, value in resource.proof.items()
    ):
        raise ValueError("Vault checkpoint target/access proof mismatch")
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
        reasons.append("vault/checkpoint: " + (resource.error_reason or "checkpoint_failure"))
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
    return AuditRecord.from_mapping(payload, module="vault", service=record.service)


def close_checkpoint(resource: Any) -> None:
    if isinstance(resource, Capsule):
        resource.close()
