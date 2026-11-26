"""Jenkins-owned completed findings retained across coordinator cancellation."""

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
from ...discovery_sources import SourceManifest
from ...discovery_spool import SpoolingRecords
from ...discovery_values import iter_json_chunks
from ...http_headers import merge_custom_http_headers
from ...scheduler import NestedSchedulerCancelled
from ...stage_runtime import _copy_completed_frontier_metadata
from ...storage_discovery import DiscoveryCollector

PRIVATE_CONTEXT = "_jenkins_completed_discovery_context"
_PROOF = (
    "host",
    "port",
    "module",
    "service",
    "status",
    "is_jenkins",
    "auth_required",
    "anonymous_access",
    "provided_credentials_ok",
    "credential_state",
    "api_endpoint",
    "authenticated_identity",
)
_INVENTORY = frozenset(
    {"jobs", "builds", "artifacts", "job_configs", "build_logs", "build_envs", "nodes", "queue", "plugins"}
)
_METADATA = frozenset((*_PROOF, "version", "rce", "rce_potential", "authenticated_identity"))


def actor_digest(ctx: Any, state: Any, base: str) -> str:
    credential = getattr(ctx, "credential", None)
    pool = getattr(state, "http", None)
    proxy = getattr(pool, "proxy", None)
    descriptor = (
        str(ctx.host),
        int(ctx.port),
        base,
        id(state),
        id(pool),
        pool is None,
        tuple(getattr(pool, key, None) for key in ("insecure", "ca_file", "cert_file", "key_file", "timeout")),
        (id(proxy), getattr(proxy, "raw_url", proxy if isinstance(proxy, str) else None)),
        tuple(getattr(credential, key, None) for key in ("username", "password", "token", "source")),
        sorted((key.lower(), value) for key, value in merge_custom_http_headers({}).items()),
        tuple(getattr(ctx.args, key, None) for key in ("show_nodes", "show_jobs", "show_builds", "show_artifacts")),
    )
    digest = hashlib.sha256()
    for fragment in iter_json_chunks(descriptor):
        digest.update(fragment.encode())
    return digest.hexdigest()


class _Findings(OccurrenceRegistry):
    def __init__(self, capsule: Capsule) -> None:
        self.capsule = capsule
        self.current = threading.local()
        super().__init__()

    def add(self, finding: Mapping[str, Any], **kwargs: Any) -> bool:
        with self.capsule.admission:
            self.capsule.check_writer()
            self.current.identity = kwargs.get("identity") or ("value", finding["fingerprint"])
            return super().add(finding, **kwargs)

    def mark_emitted(self, _detector: str, _fingerprint: str) -> None:
        # The collector's legacy callback is not an output acknowledgement.
        pass

    def finish(self) -> None:
        with self.capsule.admission:
            super().finish()


class Capsule:
    def __init__(self, payload: Mapping[str, Any], verify: Callable[[], str], stopped: Callable[[], bool]) -> None:
        self.context = payload[PRIVATE_CONTEXT]
        self.proof = {key: payload.get(key) for key in _PROOF}
        self.metadata = _copy_completed_frontier_metadata(
            {key: value for key, value in payload.items() if key in _METADATA}
        )
        self.verify, self.stopped = verify, stopped
        self.digest = verify()
        self.admission, self.emission = threading.RLock(), threading.Lock()
        self.sealed = self.closed = False
        self.error: str | None = None
        self.written_supplement: tuple[str, str] | None = None
        self.source = "access_unverified"
        self.sources: tuple[dict[str, Any], ...] = ()
        self.reasons: tuple[str, ...] = ()
        self.bytes_read = self.bytes_inspected = 0
        self.findings = _Findings(self)

    def check_writer(self) -> None:
        if self.sealed or self.closed or self.stopped():
            raise NestedSchedulerCancelled("Jenkins discovery checkpoint sealed")
        if self.verify() != self.digest:
            self.error = "Jenkins discovery actor/origin/lifecycle changed before commit"
            raise ValueError(self.error)

    def progress(self, collector: DiscoveryCollector, pending: set[str]) -> None:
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

    def inventory(self, payload: Mapping[str, Any]) -> None:
        """Transfer only known finished producer leases, never walk large lists."""
        with self.admission:
            self.check_writer()
            for key, value in payload.items():
                if key in _INVENTORY:
                    if type(value) is SpoolingRecords:
                        value.finish()
                        self.metadata[key] = value
                    elif type(value) is list and len(value) <= 500:
                        self.metadata[key] = _copy_completed_frontier_metadata(value)
                elif (
                    key.endswith(("_count", "_access", "_requested", "_partial"))
                    and key.split("_", 1)[0] in {"jobs", "builds", "artifacts", "nodes", "plugins", "queue"}
                    and type(value) in {str, int, bool, type(None)}
                ):
                    self.metadata[key] = value

    def emit(self, writer: Callable[[], bool]) -> bool:
        identity = getattr(self.findings.current, "identity", None)
        if identity is None:
            raise ValueError("Jenkins finding has no owned identity")
        with self.emission:
            with self.admission:
                if self.sealed or self.closed or self.stopped() or self.error is not None:
                    return False
                self.check_writer()
            written = writer()
            if type(written) is not bool:
                raise TypeError("Jenkins output acknowledgement must be Boolean")
            if written:
                with self.admission:
                    try:
                        super(_Findings, self.findings).mark_emitted(*identity)
                    except (OSError, RuntimeError, sqlite3.Error) as exc:
                        self.written_supplement = identity
                        self.error = str(exc) or type(exc).__name__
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


class Collector(DiscoveryCollector):
    def __init__(self, ctx: Any, prior: Mapping[str, Any], capsule: Capsule) -> None:
        self.capsule = capsule
        self.pending: set[str] = set()
        super().__init__("jenkins", _Context(ctx, capsule), prior)
        self._spool = capsule.findings
        self.findings = capsule.findings
        self.snapshot()

    def snapshot(self) -> None:
        self.capsule.progress(self, self.pending)

    def partial(self, source: Any, reason: str) -> None:
        super().partial(source, reason)
        self.snapshot()

    def charge(self, length: int) -> bool:
        result = super().charge(length)
        self.snapshot()
        return result

    def add(self, path: Any, value: Any, **kwargs: Any) -> bool:
        try:
            return super().add(path, value, **kwargs)
        finally:
            self.snapshot()

    @contextmanager
    def source_guard(self, manifest: SourceManifest, source: str) -> Iterator[None]:
        own = source not in self.pending
        if own:
            self.pending.add(source)
            self.snapshot()
        try:
            with super().source_guard(manifest, source):
                yield
        finally:
            if own:
                self.pending.discard(source)
                self.snapshot()

    @contextmanager
    def source_attempt(self, source: str, *, scope: str | None = None, content: bool = True) -> Iterator[Any]:
        self.pending.add(source)
        try:
            with super().source_attempt(source, scope=scope, content=content) as evidence:
                self.snapshot()
                yield evidence
        finally:
            self.pending.discard(source)
            self.snapshot()

    def result(self) -> dict[str, Any]:
        self.snapshot()
        if self.capsule.error is not None:
            super().partial("jenkins/checkpoint", "checkpoint_failure")
        return super().result()


def build_collector(ctx: Any, prior: Mapping[str, Any]) -> DiscoveryCollector:
    publisher, opener = (
        getattr(ctx, "publish_completed_frontier", None),
        getattr(ctx, "open_completed_data_checkpoint", None),
    )
    if not callable(publisher) or not callable(opener) or prior.get("is_jenkins") is not True:
        return DiscoveryCollector("jenkins", ctx, prior)
    if getattr(ctx.args, "output_format", "txt") == "txt" and not callable(getattr(ctx, "live_emit_ack", None)):
        return DiscoveryCollector("jenkins", ctx, prior)
    payload = {key: value for key, value in prior.items() if key in _METADATA}
    payload.update(
        host=ctx.host, port=ctx.port, module="jenkins", service="jenkins", **{PRIVATE_CONTEXT: uuid.uuid4().hex}
    )
    if not publisher(payload):
        return DiscoveryCollector("jenkins", ctx, prior)
    state, base = getattr(ctx, "lifecycle_state", None), str(prior.get("api_endpoint") or "")
    capsule = opener(payload, lambda stopped: Capsule(payload, lambda: actor_digest(ctx, state, base), stopped))
    return Collector(ctx, prior, capsule) if isinstance(capsule, Capsule) else DiscoveryCollector("jenkins", ctx, prior)


def materialize_checkpoint(resource: Any, record: AuditRecord, output_format: str) -> AuditRecord:
    if not isinstance(resource, Capsule) or record.extra.get(PRIVATE_CONTEXT) != resource.context:
        raise ValueError("Jenkins checkpoint invocation context mismatch")
    payload = record.to_dict()
    if any(
        type(payload.get(key)) is not type(value) or payload.get(key) != value for key, value in resource.proof.items()
    ):
        raise ValueError("Jenkins checkpoint access/actor proof mismatch")
    resource.seal()
    findings: OccurrenceRegistry = resource.findings
    if resource.written_supplement is not None:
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
    reasons = [*resource.reasons, "discovery: cancelled"]
    if resource.error is not None:
        reasons.append("jenkins/checkpoint: checkpoint_failure")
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
    return AuditRecord.from_mapping(payload, module="jenkins", service=record.service)


def close_checkpoint(resource: Any) -> None:
    if isinstance(resource, Capsule):
        resource.close()
