"""Portainer-owned completed findings across coordinator cancellation."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
import uuid
from collections.abc import Callable, Mapping
from typing import Any

from ...audit_models import AuditRecord
from ...discovery_occurrences import OccurrenceRegistry
from ...discovery_sources import SourceManifest
from ...discovery_values import iter_json_chunks
from ...scheduler import NestedSchedulerCancelled
from ...stage_runtime import _copy_completed_frontier_metadata
from ...storage_discovery import DiscoveryCollector

PRIVATE_CONTEXT = "_portainer_completed_discovery_context"
_PROOF = (
    "host",
    "port",
    "module",
    "service",
    "status",
    "is_portainer",
    "auth_required",
    "anonymous_access",
    "provided_credentials_ok",
    "credential_state",
    "provided_username",
    "provided_password",
    "token_provided",
)
_METADATA = frozenset((*_PROOF, "version", "surface", "ui_product", "detection_status"))
_SESSION = ("session_token", "session_api_key", "session_cookie", "session_authorization")


def actor_digest(ctx: Any, panel: Mapping[str, Any]) -> str:
    credential = getattr(ctx, "credential", None)
    state = getattr(ctx, "lifecycle_state", None)
    ui = panel.get("ui")
    ui = ui if isinstance(ui, Mapping) else {}
    key = tuple(getattr(credential, name, None) for name in ("username", "password", "token"))
    sessions = getattr(state, "sessions", {})
    selected = sessions.get(key, {}) if isinstance(sessions, Mapping) else {}
    proxy = getattr(ctx.args, "_proxy_config", None)
    descriptor = (
        str(getattr(ctx, "host", "")),
        getattr(ctx, "port", None),
        id(state),
        tuple(getattr(credential, name, None) for name in ("username", "password", "token", "source")),
        str(ui.get("endpoint") or ""),
        tuple((name, ui.get(name)) for name in _SESSION),
        tuple((name, selected.get(name)) for name in _SESSION),
        getattr(state, "ui_session_token", None),
        getattr(state, "ui_session_api_key", None),
        str(getattr(ctx.args, "endpoint", "") or ""),
        str(getattr(ctx.args, "container", "") or ""),
        bool(getattr(ctx.args, "secure", False)),
        proxy if isinstance(proxy, str) else getattr(proxy, "raw_url", None),
    )
    digest = hashlib.sha256()
    for chunk in iter_json_chunks(descriptor):
        digest.update(chunk.encode("utf-8"))
    return digest.hexdigest()


class _Findings(OccurrenceRegistry):
    def __init__(self, capsule: Capsule) -> None:
        self.capsule = capsule
        self.current = threading.local()
        super().__init__()

    def add(self, finding: Mapping[str, Any], **kwargs: Any) -> bool:
        with self.capsule.admission:
            self.capsule.check_writer()
            result = super().add(finding, **kwargs)
            self.current.identity = kwargs.get("identity") or (str(finding["type"]), str(finding["fingerprint"]))
            return result

    def mark_emitted(self, detector: str, fingerprint: str) -> None:
        # The generic collector invokes this even after a callback returns no
        # acknowledgement. Only Capsule.emit can commit output provenance.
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
        self.metadata["ui"] = _copy_completed_frontier_metadata(payload.get("ui") or {})
        self.verify, self.stopped = verify, stopped
        self.digest = verify()
        self.admission = threading.RLock()
        self.emission = threading.Lock()
        self.sealed = self.closed = False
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
            raise NestedSchedulerCancelled("Portainer discovery checkpoint sealed")
        if self.verify() != self.digest:
            self.error = "Portainer discovery actor/origin/lifecycle changed before commit"
            self.error_reason = "context_mismatch"
            raise ValueError(self.error)

    def progress(self, collector: DiscoveryCollector) -> None:
        with self.admission:
            if self.sealed or self.closed or self.stopped():
                return
            self.check_writer()
            self.source = collector.source
            self.bytes_read, self.bytes_inspected = collector.bytes_read, collector.bytes_inspected
            self.reasons = tuple(collector.partial_reasons)
            if collector.source_manifest is not None:
                self.sources = tuple(dict(row) for row in collector.source_manifest.result())

    def emit(self, writer: Callable[[], bool]) -> bool:
        identity = getattr(self.findings.current, "identity", None)
        if identity is None:
            raise ValueError("Portainer completed finding has no owned identity")
        with self.emission:
            with self.admission:
                if self.sealed or self.closed or self.stopped() or self.error is not None:
                    return False
                self.check_writer()
            written = writer()
            if type(written) is not bool:
                raise TypeError("Portainer output acknowledgement must be Boolean")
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


class _Manifest(SourceManifest):
    """Observe legacy Portainer producers without altering their source contracts."""

    def __init__(self, progress: Callable[[], None]) -> None:
        super().__init__()
        self.pending: dict[str, int] = {}
        self.progress = progress

    def declare(self, source: str, *, implemented: bool = True) -> None:
        super().declare(source, implemented=implemented)
        self.progress()

    def request(self, source: str, *, implemented: bool = True, scope: str | None = None) -> None:
        self.pending[source] = self.pending.get(source, 0) + 1
        super().request(source, implemented=implemented, scope=scope)
        self.progress()

    def read(self, source: str, count: int = 1) -> None:
        super().read(source, count)
        self.progress()

    def finish(self, source: str, *, complete: bool, denied: bool = False, unsupported: bool = False) -> None:
        super().finish(source, complete=complete, denied=denied, unsupported=unsupported)
        self.pending[source] = max(0, self.pending.get(source, 0) - 1)
        self.progress()

    def result(self) -> list[dict[str, Any]]:
        rows = super().result()
        for row in rows:
            if self.pending.get(row["id"]):
                row["complete"] = False
        return rows


class _Collector(DiscoveryCollector):
    def __init__(self, ctx: Any, record: Mapping[str, Any], capsule: Capsule) -> None:
        self.capsule = capsule
        super().__init__("portainer", _Context(ctx, capsule), record)
        self._spool = self.findings = capsule.findings
        self.source_manifest = _Manifest(self.checkpoint_progress)
        self.checkpoint_progress()

    def checkpoint_progress(self) -> None:
        self.capsule.progress(self)

    def partial(self, source: Any, reason: str) -> None:
        super().partial(source, reason)
        self.checkpoint_progress()

    def charge(self, length: int) -> bool:
        result = super().charge(length)
        self.checkpoint_progress()
        return result

    def add(self, path: Any, value: Any, **kwargs: Any) -> bool:
        try:
            return super().add(path, value, **kwargs)
        finally:
            self.checkpoint_progress()

    def result(self) -> dict[str, Any]:
        self.checkpoint_progress()
        if self.capsule.error is not None:
            super().partial("portainer/checkpoint", self.capsule.error_reason or "checkpoint_failure")
        return super().result()


def build_collector(ctx: Any, record: Mapping[str, Any], panel: Mapping[str, Any]) -> DiscoveryCollector:
    publisher = getattr(ctx, "publish_completed_frontier", None)
    opener = getattr(ctx, "open_completed_data_checkpoint", None)
    if not callable(publisher) or not callable(opener) or record.get("is_portainer") is not True:
        return DiscoveryCollector("portainer", ctx, record)
    if getattr(ctx.args, "output_format", "txt") == "txt" and not callable(getattr(ctx, "live_emit_ack", None)):
        return DiscoveryCollector("portainer", ctx, record)
    payload = {key: value for key, value in record.items() if key in _METADATA}
    ui = record.get("ui")
    payload["ui"] = (
        {key: value for key, value in ui.items() if key in {"endpoint", "version", "auth_required"}}
        if isinstance(ui, Mapping)
        else {}
    )
    payload.update(
        host=ctx.host, port=ctx.port, module="portainer", service="portainer", **{PRIVATE_CONTEXT: uuid.uuid4().hex}
    )
    if not publisher(payload):
        return DiscoveryCollector("portainer", ctx, record)
    capsule = opener(payload, lambda stopped: Capsule(payload, lambda: actor_digest(ctx, panel), stopped))
    return (
        _Collector(ctx, record, capsule)
        if isinstance(capsule, Capsule)
        else DiscoveryCollector("portainer", ctx, record)
    )


def materialize_checkpoint(resource: Any, record: AuditRecord, output_format: str) -> AuditRecord:
    if not isinstance(resource, Capsule) or record.extra.get(PRIVATE_CONTEXT) != resource.context:
        raise ValueError("Portainer checkpoint invocation context mismatch")
    payload = record.to_dict()
    if any(
        type(payload.get(key)) is not type(value) or payload.get(key) != value for key, value in resource.proof.items()
    ):
        raise ValueError("Portainer checkpoint target/access proof mismatch")
    resource.seal()
    reasons = [*resource.reasons, "discovery: cancelled"]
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
    if resource.error is not None:
        reasons.append("portainer/checkpoint: " + (resource.error_reason or "checkpoint_failure"))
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
    return AuditRecord.from_mapping(payload, module="portainer", service=record.service)


def close_checkpoint(resource: Any) -> None:
    if isinstance(resource, Capsule):
        resource.close()
