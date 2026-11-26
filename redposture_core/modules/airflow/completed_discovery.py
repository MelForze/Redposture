"""Airflow-owned finding leases across command coordinator cancellation."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
import uuid
from collections.abc import Callable, Mapping
from typing import Any

from ...audit_models import AuditRecord
from ...discovery_occurrences import OccurrenceRegistry
from ...discovery_values import iter_json_chunks
from ...http_headers import merge_custom_http_headers
from ...scheduler import NestedSchedulerCancelled
from ...stage_runtime import _copy_completed_frontier_metadata

PRIVATE_CONTEXT = "_airflow_completed_discovery_context"
_PROOF = (
    "host",
    "port",
    "module",
    "service",
    "status",
    "is_airflow",
    "detection_status",
    "api_generation",
    "api_endpoint",
    "auth_required",
    "provided_credentials_ok",
    "credential_state",
)
_METADATA = frozenset(
    (
        *_PROOF,
        "version",
        "anonymous_dags_allowed",
        "dags_allowed",
        "keys_allowed",
        "connections_allowed",
        "auth_method",
        "http_auth_context",
        "credential_verification_status",
        "credential_verification_reason",
        "credential_proof_surface",
        "credential_results",
        "credential_password",
        "credential_capabilities",
        "request_capabilities",
        "default_credentials",
        "discover_requested",
        "provided_username",
        "provided_password",
    )
)


def actor_digest(ctx: Any, client: Any, generation: str) -> str:
    credential = ctx.credential
    proxy = getattr(ctx.args, "_proxy_config", getattr(ctx.args, "proxy", None))
    state = getattr(ctx, "lifecycle_state", None)
    descriptor = (
        str(ctx.host),
        int(ctx.port),
        generation,
        id(client),
        id(getattr(client, "_pool", None)),
        id(state),
        getattr(getattr(client, "_pool", None), "_closed", None),
        *(
            getattr(client, name, None)
            for name in ("scheme", "host", "port", "base_path", "basic_user", "basic_password", "bearer_token")
        ),
        *(getattr(credential, name, None) for name in ("username", "password", "token", "source")),
        *(getattr(ctx.args, name, None) for name in ("dag", "dagsource", "key", "connection")),
        proxy if isinstance(proxy, str) else getattr(proxy, "raw_url", None),
        dict(sorted(merge_custom_http_headers({}).items())),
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
            self.current.identity = kwargs.get("identity")
            return result

    def mark_emitted(self, detector: str, fingerprint: str) -> None:
        # Legacy callbacks have no output acknowledgement. Only Capsule.emit
        # can certify an atomic complete sink operation for saved cancellation.
        pass

    def finish(self) -> None:
        with self.capsule.admission:
            super().finish()


class Capsule:
    def __init__(self, payload: Mapping[str, Any], verify: Callable[[], str], stopped: Callable[[], bool]) -> None:
        self.context = payload[PRIVATE_CONTEXT]
        self.proof = {key: payload.get(key) for key in _PROOF}
        self.verify, self.digest, self.stopped = verify, verify(), stopped
        self.admission, self.emission = threading.RLock(), threading.Lock()
        self.sealed = self.closed = False
        self.error: str | None = None
        self.written_supplement: tuple[str, str] | None = None
        self.findings = _Findings(self)
        self.source_rows: tuple[dict[str, Any], ...] = ()
        self.reasons: tuple[str, ...] = ()
        self.bytes_scanned = 0

    def check_writer(self) -> None:
        if self.sealed or self.closed or self.stopped():
            raise NestedSchedulerCancelled("Airflow discovery checkpoint sealed")
        if self.verify() != self.digest:
            raise ValueError("Airflow discovery actor/origin/lifecycle changed")

    def sources(self, rows: list[dict[str, Any]], *, pending: str | None = None) -> None:
        with self.admission:
            if self.sealed or self.closed or self.stopped():
                return
            self.check_writer()
            copied = []
            for row in rows:
                row = dict(row)
                if row["id"] == pending:
                    row["complete"] = False
                copied.append(row)
            self.source_rows = tuple(copied)

    def progress(self, reasons: list[str], bytes_scanned: int) -> None:
        with self.admission:
            if not self.sealed and not self.closed and not self.stopped():
                self.check_writer()
                self.reasons, self.bytes_scanned = tuple(reasons), bytes_scanned

    def emit(self, writer: Callable[[], bool]) -> bool:
        identity = getattr(self.findings.current, "identity", None)
        if identity is None:
            raise ValueError("Airflow completed finding has no owned identity")
        with self.emission:
            with self.admission:
                if self.sealed or self.closed or self.stopped() or self.error is not None:
                    return False
                self.check_writer()
            written = writer()
            if type(written) is not bool:
                raise TypeError("Airflow output acknowledgement must be Boolean")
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


def open_checkpoint(ctx: Any, record: Mapping[str, Any], client: Any, generation: str) -> Capsule | None:
    publisher = getattr(ctx, "publish_completed_frontier", None)
    opener = getattr(ctx, "open_completed_data_checkpoint", None)
    if not callable(publisher) or not callable(opener) or record.get("is_airflow") is not True:
        return None
    if getattr(ctx.args, "output_format", "txt") == "txt" and not callable(getattr(ctx, "live_emit_ack", None)):
        return None
    payload = _copy_completed_frontier_metadata({key: value for key, value in record.items() if key in _METADATA})
    payload.update(
        host=str(ctx.host),
        port=int(ctx.port),
        module="airflow",
        service="airflow",
        **{PRIVATE_CONTEXT: uuid.uuid4().hex},
    )
    if not publisher(payload):
        return None
    capsule = opener(payload, lambda stopped: Capsule(payload, lambda: actor_digest(ctx, client, generation), stopped))
    return capsule if isinstance(capsule, Capsule) else None


def materialize_checkpoint(resource: Any, record: AuditRecord, output_format: str) -> AuditRecord:
    if not isinstance(resource, Capsule) or record.extra.get(PRIVATE_CONTEXT) != resource.context:
        raise ValueError("Airflow checkpoint invocation context mismatch")
    payload = record.to_dict()
    if any(
        type(payload.get(key)) is not type(value) or payload.get(key) != value for key, value in resource.proof.items()
    ):
        raise ValueError("Airflow checkpoint target/access proof mismatch")
    resource.seal()
    findings: OccurrenceRegistry = resource.findings
    if resource.written_supplement is not None:
        findings = OccurrenceRegistry()
        for finding, written in resource.findings.iter_with_emission():
            identity = ("value", finding["fingerprint"])
            for location in finding["locations"]:
                findings.add(
                    finding,
                    identity=identity,
                    location=location,
                    emitted=written or identity == resource.written_supplement,
                    merge_emission=True,
                )
        findings.finish()
    reasons = [*resource.reasons, "cancelled"]
    if resource.error is not None:
        reasons.append("checkpoint:storage_failure")
        payload["data_checkpoint_error"] = resource.error
    payload.update(
        partial=True,
        cancelled=True,
        discover_requested=True,
        discover_report={
            "status": "partial",
            "api_generation": payload.get("api_generation"),
            "findings": findings,
            "finding_count": len(findings),
            "sources": list(resource.source_rows),
            "partial_reasons": reasons,
            "bytes_scanned": resource.bytes_scanned,
            "emitted_fingerprints": findings.emitted_fingerprints(),
        },
    )
    if output_format == "txt":
        payload["_discover_findings_streamed"] = True
    return AuditRecord.from_mapping(payload, module="airflow", service=record.service)


def close_checkpoint(resource: Any) -> None:
    if isinstance(resource, Capsule):
        resource.close()
