"""Bounded, target-bound failure proof passed to one sync continuation."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from itertools import islice
from typing import Any

from .audit_models import AuditRecord
from .detect_failures import DetectFailureEvidence

_KINDS = (
    "timeout",
    "foreign_protocol",
    "tls_verification",
    "tls_failure",
    "connection_failure",
    "http_framing",
    "opaque",
    "http_response",
    "server_response",
)
_COUNT_CAP = 2**31 - 1
_ENTRY_CAP = 8


def _bounded_counts(values: Any, keys: Any = None) -> tuple[tuple[str, int], ...]:
    if not isinstance(values, dict):
        return ()
    result = []
    for key in keys if keys is not None else islice(values, _ENTRY_CAP):
        if not isinstance(key, str) or not key or len(key) > 128:
            continue
        value = values.get(key)
        if type(value) is int and value > 0:
            result.append((key, min(value, _COUNT_CAP)))
        if keys is None and len(result) >= _ENTRY_CAP:
            break
    return tuple(result)


@dataclass(frozen=True)
class DetectFailureSnapshot:
    module: str
    counts: tuple[tuple[str, int], ...] = ()
    operations: tuple[tuple[str, int], ...] = ()
    opaque_reasons: tuple[str, ...] = ()

    @classmethod
    def capture(cls, evidence: DetectFailureEvidence | None) -> DetectFailureSnapshot | None:
        if evidence is None or not (evidence.counts or evidence.opaque_reasons):
            return None
        return cls(
            evidence.module,
            _bounded_counts(evidence.counts, _KINDS),
            _bounded_counts(evidence.operations),
            tuple(sorted(evidence.opaque_reasons)[:_ENTRY_CAP]),
        )

    @classmethod
    def from_record(cls, record: AuditRecord) -> DetectFailureSnapshot | None:
        # Optional provenance must not impose a new record shape on custom
        # adapters or lightweight legacy callers without typed evidence.
        if not isinstance(record, AuditRecord):
            return None
        value = record.extra.get("detect_retry_evidence")
        if (
            not isinstance(record.module, str)
            or not isinstance(value, dict)
            or value.get("source") != "typed_transport_failures"
            or value.get("module") != record.module
        ):
            return None
        reasons = value.get("opaque_reasons", ())
        reasons = (
            tuple(reason for reason in reasons[:_ENTRY_CAP] if isinstance(reason, str) and len(reason) <= 128)
            if isinstance(reasons, (list, tuple))
            else ()
        )
        # Older typed records may represent incompleteness without reasons.
        if value.get("observation_complete") is not True and not reasons:
            reasons = ("prior_detection_incomplete",)
        counts = _bounded_counts(value.get("counts"), _KINDS)
        if value.get("timeout_seen") is True and not dict(counts).get("timeout"):
            counts = (("timeout", 1), *counts)
        return cls(record.module, counts, _bounded_counts(value.get("operations")), reasons)

    def merge(self, other: DetectFailureSnapshot | None) -> DetectFailureSnapshot:
        if other is None or other.module != self.module:
            return self
        counts = Counter(dict(self.counts))
        counts.update(dict(other.counts))
        operations = Counter(dict(self.operations))
        operations.update(dict(other.operations))
        reasons = set(self.opaque_reasons) | set(other.opaque_reasons)
        return DetectFailureSnapshot(
            self.module,
            _bounded_counts(counts, _KINDS),
            _bounded_counts(operations),
            tuple(sorted(reasons)[:_ENTRY_CAP]),
        )

    def attach(self, record: AuditRecord) -> AuditRecord:
        if record.module != self.module:
            return record
        combined = self.merge(self.from_record(record))
        return DetectFailureEvidence(
            self.module,
            Counter(dict(combined.counts)),
            Counter(dict(combined.operations)),
            set(combined.opaque_reasons),
        ).attach(record)


@dataclass(frozen=True)
class DetectFallback:
    """Private scheduler value; never an AuditRecord or public Scan row."""

    module: str
    host: str
    port: int
    target: Any
    failures: DetectFailureSnapshot
    started_at: float | None = None

    def matches(self, module: str | None, host: str, port: int, target: Any) -> bool:
        return self.module == module and self.host == str(host) and self.port == int(port) and self.target is target

    def attach(self, record: AuditRecord, *, target: Any) -> AuditRecord:
        return self.failures.attach(record) if self.matches(record.module, record.host, record.port, target) else record
