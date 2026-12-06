"""Bounded typed transport evidence for timeout recovery, never peer text.

Opaque/custom transports keep the previous conservative compatibility policy.
Only explicitly instrumented detect paths opt in. Driver-internal attempts
remain incomplete even when the SDK exposes a typed final timeout.
"""

from __future__ import annotations

import errno
import http.client
import ssl
import sys
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace

from .audit_models import AuditRecord
from .clients.foreign_protocol import exception_protocol_evidence

_MODULES = frozenset({"docker", "zookeeper", "keeper", "postgres", "kafka", "mongodb", "clickhouse"})


def _sdk_exception_kind(error: BaseException) -> str | None:
    # Inspect already-loaded SDK classes; detection must not import optional
    # drivers merely to classify an unrelated socket error.
    mongo = sys.modules.get("pymongo.errors")
    mongo_base = getattr(mongo, "PyMongoError", None)
    if isinstance(mongo_base, type) and isinstance(error, mongo_base):
        if getattr(error, "timeout", False) is True:
            return "timeout"
        operation = getattr(mongo, "OperationFailure", None)
        return "server_response" if isinstance(operation, type) and isinstance(error, operation) else "opaque"
    clickhouse = sys.modules.get("clickhouse_driver.errors")
    for name, kind in (
        ("SocketTimeoutError", "timeout"),
        ("NetworkError", "connection_failure"),
        ("ServerException", "server_response"),
    ):
        candidate = getattr(clickhouse, name, None)
        if isinstance(candidate, type) and isinstance(error, candidate):
            return kind
    return None


def _exception_kind(error: BaseException) -> str:
    pending = [error]
    seen: set[int] = set()
    known = []
    while pending and len(seen) < 32:
        item = pending.pop()
        if id(item) in seen:
            continue
        seen.add(id(item))
        sdk_kind = _sdk_exception_kind(item)
        if (
            isinstance(item, TimeoutError)
            or isinstance(item, OSError)
            and item.errno == errno.ETIMEDOUT
            or sdk_kind == "timeout"
        ):
            return "timeout"
        if exception_protocol_evidence(item):
            known.append("foreign_protocol")
        elif isinstance(item, ssl.SSLCertVerificationError):
            known.append("tls_verification")
        elif isinstance(item, ssl.SSLError):
            known.append("tls_failure")
        elif isinstance(
            item, (ConnectionRefusedError, ConnectionResetError, ConnectionAbortedError, BrokenPipeError)
        ) or (isinstance(item, OSError) and item.errno is not None):
            known.append("connection_failure")
        elif isinstance(item, http.client.HTTPException):
            known.append("http_framing")
        elif sdk_kind is not None:
            known.append(sdk_kind)
        if item.__cause__ is not None:
            pending.append(item.__cause__)
    # The SSL error is the mechanism; the verified target reply explains it.
    return "foreign_protocol" if "foreign_protocol" in known else known[-1] if known else "opaque"


@dataclass
class DetectFailureEvidence:
    module: str
    counts: Counter[str] = field(default_factory=Counter)
    operations: Counter[str] = field(default_factory=Counter)
    opaque_reasons: set[str] = field(default_factory=set)

    def observe(self, error: BaseException, operation: str, *, http_response: bool = False) -> None:
        kind = (
            "timeout"
            if http_response and getattr(error, "status", None) in {408, 504}
            else "http_response"
            if http_response
            else _exception_kind(error)
        )
        self.counts[kind] += 1
        # All callers provide fixed internal operation identifiers.
        if operation in self.operations or len(self.operations) < 8:
            self.operations[operation] += 1

    def attach(self, record: AuditRecord) -> AuditRecord:
        if not self.counts and not self.opaque_reasons:
            return record
        # A non-timeout HTTP status does not establish how a legacy adapter
        # interpreted its body or a gateway's failure. Keep that recovery
        # policy unless an actual timeout was observed independently.
        complete = not (self.counts["opaque"] or self.counts["http_response"] or self.opaque_reasons)
        # Do not claim visibility of later fingerprint/auth/data operations.
        if any(
            record.extra.get(key)
            for key in ("is_docker", "is_zookeeper", "is_postgres", "is_kafka", "is_mongodb", "is_clickhouse")
        ):
            complete = False
        evidence = dict(
            source="typed_transport_failures",
            module=self.module,
            timeout_seen=bool(self.counts["timeout"]),
            observation_complete=complete,
            counts=dict(self.counts),
            operations=dict(self.operations),
            opaque_reasons=sorted(self.opaque_reasons),
        )
        return replace(record, extra={**record.extra, "detect_retry_evidence": evidence})


_CURRENT: ContextVar[DetectFailureEvidence | None] = ContextVar("typed_detect_failure_evidence", default=None)


@contextmanager
def detect_failure_scope(module: str) -> Iterator[DetectFailureEvidence | None]:
    evidence = DetectFailureEvidence(module) if module in _MODULES else None
    token = _CURRENT.set(evidence)
    try:
        yield evidence
    finally:
        _CURRENT.reset(token)


def note_detection_failure(error: BaseException, *, operation: str, http_response: bool = False) -> None:
    evidence = _CURRENT.get()
    if evidence is not None:
        evidence.observe(error, operation, http_response=http_response)


def mark_detection_failure_incomplete(reason: str) -> None:
    evidence = _CURRENT.get()
    if evidence is not None and len(evidence.opaque_reasons) < 8:
        evidence.opaque_reasons.add(reason)


def structured_timeout_seen(record: AuditRecord) -> bool | None:
    evidence = record.extra.get("detect_retry_evidence")
    if (
        not isinstance(evidence, dict)
        or evidence.get("source") != "typed_transport_failures"
        or evidence.get("module") != record.module
        or record.module not in _MODULES
    ):
        return None
    if evidence.get("timeout_seen") is True:
        return True
    if evidence.get("observation_complete") is True:
        return False
    return None


def structured_operational_failure(record: AuditRecord) -> bool | None:
    evidence = record.extra.get("detect_retry_evidence")
    if (
        not isinstance(evidence, dict)
        or evidence.get("source") != "typed_transport_failures"
        or evidence.get("module") != record.module
        or record.module not in _MODULES
    ):
        return None
    counts = evidence.get("counts")
    if not isinstance(counts, dict):
        return None
    for kind in ("timeout", "connection_failure", "http_framing", "tls_failure", "tls_verification", "opaque"):
        if isinstance(counts.get(kind), int) and counts[kind] > 0:
            return True
    return None
