"""Conservative per-detector provenance for registered single-attempt HTTP reads.

It does not intercept transports or infer missing internal attempt evidence.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field, replace
from typing import Any

from .audit_models import AuditRecord
from .detect_diagnostics import HttpDetectionDiagnostics

_HTTP_ONLY = frozenset({"grafana", "qdrant", "docker-registry", "harbor", "nexus"})
_FAILED = frozenset({"transport_failure", "probable", "unverified", "unknown", "fail"})


@dataclass
class DetectionCapture:
    registry: Mapping[Callable[..., Any], Any]
    diagnostics: HttpDetectionDiagnostics = field(default_factory=HttpDetectionDiagnostics)
    opaque: set[str] = field(default_factory=set)

    def incomplete(self, reason: str) -> None:
        # Only internal, fixed reason identifiers; never raw headers or values.
        if len(self.opaque) < 8:
            self.opaque.add(reason)

    def attach(self, value: Any) -> Any:
        status = (
            value.status if isinstance(value, AuditRecord) else value.get("status") if isinstance(value, dict) else None
        )
        if status not in _FAILED or not (self.diagnostics.attempts or self.opaque):
            return value
        evidence = self.diagnostics.payload()
        evidence.update(
            observation_kind="registered_http_reads",
            observation_complete=not bool(self.opaque),
            opaque_reasons=sorted(self.opaque),
        )
        if self.opaque:
            evidence["foreign_protocol_only"] = False
            evidence["all_unavailable"] = False
        if isinstance(value, AuditRecord):
            return replace(value, extra={**value.extra, "detection_diagnostics": evidence})
        return {**value, "detection_diagnostics": evidence}


_CURRENT: ContextVar[DetectionCapture | None] = ContextVar("detect_http_evidence", default=None)


@contextmanager
def capture_detector(module: str, registry: Mapping[Callable[..., Any], Any]) -> Iterator[DetectionCapture | None]:
    if module not in _HTTP_ONLY:
        yield None
        return
    capture = DetectionCapture(registry)
    token = _CURRENT.set(capture)
    try:
        yield capture
    finally:
        _CURRENT.reset(token)


def opaque_step(reason: str) -> None:
    capture = _CURRENT.get()
    if capture is not None:
        capture.incomplete(reason)


def observe_call(function: Callable[..., Any]) -> None:
    capture = _CURRENT.get()
    if capture is None:
        return
    unbound = getattr(function, "__func__", None)
    try:
        known = function in capture.registry or unbound is not None and unbound in capture.registry
    except TypeError:
        known = False
    if not known:
        capture.incomplete("opaque_helper")


def _retries(client: Any) -> int | None:
    if client is None:
        return 0
    try:
        return int(client.stats()["retries"])
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


@contextmanager
def observe_read(
    pool: Any,
    url: str,
    options: Mapping[str, Any],
    *,
    trusted: bool,
    http: Any = None,
) -> Iterator[Callable[[Any], None]]:
    capture = _CURRENT.get()
    if capture is None:
        yield lambda _response: None
        return
    if not trusted:
        capture.incomplete("opaque_http_client")
    if trusted:
        configured = options.get("retries")
        if configured is None:
            configured = getattr(pool, "default_retries", None)
        try:
            if configured is None or int(configured) != 0:
                capture.incomplete("possible_internal_retries")
        except (TypeError, ValueError):
            capture.incomplete("unknown_retry_policy")
        before = (_retries(pool), _retries(http))
    else:
        # Do not call extra methods/properties on unknown clients.
        before = (None, None)
    response: list[Any] = []

    def received(value: Any) -> None:
        response.append(value)

    try:
        yield received
    finally:
        after = (_retries(pool), _retries(http)) if trusted else before
        if None in before or None in after or before != after:
            capture.incomplete("unobserved_internal_attempts")
        if len(response) != 1 or not hasattr(response[0], "status"):
            capture.incomplete("incomplete_http_read")
        else:
            value = response[0]
            # A redirect can hide other responses inside this logical read.
            # Partial framing likewise never establishes a terminal proof.
            if getattr(value, "redirected", False) or getattr(value, "truncated", False):
                capture.incomplete("multi_or_partial_response")
            capture.diagnostics.observe(url, value)


def attach_capture(value: Any, capture: DetectionCapture | None) -> Any:
    return value if capture is None else capture.attach(value)
