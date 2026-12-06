"""Bounded per-probe evidence; availability never establishes product absence."""

from __future__ import annotations

from collections import deque
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .clients.foreign_protocol import completed_foreign_protocol
from .clients.transport import classify_failure_reason

UNAVAILABLE_REASONS = frozenset(
    {
        "connection_refused",
        "connection_timeout",
        "dns_failure",
        "network_unreachable",
        "connection_interrupted",
        "proxy_authentication_required",
        "proxy_denied",
        "tls_verification_failed",
        "tls_client_certificate_required",
        "local_resource_exhausted",
    }
)


def failure_kind(error: str, status: int = 0) -> str:
    text = error.lower().replace("_", " ")
    if any(
        marker in text
        for marker in (
            "can't assign requested address",
            "cannot assign requested address",
            "too many open files",
            "no buffer space available",
        )
    ):
        return "local_resource_exhausted"
    reason = classify_failure_reason(error)
    if any(token in text for token in ("wrong version number", "protocol mismatch", "foreign protocol response")):
        return "protocol_mismatch"
    if "certificate required" in text:
        return "tls_client_certificate_required"
    if reason == "tls" or "certificate verify failed" in text:
        return "tls_verification_failed"
    if reason in {"refused", "timeout", "dns", "network", "reset"}:
        return {
            "refused": "connection_refused",
            "timeout": "connection_timeout",
            "dns": "dns_failure",
            "network": "network_unreachable",
            "reset": "connection_interrupted",
        }[reason]
    if "unexpected eof" in text or "eof occurred in violation" in text or text.strip() in {"eof", "end of file"}:
        return "connection_interrupted"
    if status == 407 or "http status 407" in text or "proxy authentication" in text:
        return "proxy_authentication_required"
    if "socks" in text and any(token in text for token in ("denied", "not allowed", "refused")):
        return "proxy_denied"
    if status in {401, 403} or any(token in text for token in ("http status 401", "http status 403")):
        return "access_denied"
    if status == 429 or "http status 429" in text:
        return "rate_limited"
    return "response_incomplete" if error else "identity_unconfirmed"


class HttpDetectionDiagnostics:
    """Keep the last eight attempts and aggregate every attempt, without bodies."""

    def __init__(self) -> None:
        self.attempts = 0
        self.all_unavailable = True
        self.foreign_seen = False
        self.foreign_attempts = 0
        self.all_foreign = True
        self.last: deque[dict[str, Any]] = deque(maxlen=8)

    def observe(self, endpoint: str, response: Any) -> None:
        error = str(getattr(response, "error", None) or "")
        status = int(getattr(response, "status", 0))
        category = failure_kind(error, status)
        protocol = completed_foreign_protocol(response)
        foreign = protocol is not None
        self.foreign_seen |= foreign
        self.foreign_attempts += int(foreign)
        self.all_foreign &= foreign
        if foreign:
            category = "foreign_protocol"
        if getattr(response, "truncated", False):
            category = "response_truncated"
        elif getattr(response, "redirected", False):
            category = "redirected_identity_unconfirmed"
        self.attempts += 1
        self.all_unavailable &= status == 0 and category in UNAVAILABLE_REASONS or status == 407
        parsed = urlsplit(endpoint)
        # Diagnostics need route identity, never request headers, userinfo or bodies.
        authority = parsed.netloc.rsplit("@", 1)[-1]
        self.last.append(
            {
                "endpoint": urlunsplit((parsed.scheme, authority, parsed.path, "", "")),
                "stage": "detect",
                "http_status": status,
                "category": category,
                **({"error": error} if error else {}),
                **({"foreign_protocol": protocol} if foreign else {}),
            }
        )

    def merge(self, other: HttpDetectionDiagnostics) -> None:
        """Include every attempt across schemes, retaining only bounded detail."""
        self.attempts += other.attempts
        self.all_unavailable &= other.all_unavailable
        self.foreign_seen |= other.foreign_seen
        self.foreign_attempts += other.foreign_attempts
        self.all_foreign &= other.all_foreign
        self.last.extend(other.last)

    def payload(self) -> dict[str, Any]:
        return {
            "attempts": self.attempts,
            "all_unavailable": bool(self.attempts and self.all_unavailable),
            "dropped_attempts": max(0, self.attempts - len(self.last)),
            "last_attempts": list(self.last),
            "foreign_protocol_only": self.foreign_seen and self.all_foreign,
            "foreign_protocol_seen": self.foreign_seen,
            "foreign_protocol_attempts": self.foreign_attempts,
        }

    def attach(self, result: Any) -> Any:
        if (
            isinstance(result, dict)
            and self.attempts
            and result.get("status") in {"transport_failure", "probable", "unverified", "unknown", "fail"}
        ):
            result = {**result, "detection_diagnostics": self.payload()}
        return result
