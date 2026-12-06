"""Typed response handling for small inventory documents."""

from __future__ import annotations

import json
import re
from typing import Any

from ..clients.http_session import HttpResponse

_VERSION = re.compile(r"[vV]?[0-9]{1,5}(?:\.[0-9]{1,8}){1,4}(?:[-+][A-Za-z0-9.-]{1,40})?\Z")


def clean_auth_response(response: HttpResponse | None) -> bool:
    """Credential evidence must be complete and from the requested API route."""
    return (
        response is not None
        and not response.error
        and not response.truncated
        and not getattr(response, "redirected", False)
    )


def read_document(response: HttpResponse) -> dict[str, Any]:
    if not clean_auth_response(response) or response.status != 200:
        return {}
    try:
        document = json.loads(response.body)
    except (ValueError, RecursionError):
        return {}
    return document if isinstance(document, dict) else {}


def version_text(value: Any) -> str | None:
    return value if isinstance(value, str) and _VERSION.fullmatch(value) else None


def permission(response: HttpResponse, observed: bool) -> str:
    if not clean_auth_response(response):
        return "unknown"
    if response.status in (401, 403):
        return "denied"
    return "allowed" if response.status == 200 and observed else "unknown"


def record_auth_required(result: dict[str, Any], required: bool | None, *, source: str) -> None:
    """Retain source-scoped anonymous evidence; any protected gate takes precedence.

    False means an operational read succeeded without credentials, not that every
    route of the service is public. Callers must establish product identity first.
    """
    if result.get("status") != "identified" or required is None or result.get("auth_required") is True:
        return
    if required is False and result.get("auth_required") is False:
        return
    result["auth_required"] = required
    result["auth_required_evidence"] = {
        "source": source,
        "reason": "anonymous_access_denied" if required else "anonymous_operational_read",
    }


def observe_anonymous_access(
    result: dict[str, Any],
    response: HttpResponse | None,
    *,
    source: str,
    operational_read: bool = False,
    authentication_denied: bool = False,
) -> None:
    """Record only clean anonymous responses, separately from credential verdicts."""
    if response is None or response.error or response.truncated or getattr(response, "redirected", False):
        return
    if response.status in (401, 403) or (response.status == 200 and authentication_denied):
        record_auth_required(result, True, source=source)
    elif response.status == 200 and operational_read:
        record_auth_required(result, False, source=source)
