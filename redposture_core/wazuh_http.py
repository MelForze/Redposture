"""Response decoding and request headers shared by Wazuh's component readers."""

from __future__ import annotations

import base64
import json
from typing import Any

from .clients.http_session import HttpResponse


def basic_auth(username: str, password: str) -> dict[str, str]:
    value = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    return {"Authorization": "Basic " + value}


def read_object(response: HttpResponse) -> dict[str, Any]:
    if response.error or response.truncated or response.status != 200:
        return {}
    try:
        value = json.loads(response.body)
    except (ValueError, UnicodeDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def access_state(status: int | None, response_verified: bool) -> str:
    if response_verified:
        return "allowed"
    return "denied" if status in (401, 403) else "unknown"
