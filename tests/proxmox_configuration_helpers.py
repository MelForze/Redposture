"""Explicit new global sources for inherited, raw-request-only PVE fixtures."""

from __future__ import annotations

from typing import Any

from redposture_core.clients.http_api import HttpResponse


class EmptyGlobalConfigurationPool:
    def __init__(self, **_kwargs: Any) -> None:
        self._closed = False

    def request_stream(self, method: str, url: str, *, on_response: Any, on_chunk: Any, **kwargs: Any) -> HttpResponse:
        path = url.split("/api2/json", 1)[1]
        assert method == "GET" and path in {"/storage", "/access/domains"}
        assert kwargs["follow_redirects_enabled"] is False
        on_response(200, {})
        on_chunk(b'{"data":[]}')
        return HttpResponse(200, b"", {})

    def close(self) -> None:
        self._closed = True
