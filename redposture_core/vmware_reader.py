"""Owned, disk-backed JSON reads for VMware discovery API responses."""

from __future__ import annotations

import time
import zlib
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .clients.http_api import HttpResponse
from .clients.http_session import HttpSessionPool
from .discovery_json import DiskJSONDocument
from .discovery_mapping import DiskObjectStore
from .discovery_values import DiskBackedText


class _UniqueDocument(DiskJSONDocument):
    def _put(self, path: Any, value: Any) -> None:
        if path:
            parent = self._containers[path[:-1]]
            if isinstance(parent, Mapping):
                try:
                    duplicate = path[-1] in parent
                except (OSError, TimeoutError):
                    store = self._store
                    if isinstance(store, DiskObjectStore):
                        attach = store.attach_partial
                        if getattr(parent, "reference_owner", None) is store:
                            attach(parent, path[-1], value)
                    raise
                if duplicate:
                    raise ValueError("duplicate_json_field")
        super()._put(path, value)


@dataclass(frozen=True)
class JsonRead:
    response: HttpResponse
    value: Any
    complete: bool
    error: str | None


def read_json_document(
    pool: HttpSessionPool,
    url: str,
    *,
    headers: Mapping[str, str] | None,
    timeout: float,
    deadline: float | None,
) -> JsonRead:
    document = _UniqueDocument(deadline=deadline)
    inflater: Any = None
    status = 0
    failure: str | None = None

    def on_response(code: int, response_headers: Mapping[str, str]) -> None:
        nonlocal status, inflater
        status = code
        encoding = next((str(v) for k, v in response_headers.items() if k.lower() == "content-encoding"), "")
        if encoding.lower() == "gzip":
            inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif encoding.lower() not in {"", "identity"}:
            raise ValueError("unsupported_content_encoding")

    def on_chunk(chunk: bytes) -> None:
        if status != 200:
            return
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("time_budget")
        if inflater is None:
            document.feed(chunk)
            return
        pending = chunk
        while pending:
            output = inflater.decompress(pending, 65_536)
            if output:
                document.feed(output)
            pending = inflater.unconsumed_tail
        if inflater.unused_data:
            raise ValueError("trailing_gzip_data")

    try:
        response = pool.request_stream(
            "GET",
            url,
            headers=headers,
            on_chunk=on_chunk,
            on_response=on_response,
            timeout=timeout,
            deadline=deadline,
            allow_cross_origin_redirects=False,
            preserve_authorization_on_cross_origin=False,
            stream_response_body=True,
            follow_redirects_enabled=False,
        )
        if response.error or response.truncated:
            failure = (
                "time_budget" if deadline is not None and time.monotonic() >= deadline else "incomplete_api_response"
            )
        elif status != 200:
            failure = f"http_status_{status}"
        elif inflater is not None and not inflater.eof:
            failure = "incomplete_gzip"
        if failure is None:
            try:
                value = document.finish()
                return JsonRead(response, value, True, None)
            except (ValueError, UnicodeError, OSError, TimeoutError):
                failure = "invalid_or_incomplete_json"
        value = document.partial_value()
        return JsonRead(response, value, False, failure)
    finally:
        document.close()


def small_identity(value: Mapping[str, Any], names: tuple[str, ...]) -> dict[str, Any]:
    """Project bounded identity fields while preserving the full source on disk."""
    result = {}
    for name in names:
        field = value.get(name)
        if isinstance(field, DiskBackedText):
            field = None
        result[name] = field
    return result
