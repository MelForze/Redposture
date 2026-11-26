"""Owned Qdrant discovery responses; only proven oversized bodies are replayed."""

from __future__ import annotations

import codecs
import hashlib
import time
import urllib.parse
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from ...clients.http_api import HttpResponse
from ...discovery_json import DiskJSONDocument
from ...discovery_values import DiskBackedText, iter_json_chunks
from ...http_headers import merge_custom_http_headers
from ...scheduler import NestedSchedulerCancelled


@dataclass(frozen=True)
class ResponseReceipt:
    owner: int
    nonce: str
    pool: int
    origin: tuple[Any, ...]
    path: str
    url: str
    actor: str
    response: HttpResponse


@dataclass
class DiscoveryResponse:
    value: Any
    complete: bool
    error: str | None
    bytes_read: int
    scanned: bool = False
    scan_error: str | None = None


def request_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    return {"User-Agent": "RedPosture/1.0", "Accept": "application/json", **dict(headers or {})}


def actor_stamp(headers: Mapping[str, str] | None) -> str:
    effective = merge_custom_http_headers(request_headers(headers))
    digest = hashlib.sha256()
    for part in iter_json_chunks(sorted((k.lower(), v) for k, v in effective.items())):
        digest.update(part.encode())
    return digest.hexdigest()


def _origin(state: Any) -> tuple[Any, ...]:
    return state.scheme, state.host, state.port


def _slot(path: str, headers: Mapping[str, str] | None) -> str | None:
    if path == "/collections":
        return (
            "catalogue:selected" if headers and any(k.lower() == "api-key" for k in headers) else "catalogue:anonymous"
        )
    if path.startswith("/collections/") and path.count("/") == 2 and "?" not in path:
        return "info"
    return None


def remember(state: Any, method: str, path: str, url: str, headers: Mapping[str, str], response: HttpResponse) -> None:
    if state is None or not getattr(state, "discover_enabled", False) or method.upper() != "GET":
        return
    slot = _slot(path, headers)
    if slot is None:
        return
    state.response_receipts.pop(slot, None)
    if response.status != 200 or (slot.startswith("catalogue:") and not response.truncated):
        return
    original = urllib.parse.urlsplit(url)
    final = urllib.parse.urlsplit(response.final_url or url)
    if (original.scheme, original.netloc) != (final.scheme, final.netloc):
        return
    state.response_receipts[slot] = ResponseReceipt(
        id(state), state.reader_nonce, id(state.http), _origin(state), path, url, actor_stamp(headers), response
    )


def take(state: Any, path: str, headers: Mapping[str, str] | None) -> ResponseReceipt | None:
    slot = _slot(path, headers)
    receipt = state.response_receipts.pop(slot, None) if slot is not None else None
    if not isinstance(receipt, ResponseReceipt):
        return None
    if (
        state.closed
        or state.http is None
        or receipt.owner != id(state)
        or receipt.nonce != state.reader_nonce
        or receipt.pool != id(state.http)
        or receipt.origin != _origin(state)
        or receipt.path != path
        or receipt.actor != actor_stamp(headers)
    ):
        raise ValueError("Qdrant discovery response actor/origin/lifecycle mismatch")
    return receipt


class _StopResponse(Exception):
    pass


def decode_response(
    state: Any,
    receipt: ResponseReceipt,
    headers: Mapping[str, str] | None,
    timeout: float,
    *,
    meter: Callable[[int], bool] | None = None,
    on_complete_info: Callable[[Any], str | None] | None = None,
) -> tuple[int, DiscoveryResponse, str | None]:
    """Consume a retained response or one same-actor GET after genuine truncation.

    Required schema checks remain in the module. A completed known-type result
    may be scanned before a corrupt tail; it never counts as a complete read or
    as credential proof until transport, JSON and the complete catalogue agree.
    """
    if state.closed or state.http is None:
        raise RuntimeError("Qdrant discovery session is closed")
    if (
        receipt.owner != id(state)
        or receipt.nonce != state.reader_nonce
        or receipt.pool != id(state.http)
        or receipt.actor != actor_stamp(headers)
        or receipt.origin != _origin(state)
    ):
        raise ValueError("Qdrant discovery response actor/origin/lifecycle mismatch")
    deadline = state.discover_deadline
    document = DiskJSONDocument(deadline=deadline)
    result = DiscoveryResponse(None, False, None, 0)
    utf8 = codecs.getincrementaldecoder("utf-8")("strict")
    status = receipt.response.status
    response_headers: Mapping[str, str] = receipt.response.headers
    inflater: Any = None
    gzip_tail = b""
    failure: BaseException | None = None
    scope_failed = False

    def check() -> None:
        nonlocal scope_failed
        if state.closed:
            raise RuntimeError("Qdrant discovery session is closed")
        if (
            receipt.nonce != state.reader_nonce
            or receipt.pool != id(state.http)
            or receipt.origin != _origin(state)
            or receipt.actor != actor_stamp(headers)
        ):
            scope_failed = True
            raise ValueError("Qdrant discovery response actor/origin/lifecycle mismatch")
        if callable(state.discovery_cancelled) and state.discovery_cancelled():
            raise NestedSchedulerCancelled("Qdrant discovery cancelled")
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("discover_time")

    def maybe_scan() -> None:
        if on_complete_info is None or result.scanned:
            return
        root = document.value if document.value is not None else document._containers.get(())
        if not isinstance(root, Mapping) or document.is_open_container(("result",)) or "result" not in root:
            return
        # A known status must precede early publication. Missing optional
        # status is accepted only once the full object is closed.
        if "status" not in root and document.is_open_container(()):
            return
        if root.get("status", "ok") != "ok":
            return
        result.scanned = True
        result.scan_error = on_complete_info(root)

    def decoded(chunk: bytes) -> None:
        buffered = len(utf8.getstate()[0])
        try:
            utf8.decode(chunk)
        except UnicodeDecodeError as exc:
            prefix = max(0, exc.start - buffered)
            if prefix:
                document.feed(chunk[:prefix])
                maybe_scan()
            raise
        document.feed(chunk)
        maybe_scan()

    def decode_gzip(chunk: bytes) -> None:
        pending = chunk
        while pending:
            check()
            part = inflater.decompress(pending, 65_536)
            if part:
                decoded(part)
            pending = inflater.unconsumed_tail
        if inflater.unused_data:
            raise ValueError("trailing gzip data")

    def wire(chunk: bytes) -> None:
        nonlocal failure, gzip_tail
        check()
        if status != 200 or failure is not None:
            return
        result.bytes_read += len(chunk)
        if meter is not None and not meter(len(chunk)):
            raise TimeoutError("discover_time")
        try:
            if inflater is None:
                decoded(chunk)
            else:
                # Validate the eight-byte trailer in a separate call: zlib
                # otherwise discards this call's decoded JSON on a bad CRC.
                pending = gzip_tail + chunk
                gzip_tail = pending[-8:]
                decode_gzip(pending[:-8])
        except (ValueError, UnicodeError, OSError, zlib.error) as exc:
            failure = exc
            maybe_scan()
            raise _StopResponse from exc

    def response_ready(code: int, actual_headers: Mapping[str, str]) -> None:
        nonlocal status, response_headers, inflater
        check()
        status, response_headers = code, actual_headers
        if code in {301, 302, 303, 307, 308}:
            return
        if code != 200:
            raise _StopResponse
        encoding = next((v.lower().strip() for k, v in actual_headers.items() if k.lower() == "content-encoding"), "")
        if encoding == "gzip":
            inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif encoding not in {"", "identity"}:
            raise ValueError("unsupported_content_encoding")

    try:
        response = receipt.response
        if response.truncated:
            if not callable(getattr(state.http, "request_stream", None)):
                raise ValueError("Qdrant full response streaming unavailable")
            response = state.http.request_stream(
                "GET",
                receipt.url,
                on_response=response_ready,
                on_chunk=wire,
                headers={**request_headers(headers), "Accept-Encoding": "identity", "Connection": "close"},
                timeout=timeout,
                deadline=deadline,
                chunk_size=65_536,
                allow_cross_origin_redirects=False,
                follow_redirects_enabled=True,
                stream_response_body=True,
            )
        else:
            response_ready(response.status, response.headers)
            for offset in range(0, len(response.body), 65_536):
                wire(response.body[offset : offset + 65_536])
        check()
        if response.status != 200 or status != 200:
            raise ValueError(f"HTTP status={response.status or status}")
        if failure is not None:
            raise failure
        if inflater is not None:
            decode_gzip(gzip_tail)
        if response.error or response.truncated:
            raise OSError(response.error or "incomplete HTTP response")
        if inflater is not None and not inflater.eof:
            raise ValueError("incomplete gzip stream")
        utf8.decode(b"", final=True)
        result.value = document.finish()
        maybe_scan()
        result.complete = True
    except NestedSchedulerCancelled:
        raise
    except (ValueError, UnicodeError, OSError, TimeoutError, RuntimeError, _StopResponse, zlib.error) as exc:
        error = failure or exc
        result.error = str(error) or (f"HTTP status={status}" if status != 200 else type(error).__name__)
        result.value = (
            document.partial_value(completed_arrays_only=True) if status == 200 and not scope_failed else None
        )
        if not scope_failed:
            maybe_scan()
    finally:
        document.close()
    return status, result, result.error


def compact(value: Any) -> str | DiskBackedText:
    """Keep small compact JSON compatible; spill large representations to disk."""
    parts: list[str] = []
    size = 0
    disk: DiskBackedText | None = None
    try:
        for fragment in iter_json_chunks(value):
            size += len(fragment)
            if disk is None and size > 65_536:
                disk = DiskBackedText()
                for part in parts:
                    disk.append_text(part)
                parts.clear()
            if disk is None:
                parts.append(fragment)
            else:
                disk.append_text(fragment)
        if disk is None:
            return "".join(parts)
        disk.finish()
        return disk
    except BaseException:
        if disk is not None:
            disk.close()
        raise
