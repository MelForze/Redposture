"""Harbor-only single-GET JSON reader preserving completed owned rows.

Old registry HTTP calls are not intercepted or replayed.
"""

from __future__ import annotations

import codecs
import time
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ...clients.http_api import format_http_authority
from ...discovery_json import DiskJSONDocument
from ...scheduler import NestedSchedulerCancelled


@dataclass
class ConfigurationResponse:
    value: Any = None
    status: int = 0
    complete: bool = False
    headers: Mapping[str, str] | None = None
    error: str | None = None
    stopped: bool = False


class _RowDocument(DiskJSONDocument):
    """Publish only fully closed root-array items, after attachment to disk.

    Base _end attaches each closed object through _put before popping it.
    Open objects cannot publish; malformed scalar/array items only increase the
    invalid-item counter. Finishing or recovering the document never replays.
    """

    def __init__(self, *, deadline: float, on_row: Callable[[Any], None] | None) -> None:
        self._on_row = on_row
        self.invalid_root_rows = 0
        super().__init__(deadline=deadline)

    def _put(self, path: Any, value: Any) -> None:
        super()._put(path, value)
        if self._on_row is not None and len(path) == 1 and type(path[0]) is int:
            if isinstance(value, Mapping):
                self._on_row(value)
            else:
                self.invalid_root_rows += 1


class _StrictFeed:
    def __init__(self, document: DiskJSONDocument) -> None:
        self.document = document
        self.decoder = codecs.getincrementaldecoder("utf-8")("strict")

    def feed(self, chunk: bytes) -> None:
        try:
            text = self.decoder.decode(chunk)
        except UnicodeDecodeError as exc:
            prefix = exc.object[: exc.start]
            if prefix:
                self.document.feed(prefix)
            raise
        if text:
            self.document.feed(text.encode("utf-8"))

    def finish(self) -> Any:
        self.decoder.decode(b"", final=True)
        return self.document.finish()


def _debug(ctx: Any, source: str, detail: str) -> None:
    emit = getattr(ctx, "debug_emit", None)
    if callable(emit):
        emit(f"Harbor discovery source={source} detail={detail}")


def read_configuration(
    collector: Any,
    ctx: Any,
    path: str,
    source: str,
    *,
    headers: Mapping[str, str],
    catalogue: bool = False,
    on_row: Callable[[Any], None] | None = None,
) -> ConfigurationResponse:
    """Use only the confirmed lifecycle origin; never scheme-probe or replay.

    Any pool-provided pre-response GET reconnect remains the existing pool's
    behavior. This helper does not add a retry, credential exchange or redirect.
    """
    from ..registry import actions

    result = ConfigurationResponse()
    if not collector.allowed():
        result.stopped = True
        return result
    state = getattr(ctx, "lifecycle_state", None)
    pool = getattr(state, "http", None)
    if (
        not isinstance(state, actions.RegistryLifecycleState)
        or state.closed
        or not state.origin_resolved
        or state.scheme not in {"http", "https"}
        or not state.host
        or type(state.port) is not int
        or not 0 < state.port < 65536
        or not callable(getattr(pool, "request_stream", None))
    ):
        collector.partial(source, "confirmed_lifecycle_origin_unavailable")
        result.stopped = bool(getattr(state, "closed", False))
        return result
    assert pool is not None
    parsed = urlsplit(path)
    if (
        parsed.scheme
        or parsed.netloc
        or parsed.fragment
        or not parsed.path.startswith("/api/v2.0/")
        or "\\" in parsed.path
    ):
        collector.partial(source, "invalid_configuration_route")
        return result
    url = urlunsplit(
        (
            str(state.scheme),
            format_http_authority(state.host, state.port),
            str(state.base_path or "") + parsed.path,
            parsed.query,
            "",
        )
    )
    request_headers = {"User-Agent": "RedPosture/1.0", "Accept": "application/json", **dict(headers)}

    def deliver(value: Any) -> None:
        check_stop()
        assert on_row is not None
        on_row(value)
        check_stop()

    document = _RowDocument(deadline=collector.deadline, on_row=deliver if catalogue and on_row is not None else None)
    feed = _StrictFeed(document)
    encoding = ""
    gzip_decoder: Any = None
    gzip_tail = b""
    stopped = False
    cancelled: NestedSchedulerCancelled | None = None
    parse_error: str | None = None
    error_body = bytearray()
    error_limit = 10 * 1024 * 1024

    def check_stop() -> None:
        nonlocal stopped, cancelled
        try:
            if not collector.allowed() or state.closed:
                stopped = True
                raise TimeoutError("lifecycle_closed" if state.closed else "discover_time")
        except NestedSchedulerCancelled as exc:
            cancelled = exc
            stopped = True
            raise

    def on_response(status: int, received: Mapping[str, str]) -> None:
        nonlocal encoding, gzip_decoder
        check_stop()
        result.status, result.headers = status, dict(received)
        encoding = next((str(v).strip().lower() for k, v in received.items() if k.lower() == "content-encoding"), "")
        if status == 200 and encoding == "gzip":
            gzip_decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)

    def accept(decoded: bytes) -> None:
        nonlocal parse_error, cancelled, stopped
        check_stop()
        if parse_error is not None:
            return
        try:
            feed.feed(decoded)
        except NestedSchedulerCancelled as exc:
            cancelled, stopped = exc, True
            raise
        except (OSError, ValueError, UnicodeError) as exc:
            parse_error = str(exc)
            if isinstance(exc, TimeoutError):
                raise

    def decompress(data: bytes) -> None:
        pending = data
        while pending:
            check_stop()
            if gzip_decoder.eof:
                raise ValueError("trailing data after HTTP gzip member")
            decoded = gzip_decoder.decompress(pending, 65536)
            accept(decoded)
            if gzip_decoder.unused_data:
                raise ValueError("trailing data after HTTP gzip member")
            pending = gzip_decoder.unconsumed_tail

    def on_chunk(chunk: bytes) -> None:
        nonlocal gzip_tail
        check_stop()
        collector.bytes_read += len(chunk)
        if result.status != 200:
            left = error_limit - len(error_body)
            error_body.extend(chunk[:left])
            if len(chunk) > left:
                raise ValueError("configuration error body exceeds inherited10MiB cap")
            return
        if encoding not in {"", "identity", "gzip"}:
            raise ValueError("unsupported HTTP content encoding")
        if gzip_decoder is None:
            accept(chunk)
        else:
            pending = gzip_tail + chunk
            gzip_tail = pending[-8:]
            decompress(pending[:-8])

    try:
        try:
            raw = pool.request_stream(
                "GET",
                url,
                headers=request_headers,
                on_response=on_response,
                on_chunk=on_chunk,
                chunk_size=65536,
                timeout=min(
                    float(getattr(ctx.args, "timeout", 5.0) or 5.0), max(0.001, collector.deadline - time.monotonic())
                ),
                deadline=collector.deadline,
                stream_response_body=True,
                follow_redirects_enabled=False,
                allow_cross_origin_redirects=False,
                preserve_authorization_on_cross_origin=False,
            )
            result.error = getattr(raw, "error", None) or (
                "response_truncated" if getattr(raw, "truncated", False) else None
            )
            if cancelled is not None:
                raise cancelled
            check_stop()
            if result.status == 200:
                if not result.error and parse_error is None and gzip_decoder is not None:
                    decompress(gzip_tail)
                    if not gzip_decoder.eof or gzip_decoder.unused_data:
                        raise ValueError("incomplete or trailing HTTP gzip member")
                if not result.error and parse_error is None:
                    result.value = feed.finish()
                    if catalogue and document.invalid_root_rows:
                        result.error = "invalid_configuration_catalog_item"
                    else:
                        result.complete = True
                else:
                    result.error = result.error or parse_error
            else:
                text = error_body.decode("utf-8", errors="replace")
                result.error = f"HTTP {result.status}" + (f": {text}" if text else "")
        except NestedSchedulerCancelled:
            raise
        except (OSError, ValueError, UnicodeError, RuntimeError, zlib.error) as exc:
            result.error = str(exc)
        if result.status == 200 and not result.complete:
            result.value = (
                document.completed_array() if catalogue else document.partial_value(completed_arrays_only=True)
            )
        result.stopped = stopped
        if not result.complete:
            collector.partial(
                source, "access_denied" if result.status in {401, 403} else result.error or f"HTTP {result.status}"
            )
            _debug(ctx, source, result.error or f"HTTP {result.status}")
        return result
    finally:
        document.close()
