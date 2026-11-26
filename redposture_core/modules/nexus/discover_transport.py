"""Nexus-only disk reader through the existing registry request machinery."""

from __future__ import annotations

import codecs
import time
import zlib
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any, cast
from urllib.parse import urlsplit

from ...clients.http_api import HttpResponse, decode_http_content
from ...discovery_json import DiskJSONDocument


@dataclass
class RepositoryResponse:
    value: Any = None
    status: int = 0
    complete: bool = False
    unsupported: bool = False
    error: str | None = None
    origin_url: str | None = None
    final_status: int | None = None


def _partial(document: DiskJSONDocument, catalogue: bool) -> Any:
    return document.completed_array() if catalogue else document.partial_value(completed_arrays_only=True)


class _ErrorBodyLimit(Exception):
    pass


class _StrictJSONFeed:
    """Validate UTF8 before handing bytes to the shared, unchanged parser."""

    def __init__(self, document: DiskJSONDocument) -> None:
        self.document = document
        self.decoder = codecs.getincrementaldecoder("utf-8")("strict")
        self.failed = False

    def feed(self, chunk: bytes) -> None:
        if self.failed:
            raise ValueError("JSON source already stopped")
        try:
            try:
                text = self.decoder.decode(chunk)
            except UnicodeDecodeError as exc:
                # The external decoder never passed its pending bytes to the
                # JSON parser. Only this strict valid prefix can be fed once;
                # stop at the first invalid byte without repairing any token.
                prefix = exc.object[: exc.start]
                if prefix:
                    self.document.feed(prefix)
                raise
            if text:
                self.document.feed(text.encode("utf-8"))
        except (OSError, ValueError, UnicodeError):
            self.failed = True
            raise

    def finish(self) -> Any:
        self.decoder.decode(b"", final=True)
        return self.document.finish()


class _RepositoryPoolFacade:
    """Borrow a pool for one API call; issuer/control calls stay ordinary reads.

    API headers are supplied by the Nexus caller as UA + _auth_headers. The
    existing token reader adds Accept:application/json. Operator headers are
    merged later inside the real pool, so a same-path issuer is not confused
    with this API even when its origin/path match exactly.
    """

    def __init__(
        self,
        pool: Any,
        state: Any,
        collector: Any,
        path: str,
        headers: Mapping[str, str],
        catalogue: bool,
        *,
        identity: Mapping[str, Any] | None = None,
    ) -> None:
        self.pool, self.state, self.collector = pool, state, collector
        self.path, self.catalogue = path, catalogue
        self.expected = {"user-agent": "RedPosture/1.0", **{key.lower(): value for key, value in headers.items()}}
        self.latest: RepositoryResponse | None = None
        self.best_prefix: RepositoryResponse | None = None
        self.identity = identity

    def _matching_prefix(self, value: Any) -> bool:
        if self.catalogue:
            return isinstance(value, list) and bool(value)
        return (
            isinstance(value, Mapping)
            and self.identity is not None
            and all(
                isinstance(value.get(key), str) and value[key] == self.identity.get(key)
                for key in ("name", "format", "type")
            )
        )

    def selected_result(self) -> RepositoryResponse | None:
        latest = self.latest
        if latest is not None and (latest.complete or self._matching_prefix(latest.value)):
            return latest
        if self.best_prefix is not None:
            reason = (latest.error or f"HTTP {latest.status}") if latest is not None else "later response unavailable"
            return replace(
                self.best_prefix,
                complete=False,
                final_status=latest.status if latest is not None else None,
                error=f"earlier_response_prefix from {self.best_prefix.origin_url}; {reason}",
            )
        return latest

    def _api_request(self, method: str, url: str, headers: Mapping[str, str]) -> bool:
        if method.upper() != "GET":
            return False
        parsed = urlsplit(url)
        try:
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return False
        if (
            parsed.scheme not in {"http", "https"}
            or parsed.hostname != self.state.host
            or port != self.state.port
            or parsed.path != str(self.state.base_path or "") + self.path
            or parsed.query
            or parsed.fragment
        ):
            return False
        actual = {key.lower(): value for key, value in headers.items()}
        if actual == self.expected:
            return True
        # Only the unchanged registry caller performs this retry after its own
        # actor-scoped exchange. A supplied Bearer cannot be silently replaced.
        expected_auth = self.expected.get("authorization", "")
        actual_auth = actual.pop("authorization", "")
        expected_other = {key: value for key, value in self.expected.items() if key != "authorization"}
        return (
            actual == expected_other
            and actual_auth.startswith("Bearer ")
            and (not expected_auth or expected_auth.lower().startswith("basic "))
        )

    def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.latest = None
        if not self._api_request(method, url, kwargs.get("headers") or {}) or bool(
            getattr(self.pool, "default_retries", 0)
        ):
            # Custom retry policies and ambiguous caller roles keep their
            # bounded existing behavior rather than borrowing another body.
            return cast(HttpResponse, self.pool.request(method, url, **kwargs))
        document = DiskJSONDocument(deadline=self.collector.deadline)
        json_feed = _StrictJSONFeed(document)
        status = 0
        received_headers: dict[str, str] = {}
        error_body = bytearray()
        error_limit = min(10 * 1024 * 1024, max(1, int(kwargs.get("response_size_cap", 10 * 1024 * 1024))))
        body_limited = False
        gzip_decoder: Any = None
        gzip_tail = b""
        decoder_failed = False
        json_failed = False
        parse_error: str | None = None
        encoding = ""

        def on_response(code: int, headers: Mapping[str, str]) -> None:
            nonlocal status, received_headers, gzip_decoder, encoding
            status = code
            received_headers = dict(headers)
            encoding = next(
                (str(value).strip().lower() for key, value in headers.items() if key.lower() == "content-encoding"), ""
            )
            if status == 200 and encoding == "gzip":
                gzip_decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)

        def feed(chunk: bytes) -> None:
            nonlocal json_failed, parse_error
            self.collector.bytes_read += len(chunk)
            if json_failed:
                return
            try:
                json_feed.feed(chunk)
            except (OSError, ValueError, UnicodeError) as exc:
                json_failed = True
                parse_error = str(exc)
                if isinstance(exc, TimeoutError):
                    raise
                # Drain HTTP without reusing a failed parser. JSON errors must
                # not become transport errors that add another scheme probe.

        def decode_gzip(chunk: bytes) -> None:
            nonlocal decoder_failed
            pending = chunk
            try:
                while pending:
                    if gzip_decoder.eof:
                        raise ValueError("trailing data after HTTP gzip member")
                    decoded = gzip_decoder.decompress(pending, 65_536)
                    feed(decoded)
                    if gzip_decoder.unused_data:
                        raise ValueError("trailing data after HTTP gzip member")
                    pending = gzip_decoder.unconsumed_tail
            except (zlib.error, ValueError):
                decoder_failed = True
                raise

        def on_chunk(chunk: bytes) -> None:
            nonlocal body_limited, gzip_tail
            if not self.collector.allowed():
                raise TimeoutError("discover_time")
            if status != 200:
                take = min(len(chunk), error_limit - len(error_body))
                error_body.extend(chunk[:take])
                if take < len(chunk):
                    body_limited = True
                    raise _ErrorBodyLimit("Nexus error response exceeds requested cap")
                return
            if encoding not in {"", "identity", "gzip"}:
                raise ValueError("unsupported HTTP content encoding")
            if gzip_decoder is None:
                feed(chunk)
                return
            # Keep just the eight-byte gzip trailer out of the decompression
            # call that yields the final JSON fields. A bad CRC arriving in the
            # same network chunk must not discard that call's whole output.
            pending = gzip_tail + chunk
            gzip_tail = pending[-8:]
            decode_gzip(pending[:-8])

        try:
            raw = self.pool.request_stream(
                method,
                url,
                headers=kwargs.get("headers"),
                body=kwargs.get("body"),
                on_response=on_response,
                on_chunk=on_chunk,
                chunk_size=65_536,
                timeout=min(
                    float(kwargs.get("timeout") or 5.0), max(0.001, self.collector.deadline - time.monotonic())
                ),
                deadline=self.collector.deadline,
                stream_response_body=True,
                # Preserve the old catalogue's redirect policy. Newly added
                # detail reads never forward authentication to another origin.
                allow_cross_origin_redirects=self.catalogue,
                preserve_authorization_on_cross_origin=self.catalogue,
            )
            response = HttpResponse(
                status,
                bytes(error_body) if status != 200 else b"",
                dict(getattr(raw, "headers", received_headers)),
                error=getattr(raw, "error", None),
                truncated=bool(getattr(raw, "truncated", False)),
                request_url=getattr(raw, "request_url", None) or url,
                final_url=getattr(raw, "final_url", None) or url,
                redirect_history=tuple(getattr(raw, "redirect_history", ())),
            )
            if body_limited and status != 200:
                response = replace(response, error=None, truncated=True)
            if status != 200:
                response = decode_http_content(response, max_bytes=error_limit)
            if status == 200 and gzip_decoder is not None and not (decoder_failed or json_failed):
                try:
                    decode_gzip(gzip_tail)
                except (OSError, ValueError, UnicodeError, zlib.error) as exc:
                    response = replace(response, error=str(exc))
            result = RepositoryResponse(
                status=status,
                # Nexus 3.72 conceals repository-admin permission failures as
                # 404; a visible repository does not prove detail visibility.
                unsupported=status in {405, 501} or (self.catalogue and status == 404),
                error=response.error or ("response_truncated" if response.truncated else None),
                origin_url=url,
            )
            if status == 200:
                final = urlsplit(response.final_url or url)
                requested = urlsplit(url)
                same_origin = (
                    final.scheme,
                    final.hostname,
                    final.port or (443 if final.scheme == "https" else 80),
                ) == (
                    requested.scheme,
                    requested.hostname,
                    requested.port or (443 if requested.scheme == "https" else 80),
                )
                if not self.catalogue and not same_origin:
                    result.error = "repository detail final origin mismatch"
                    response = replace(response, error=result.error)
                else:
                    try:
                        if response.error or response.truncated or parse_error:
                            result.error = result.error or parse_error
                            result.value = _partial(document, self.catalogue)
                        else:
                            if gzip_decoder is not None and (not gzip_decoder.eof or gzip_decoder.unused_data):
                                raise ValueError("incomplete or trailing HTTP gzip member")
                            try:
                                result.value = json_feed.finish()
                                result.complete = True
                            except (OSError, ValueError, UnicodeError) as exc:
                                result.error = str(exc)
                                result.value = _partial(document, self.catalogue)
                    except (OSError, ValueError, UnicodeError, zlib.error) as exc:
                        result.error = str(exc)
                        result.value = _partial(document, self.catalogue)
                        response = replace(response, error=result.error)
            self.latest = result
            if self.best_prefix is None and status == 200 and self._matching_prefix(result.value):
                self.best_prefix = result
            if not self.collector.allowed():
                raise TimeoutError("discover_time")
            return response
        finally:
            document.close()


def read_repository_json(
    collector: Any,
    getter: Any,
    ctx: Any,
    path: str,
    source: str,
    *,
    headers: Mapping[str, str] | None = None,
    catalogue: bool = False,
    identity: Mapping[str, Any] | None = None,
) -> RepositoryResponse:
    from ..registry import actions

    result = RepositoryResponse()
    if not collector.allowed():
        return result
    state = getattr(ctx, "lifecycle_state", None)
    if isinstance(state, actions.RegistryLifecycleState) and state.closed:
        collector.partial(source, "lifecycle_closed")
        return result
    pool = getattr(state, "http", None)
    facade: _RepositoryPoolFacade | None = None
    previous = getattr(actions._THREAD_LOCAL_HTTP, "state", None)
    shadow = None
    if (
        isinstance(state, actions.RegistryLifecycleState)
        and not state.closed
        and callable(getattr(pool, "request_stream", None))
    ):
        facade = _RepositoryPoolFacade(pool, state, collector, path, headers or {}, catalogue, identity=identity)
        shadow = replace(state, http=cast(Any, facade))
        actions._activate_registry_transport(shadow)
    try:
        status, body, response_headers, error = getter(path, collector.cap())
    except (OSError, ValueError, UnicodeError) as exc:
        collector.partial(source, str(exc))
        return (facade.selected_result() if facade is not None else None) or result
    finally:
        if shadow is not None:
            assert state is not None
            # Closing the borrowed clone would close the actual pool and clear
            # its shared actor cache. Restore TLS even when the getter raises.
            actions._THREAD_LOCAL_HTTP.state = previous
            if not state.closed:
                for key in ("scheme", "host", "port", "base_path", "origin_resolved"):
                    setattr(state, key, getattr(shadow, key))
    collector.allowed()
    selected = facade.selected_result() if facade is not None else None
    if selected is not None:
        result = selected
        if not result.complete:
            final_status = result.final_status if result.final_status is not None else result.status
            collector.partial(
                source,
                f"access_denied; {result.error or ''}"
                if final_status in {401, 403}
                else result.error or f"HTTP {final_status}",
            )
        return result
    # A controlled getter/no-pool caller keeps the existing capped transport.
    # Parse its returned bytes on disk; incomplete detail fields are only used
    # after exact identity validation by the owning Nexus reader.
    result.status, result.unsupported = status, status in {405, 501} or (catalogue and status == 404)
    if status != 200:
        collector.partial(source, "access_denied" if status in {401, 403} else error or f"HTTP {status}")
        return result
    document = DiskJSONDocument(deadline=collector.deadline)
    json_feed = _StrictJSONFeed(document)
    try:
        collector.bytes_read += len(body)
        for start in range(0, len(body), 65_536):
            if not collector.allowed():
                return result
            json_feed.feed(body[start : start + 65_536])
        truncated = str(response_headers.get("x-redposture-truncated") or "").lower() == "true"
        if error or truncated:
            collector.partial(source, error or "response_truncated")
            result.value = _partial(document, catalogue)
        else:
            result.value, result.complete = json_feed.finish(), True
    except (OSError, ValueError, UnicodeError) as exc:
        collector.partial(source, f"invalid_stream:{exc}")
        result.value = _partial(document, catalogue)
    finally:
        document.close()
    return result
