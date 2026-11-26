"""Read only the confirmed ResourceManager's returned ConfServlet properties."""

from __future__ import annotations

import codecs
import zlib
from collections.abc import Callable, Mapping
from typing import Any
from urllib.parse import urlsplit

from ...discovery_context import field_binding
from ...discovery_frontier import DiscoveryFrontier
from ...discovery_json import DiskJSONDocument
from ...discovery_values import DiskBackedText
from ...scheduler import NestedSchedulerCancelled
from ...secret_detection import fingerprint

SOURCE = "yarn.exposed_rm_configuration"


def _text(value: Any, *, nonempty: bool = False) -> bool:
    if isinstance(value, str):
        return bool(value) if nonempty else True
    return isinstance(value, DiskBackedText) and (not nonempty or value.byte_length > 0)


class _PropertyDocument(DiskJSONDocument):
    """Attach with the base codec, then emit a fully closed typed-row candidate.

    Recovery attaches open containers through _put too, so only _end's exact
    closing path may publish a mapping. Finish/recovery never replay rows.
    """

    def __init__(self, *, deadline: float, on_row: Callable[[Any, int], None]) -> None:
        self._on_row = on_row
        self._closing: Any = None
        self.root_object = False
        self.properties_arrays = 0
        self.properties_closed = False
        self.invalid_shape = False
        self._row_members: dict[int, set[str]] = {}
        self._invalid_rows: set[int] = set()
        super().__init__(deadline=deadline)

    def _start(self, path: Any, kind: str) -> None:
        if len(path) == 2 and path[0] == "properties" and type(path[1]) is int and kind == "object":
            self._row_members[path[1]] = set()
        if not path:
            self.root_object = kind == "object"
        elif path == ("properties",):
            if kind == "array" and self.root_object:
                self.properties_arrays += 1
                self.invalid_shape |= self.properties_arrays != 1
            else:
                self.invalid_shape = True
        super()._start(path, kind)

    def _end(self, path: Any, kind: str) -> None:
        before = self._closing
        self._closing = path
        try:
            super()._end(path, kind)
            if path == ("properties",) and kind == "array":
                self.properties_closed = True
        finally:
            self._closing = before

    def _put(self, path: Any, value: Any) -> None:
        if (
            len(path) == 3
            and path[0] == "properties"
            and type(path[1]) is int
            and isinstance(path[2], str)
            and path[2] in {"key", "value", "isFinal", "resource"}
        ):
            members = self._row_members.get(path[1])
            if members is not None:
                if path[2] in members:
                    self._invalid_rows.add(path[1])
                members.add(path[2])
        row_path = len(path) == 2 and path[0] == "properties" and type(path[1]) is int
        closed_row = row_path and self._closing == path
        try:
            super()._put(path, value)
            if path == ("properties",) and not self.properties_arrays:
                self.invalid_shape = True
            if self.root_object and self.properties_arrays == 1 and row_path:
                if isinstance(value, Mapping):
                    if closed_row:
                        if path[1] in self._invalid_rows:
                            self.invalid_shape = True
                        else:
                            self._on_row(value, path[1])
                elif closed_row or not isinstance(value, (list, Mapping)):
                    self.invalid_shape = True
        finally:
            # Closing a row releases its bounded member set even when that
            # row belongs to a rejected duplicate array or a callback fails.
            if closed_row:
                self._row_members.pop(path[1], None)
                self._invalid_rows.discard(path[1])


class _StrictFeed:
    def __init__(self, document: DiskJSONDocument) -> None:
        self.document = document
        self.decoder = codecs.getincrementaldecoder("utf-8")("strict")

    def feed(self, chunk: bytes) -> None:
        try:
            text = self.decoder.decode(chunk)
        except UnicodeDecodeError as exc:
            # The shared parser decodes a whole feed strictly. Deliver complete
            # characters preceding the corrupt byte before recording the fault.
            prefix = exc.object[: exc.start]
            if prefix:
                self.document.feed(prefix)
            raise
        if text:
            self.document.feed(text.encode("utf-8"))

    def finish(self) -> None:
        self.decoder.decode(b"", final=True)
        self.document.finish()


def _debug(ctx: Any, detail: str) -> None:
    emit = getattr(ctx, "debug_emit", None)
    if callable(emit):
        emit(f"YARN configuration source={SOURCE} detail={detail}")


def _url(ctx: Any, prior: Mapping[str, Any]) -> str | None:
    raw = prior.get("api_endpoint")
    if not isinstance(raw, str):
        return None
    try:
        parsed = urlsplit(raw)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        host = str(getattr(ctx, "host", "")).strip("[]").rstrip(".").lower()
        if (
            parsed.scheme not in {"http", "https"}
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or not parsed.hostname
            or parsed.hostname.rstrip(".").lower() != host
            or port != ctx.port
            or any(character in raw for character in "\\\r\n\x00")
        ):
            return None
    except (ValueError, AttributeError):
        return None
    return raw.rstrip("/") + "/conf"


def discover_configuration(ctx: Any, prior: Mapping[str, Any], collector: Any, budget: Any) -> None:
    """One same-origin GET, with source rows counted only after model closure."""
    collector.declare_sources("exposed_rm_configuration")
    if prior.get("is_yarn") is not True or not getattr(ctx.args, "discover", False):
        return
    if not collector.allowed() or not budget.allowed():
        return
    url = _url(ctx, prior)
    state = getattr(ctx, "lifecycle_state", None)
    pool = getattr(state, "http", None)
    if url is None or not callable(getattr(pool, "request_stream", None)):
        collector.partial(SOURCE, "confirmed_origin_or_stream_unavailable")
        return
    assert pool is not None
    if getattr(state, "closed", False):
        collector.partial(SOURCE, "lifecycle_closed")
        return

    redacted = 0
    null_values = 0
    cancelled: NestedSchedulerCancelled | None = None
    parse_error: str | None = None
    status = 0
    encoding = ""
    gzip_decoder: Any = None
    gzip_tail = b""
    deadline = min(budget.deadline, collector.deadline)

    def check_stop() -> None:
        nonlocal cancelled
        try:
            if not collector.allowed() or not budget.allowed() or getattr(state, "closed", False):
                raise TimeoutError("lifecycle_closed" if getattr(state, "closed", False) else "discover_time")
        except NestedSchedulerCancelled as exc:
            cancelled = exc
            raise

    with collector.source_attempt(SOURCE, scope="validated_returned_conf_property_rows") as evidence:
        with DiscoveryFrontier() as seen:

            def row(value: Any, index: int) -> None:
                nonlocal redacted, null_values
                check_stop()
                if (
                    not isinstance(value, Mapping)
                    or not _text(value.get("key"), nonempty=True)
                    or "value" not in value
                    or (value["value"] is not None and not _text(value["value"]))
                    or type(value.get("isFinal")) is not bool
                    or not _text(value.get("resource"))
                ):
                    collector.partial(SOURCE, f"invalid_property_row index={index}")
                    return
                key = value["key"]
                if not seen.claim(fingerprint(key)):
                    collector.partial(SOURCE, f"duplicate_property_key index={index}")
                evidence.accept()
                checkpoint_property = getattr(collector, "checkpoint_property", None)
                if callable(checkpoint_property):
                    checkpoint_property(evidence.count, status)
                current = value["value"]
                if current is None:
                    null_values += 1
                elif isinstance(current, str) and current == "<redacted>":
                    redacted += 1
                else:
                    binding = field_binding({"key": key, "value": current}, deadline=deadline)
                    if not collector.add(
                        f"rm_configuration.properties[{index}].value",
                        current,
                        charge=False,
                        location={
                            "source_kind": "resource_manager_configuration",
                            "object": "/conf",
                            "property_key": key,
                            "property_index": index,
                            "resource": value["resource"],
                            "isFinal": value["isFinal"],
                        },
                        field_name=binding.field_name if binding is not None else None,
                    ):
                        raise TimeoutError("discover_time")
                check_stop()

            document = _PropertyDocument(deadline=deadline, on_row=row)
            feed = _StrictFeed(document)

            def on_response(code: int, headers: Mapping[str, str]) -> None:
                nonlocal status, encoding, gzip_decoder, parse_error
                status = code
                evidence.status = code
                evidence.unsupported = code in {404, 405, 501}
                check_stop()
                encoding = next(
                    (str(v).strip().lower() for k, v in headers.items() if k.lower() == "content-encoding"), ""
                )
                if code == 200 and encoding == "gzip":
                    gzip_decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
                elif code == 200 and encoding not in {"", "identity"}:
                    parse_error = "unsupported_content_encoding:" + encoding
                    raise ValueError(parse_error)

            def accept(data: bytes) -> None:
                nonlocal parse_error
                check_stop()
                try:
                    feed.feed(data)
                except (OSError, ValueError, UnicodeError) as exc:
                    parse_error = str(exc) or type(exc).__name__
                    raise
                check_stop()

            def decompress(data: bytes) -> None:
                pending = data
                while pending:
                    check_stop()
                    decoded = gzip_decoder.decompress(pending, 65536)
                    pending = gzip_decoder.unconsumed_tail
                    if decoded:
                        accept(decoded)
                    if gzip_decoder.unused_data:
                        raise ValueError("unexpected_gzip_trailing_data")

            def on_chunk(data: bytes) -> None:
                nonlocal gzip_tail, parse_error
                check_stop()
                if not collector.charge(len(data)):
                    raise TimeoutError("discover_time")
                if status != 200:
                    return
                if parse_error is not None:
                    return
                try:
                    if gzip_decoder is None:
                        accept(data)
                    else:
                        # Keep the trailer out of body decode so a CRC failure
                        # cannot discard output containing earlier closed rows.
                        combined = gzip_tail + data
                        gzip_tail = combined[-8:]
                        if len(combined) > 8:
                            decompress(combined[:-8])
                except (OSError, ValueError, UnicodeError, zlib.error) as exc:
                    parse_error = str(exc) or type(exc).__name__
                    raise

            try:
                check_stop()
                budget.calls += 1
                response = pool.request_stream(
                    "GET",
                    url,
                    on_response=on_response,
                    on_chunk=on_chunk,
                    headers={"Accept": "application/json", "Accept-Encoding": "identity"},
                    timeout=budget.timeout(),
                    deadline=deadline,
                    chunk_size=65536,
                    follow_redirects_enabled=False,
                    allow_cross_origin_redirects=False,
                    preserve_authorization_on_cross_origin=False,
                    stream_response_body=True,
                )
                if cancelled is not None:
                    raise cancelled
                check_stop()
                if status == 200 and parse_error is None and gzip_decoder is not None:
                    # Decode the received final compressed prefix even when
                    # HTTP itself ended early; never finish the JSON as whole.
                    decompress(gzip_tail)
                    gzip_tail = b""
                if status != 200:
                    collector.partial(SOURCE, "access_denied" if status in {401, 403} else f"HTTP {status}")
                elif parse_error is not None:
                    collector.partial(SOURCE, parse_error)
                    _debug(ctx, parse_error)
                elif response.error or response.truncated:
                    detail = response.error or "truncated_response"
                    collector.partial(SOURCE, detail)
                    _debug(ctx, detail)
                else:
                    if gzip_decoder is not None:
                        if not gzip_decoder.eof:
                            raise ValueError("incomplete_gzip_stream")
                    feed.finish()
                    check_stop()
                    if (
                        not document.root_object
                        or document.properties_arrays != 1
                        or not document.properties_closed
                        or document.invalid_shape
                    ):
                        collector.partial(SOURCE, "invalid_configuration_model")
                    else:
                        evidence.complete = True
            except NestedSchedulerCancelled:
                raise
            except (OSError, ValueError, UnicodeError, zlib.error) as exc:
                detail = str(exc) or type(exc).__name__
                collector.partial(SOURCE, detail)
                _debug(ctx, detail)
            finally:
                document.close()
    # Visibility is separate from successfully walking the returned rows.
    if redacted:
        collector.partial(SOURCE, f"server_redacted properties={redacted}")
    if null_values:
        _debug(ctx, f"returned_null_value properties={null_values}")
