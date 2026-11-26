"""Strict, disk-backed readers for caller-visible PVE global configurations.

Only closed typed rows cross the scanning boundary. This is deliberately separate
from the legacy reader, whose permissive text/catalogue handling is inappropriate
for storage configuration and world-readable realm login metadata.
"""

from __future__ import annotations

import codecs
import hashlib
import re
import time
import urllib.parse
import zlib
from collections.abc import Callable, Mapping
from typing import Any

from ...clients.http_api import HttpResponse
from ...discovery_context import JSONFieldContext
from ...discovery_frontier import DiscoveryFrontier
from ...discovery_spool import SpoolingRecords, SpoolingStrings
from ...discovery_values import DiskBackedText
from ...json_stream import JSONPath, JSONScalarStream
from .discovery import StreamedPayload, _ResponseScanner

# PVE::Auth::Plugin standard `realm` option: format pve-realm, maxLength32.
# Storage parse_id has no declared maximum; never impose one locally.
_REALM_ID = re.compile(r"[A-Za-z][A-Za-z0-9._-]{1,31}")
_STORAGE_PART = re.compile(r"[A-Za-z0-9._-]+")


class _DiagnosticCodes(list[str]):
    def append(self, code: str) -> None:
        if code not in self:
            super().append(code)


class ConfigPayload(StreamedPayload):
    def __init__(self) -> None:
        super().__init__()
        self.partial_reasons = _DiagnosticCodes()
        self.completed = False
        self.halted = False
        self.cancelled = False
        self.deadline_exceeded = False
        self.rate_limited = False
        self.diagnostics: dict[str, int] = {}

    def note(self, code: str) -> None:
        self.diagnostics[code] = self.diagnostics.get(code, 0) + 1
        if code not in self.partial_reasons:
            self.partial_reasons.append(code)


class _ConfigReader:
    def __init__(
        self,
        endpoint: str,
        deadline: float,
        on_finding: Callable[[dict[str, Any]], None] | None,
        cancelled: Callable[[], bool] | None,
    ) -> None:
        self.endpoint = endpoint
        self.deadline = deadline
        self.cancelled = cancelled
        self.payload = ConfigPayload()
        self.scan = _ResponseScanner(endpoint, deadline, on_finding)
        self.scan.payload = self.payload
        self.events = SpoolingRecords()
        self.identities = DiscoveryFrontier()
        self.identity = {"/storage": "storage", "/access/domains": "realm"}.get(endpoint)
        self.realm = urllib.parse.unquote(endpoint.rsplit("/", 1)[-1]) if self.identity is None else None
        self.closed = False
        self.data_count = 0
        self.data_valid = False
        self.envelope_valid = True
        self.row: JSONPath | None = None
        self.row_start = 0
        self.fields: dict[str, Any] = {}
        self.row_valid = True
        self.pending: list[str] = []
        self.pending_bytes = 0
        self.large: DiskBackedText | None = None
        self.utf8 = codecs.getincrementaldecoder("utf-8")("strict")
        self.decoder = JSONScalarStream(
            self.string,
            on_primitive=self.primitive,
            on_container=self.container,
            on_container_end=self.end,
            deadline=deadline,
        )

    def check_stop(self) -> None:
        if self.cancelled is not None and self.cancelled():
            self.payload.cancelled = self.payload.halted = True
            self.payload.note("cancelled")
            raise TimeoutError("Proxmox configuration cancelled")
        if time.monotonic() >= self.deadline:
            self.payload.deadline_exceeded = self.payload.halted = True
            self.payload.note("discover_time")
            raise TimeoutError("discover_time")

    def invalid(self, code: str) -> None:
        self.payload.note(code)

    def start_value(self, path: JSONPath, kind: str, value: Any = None) -> None:
        if path == () and kind != "object":
            self.envelope_valid = False
            self.invalid("invalid_envelope")
        if len(path) == 1 and path[0] in {"error", "errors"}:
            self.envelope_valid = False
            self.invalid("error_envelope")
        if path == ("data",):
            self.data_count += 1
            self.data_valid = self.data_count == 1 and kind == ("array" if self.identity else "object")
            if not self.data_valid:
                self.invalid("invalid_data_envelope")
        row_path = (
            (len(path) == 2 and path[0] == "data" and isinstance(path[1], int)) if self.identity else path == ("data",)
        )
        if row_path and self.data_valid and self.envelope_valid:
            if kind != "object":
                self.invalid("invalid_config_row")
            else:
                self.row = path
                self.row_start = len(self.events)
                self.fields = {}
                self.row_valid = True
        if self.row is not None and len(path) == len(self.row) + 1 and path[:-1] == self.row:
            key = path[-1]
            watched = {self.identity, "type"} if self.identity else {"type", "realm"}
            if key in watched:
                if key in self.fields:
                    self.row_valid = False
                self.fields[key] = value if kind == "scalar" else None

    def event(self, kind: str, path: JSONPath, value: Any) -> None:
        if self.row is not None:
            self.events.append({"kind": kind, "path": list(path), "value": value})

    def container(self, path: JSONPath, kind: str) -> None:
        self.start_value(path, kind)
        self.event("container", path, kind)

    def scalar(self, path: JSONPath, value: Any) -> None:
        self.start_value(path, "scalar", value)
        self.event("value", path, value)

    def string(self, path: JSONPath, text: str, final: bool) -> None:
        if self.large is None:
            self.pending.append(text)
            self.pending_bytes += len(text.encode("utf-8"))
            if self.pending_bytes > 65_536:
                self.large = DiskBackedText()
                for part in self.pending:
                    self.large.append_text(part)
                self.pending = []
        else:
            self.large.append_text(text)
        if final:
            if self.large is not None:
                self.large.finish()
                value: Any = self.large
                self.large = None
            else:
                value = "".join(self.pending)
            self.pending = []
            self.pending_bytes = 0
            self.scalar(path, value)

    def primitive(self, item: tuple[JSONPath, Any]) -> None:
        self.scalar(*item)

    def text_chunks(self, value: Any):
        if isinstance(value, DiskBackedText):
            for part in value.iter_text_chunks():
                self.check_stop()
                yield part
        elif isinstance(value, str):
            yield value

    def nonempty_text(self, value: Any) -> bool:
        return any(part.strip() for part in self.text_chunks(value))

    def storage_identifier(self, value: Any) -> bool:
        # PVE::JSONSchema::parse_id: at least two ASCII characters; first
        # letter, final alphanumeric, remaining alphanumeric/dot/dash/_ .
        first = last = ""
        length = 0
        for part in self.text_chunks(value):
            if not part:
                continue
            if not _STORAGE_PART.fullmatch(part):
                return False
            first = first or part[0]
            last = part[-1]
            length += len(part)
        return length >= 2 and first.isalpha() and last.isalnum()

    @staticmethod
    def realm_identifier(value: Any) -> bool:
        return isinstance(value, str) and _REALM_ID.fullmatch(value) is not None

    @staticmethod
    def identity_key(value: str | DiskBackedText) -> str:
        if isinstance(value, DiskBackedText):
            return str(value.byte_length) + ":" + value.digest
        encoded = value.encode("utf-8")
        return str(len(encoded)) + ":" + hashlib.sha256(encoded).hexdigest()

    def inspect(self, path: JSONPath, value: Any, field_name: str | None = None) -> None:
        # Typed identities, plugin type and pmxcfs version digests are public
        # metadata. The generic scanner must not enqueue storage IDs again.
        if (
            self.row is not None
            and path[:-1] == self.row
            and path[-1]
            in {
                "digest",
                "storage",
                "realm",
                "type",
            }
        ):
            return
        if (
            self.identity is None
            and self.row is not None
            and path[:-1] == self.row
            and path[-1] == "client-key"
            and isinstance(self.fields.get("type"), str)
            and self.fields["type"] == "openid"
        ):
            # PVE OpenID realm detail names its client secret `client-key`.
            # Bind only this documented field on the validated config row;
            # realm login metadata and unrelated plugin keys keep their
            # existing interpretation and the original physical path.
            field_name = "client_secret"
        self.scan.inspect(path, value, field_name)

    def end(self, path: JSONPath, kind: str) -> None:
        self.event("end", path, kind)
        if self.row != path:
            return
        identity = self.fields.get(self.identity) if self.identity else self.realm
        identity_valid = (
            self.storage_identifier(identity) if self.identity == "storage" else self.realm_identifier(identity)
        )
        valid = self.row_valid and identity_valid and self.nonempty_text(self.fields.get("type"))
        if not self.identity and "realm" in self.fields:
            valid = valid and self.fields["realm"] == self.realm
        if valid:
            assert isinstance(identity, (str, DiskBackedText))
            valid = self.identities.claim(self.identity_key(identity))
        if not valid:
            self.invalid("invalid_or_duplicate_config_row")
        else:
            contexts = JSONFieldContext(self.inspect, self.invalid, deadline=self.deadline)
            try:
                for event in self.events.iter_appended(self.row_start):
                    self.check_stop()
                    event_path = tuple(event["path"])
                    if event["kind"] == "container":
                        contexts.container(event_path, event["value"])
                    elif event["kind"] == "end":
                        contexts.end(event_path, event["value"])
                    else:
                        contexts.value(event_path, event["value"])
                # Only realms lead to another GET. Storage index rows already
                # contain their full caller-visible configuration.
                if self.identity == "realm":
                    assert isinstance(identity, str)
                    if "realm" not in self.payload.names:
                        self.payload.names["realm"] = SpoolingStrings()
                    self.payload.names["realm"].append(identity)
            finally:
                contexts.close(flush=False)
        self.row = None
        self.fields = {}

    def feed(self, data: bytes) -> None:
        # Validate each bounded chunk before the shared parser consumes it.
        # Incremental UTF8 errors otherwise discard an entire decoded chunk,
        # including already closed valid rows before the offending byte.
        buffered = len(self.utf8.getstate()[0])
        try:
            self.utf8.decode(data)
        except UnicodeDecodeError as exc:
            prefix_length = max(0, exc.start - buffered)
            if prefix_length:
                self.decoder.feed(data[:prefix_length])
            raise
        self.decoder.feed(data)

    def finish(self) -> None:
        self.utf8.decode(b"", final=True)
        self.decoder.finish()
        if self.data_count != 1 or not self.data_valid or not self.envelope_valid:
            self.invalid("invalid_data_envelope")
        self.payload.completed = not self.payload.partial_reasons

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        operations = [self.decoder.close, self.events.finish, self.identities.close, self.scan.close]
        if self.large is not None:
            operations.append(self.large.close)
        for operation in operations:
            try:
                operation()
            except OSError:
                self.payload.completed = False
                self.payload.note("storage_failure")
        # Break parser -> bound reader callbacks so input event arenas can be
        # released immediately, independently of report-owned value leases.
        self.decoder.on_string = lambda *_args: None
        self.decoder.on_primitive = None
        self.decoder.on_container = None
        self.decoder.on_container_end = None


def stream_proxmox_config_response(
    pool: Any,
    url: str,
    endpoint: str,
    *,
    headers: Mapping[str, str],
    timeout: float,
    deadline: float,
    on_finding: Callable[[dict[str, Any]], None] | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> tuple[int, ConfigPayload, dict[str, str], str | None]:
    """GET one exact-origin config response, retaining only closed valid rows."""
    if endpoint not in {"/storage", "/access/domains"} and not (
        endpoint.startswith("/access/domains/") and endpoint.count("/") == 3 and endpoint.rsplit("/", 1)[-1]
    ):
        raise ValueError("unsupported Proxmox configuration endpoint")
    reader = _ConfigReader(endpoint, deadline, on_finding, cancelled)
    payload = reader.payload
    status = 0
    failed = False
    inflater: Any = None

    def check_stop() -> None:
        reader.check_stop()

    def response_ready(code: int, response_headers: Mapping[str, str]) -> None:
        nonlocal status, inflater, failed
        check_stop()
        status = code
        encoding = next(
            (
                str(value).strip().lower()
                for key, value in response_headers.items()
                if key.lower() == "content-encoding"
            ),
            "",
        )
        if encoding == "gzip":
            inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif encoding not in {"", "identity"}:
            failed = True
            payload.note("unsupported_content_encoding")

    def chunk(data: bytes) -> None:
        nonlocal failed
        check_stop()
        if status != 200 or failed:
            return
        payload.bytes_read += len(data)
        try:
            if inflater is None:
                reader.feed(data)
            else:
                pending = data
                while pending:
                    check_stop()
                    decoded = inflater.decompress(pending, 65_536)
                    if decoded:
                        reader.feed(decoded)
                    pending = inflater.unconsumed_tail
                if inflater.unused_data:
                    raise ValueError("trailing gzip data")
        except TimeoutError:
            if not payload.cancelled:
                payload.deadline_exceeded = payload.halted = True
                payload.note("discover_time")
            raise
        except (ValueError, UnicodeError, zlib.error):
            failed = True
            payload.note("invalid_json_utf8_or_encoding")
        except OSError:
            failed = True
            payload.note("storage_failure")

    try:
        try:
            check_stop()
            response = pool.request_stream(
                "GET",
                url,
                on_chunk=chunk,
                on_response=response_ready,
                chunk_size=65_536,
                headers={**headers, "Accept-Encoding": "identity"},
                timeout=timeout,
                deadline=deadline,
                allow_cross_origin_redirects=False,
                follow_redirects_enabled=False,
                stream_response_body=True,
            )
        except (TimeoutError, OSError) as exc:
            response = HttpResponse(status, b"", {}, error=str(exc))
        if response.status in {401, 403}:
            payload.note("access_denied")
        elif response.status in {404, 405, 501}:
            payload.note("unsupported")
        elif response.status == 429:
            payload.rate_limited = payload.halted = True
            payload.note("rate_limited")
        elif response.error or response.status != 200:
            payload.note("transport_error" if response.error else "unavailable")
        elif not failed:
            try:
                check_stop()
                if inflater is not None and not inflater.eof:
                    raise ValueError("incomplete gzip stream")
                reader.finish()
            except TimeoutError:
                if not payload.cancelled:
                    payload.deadline_exceeded = payload.halted = True
                    payload.note("discover_time")
            except (ValueError, UnicodeError, zlib.error):
                payload.note("invalid_json_utf8_or_encoding")
            except OSError:
                payload.note("storage_failure")
        reader.close()
        payload.catalogue_error = "; ".join(payload.partial_reasons) or None
        result_headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
        if payload.catalogue_error:
            result_headers["x-redposture-discovery-error"] = payload.catalogue_error
        return response.status, payload, result_headers, response.error
    finally:
        reader.close()
