"""One selected-actor GET of the caller-visible Airflow configuration.

The export has no pagination. Only closed, typed options cross the callback
boundary; the response, wide identities and delayed section rows stay on disk.
Server-hidden values are left exactly as returned.
"""

from __future__ import annotations

import codecs
import hashlib
import time
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, cast

from ...clients.airflow_api import AirflowClient
from ...discovery_frontier import DiscoveryFrontier
from ...discovery_spool import SpoolingRecords
from ...discovery_values import DiskBackedText
from ...json_stream import JSONPath, JSONScalarStream
from ...scheduler import NestedSchedulerCancelled

Text = str | DiskBackedText


@dataclass(frozen=True)
class ConfigRead:
    complete: bool
    http_status: int | None
    reason: str | None = None
    bytes_read: int = 0
    options_read: int = 0


class _StopConfig(Exception):
    pass


def _identity(value: Text) -> str:
    if isinstance(value, DiskBackedText):
        return f"{value.byte_length}:{value.digest}"
    encoded = value.encode("utf-8")
    return f"{len(encoded)}:{hashlib.sha256(encoded).hexdigest()}"


class _ConfigReader:
    def __init__(self, generation: str, on_option: Callable[..., Any], check: Callable[[], None]) -> None:
        self.generation, self.on_option, self.check = generation, on_option, check
        self.identities = DiscoveryFrontier()
        self.sections_seen = False
        self.root_closed = False
        self.section: JSONPath | None = None
        self.section_name: Text | None = None
        self.section_fields: set[str] = set()
        self.section_identity: str | None = None
        self.pending: SpoolingRecords | None = None
        self.option: JSONPath | None = None
        self.fields: dict[str, Any] = {}
        self.value_kind: str | None = None
        self.pair: list[Text] = []
        self.parts: list[str] = []
        self.parts_chars = 0
        self.large: DiskBackedText | None = None
        self.options_read = 0
        self.utf8 = codecs.getincrementaldecoder("utf-8")("strict")
        self.parser = JSONScalarStream(
            self.string, on_primitive=self.primitive, on_container=self.container, on_container_end=self.end
        )

    def feed(self, chunk: bytes) -> None:
        try:
            text = self.utf8.decode(chunk)
        except UnicodeDecodeError as exc:
            # Deliver complete earlier characters from this transport chunk.
            # Strict whole-chunk decode must not discard a closed prior row.
            prefix = exc.object[: exc.start]
            if prefix:
                self.parser.feed(prefix)
            raise
        if text:
            self.parser.feed(text.encode("utf-8"))

    def finish(self) -> None:
        self.utf8.decode(b"", final=True)
        self.parser.finish()

    def invalid(self) -> None:
        raise ValueError("invalid_configuration")

    def start(self, path: JSONPath, kind: str) -> None:
        self.check()
        if not path:
            if kind != "object":
                self.invalid()
            return
        if len(path) == 1:
            if path != ("sections",) or kind != "array" or self.sections_seen:
                self.invalid()
            self.sections_seen = True
            return
        if len(path) == 2 and path[0] == "sections" and isinstance(path[1], int):
            if kind != "object":
                self.invalid()
            self.section = path
            self.section_fields = set()
            self.section_name = self.section_identity = None
            self.pending = None
            return
        if self.section is not None and path[:-1] == self.section:
            field = path[-1]
            if field not in {"name", "options"} or field in self.section_fields:
                self.invalid()
            self.section_fields.add(cast(str, field))
            if kind != ("string" if field == "name" else "array"):
                self.invalid()
            return
        if (
            self.section is not None
            and len(path) == 4
            and path[:2] == self.section
            and path[2] == "options"
            and isinstance(path[3], int)
        ):
            if kind != "object":
                self.invalid()
            self.option = path
            self.fields = {}
            self.value_kind = None
            self.pair = []
            return
        if self.option is not None and path[:-1] == self.option:
            field = path[-1]
            if field not in {"key", "value"} or field in self.fields:
                self.invalid()
            self.fields[cast(str, field)] = None
            if field == "key":
                if kind != "string":
                    self.invalid()
            elif kind == "string" or (kind == "array" and self.generation == "v2"):
                self.value_kind = kind
            else:
                self.invalid()
            return
        if self.option is not None and path[:-2] == self.option and path[-2] == "value":
            if self.value_kind != "array" or path[-1] not in {0, 1} or kind != "string":
                self.invalid()
            return
        self.invalid()

    def container(self, path: JSONPath, kind: str) -> None:
        self.start(path, kind)

    def primitive(self, item: tuple[JSONPath, Any]) -> None:
        self.start(item[0], "primitive")

    def string(self, path: JSONPath, text: str, final: bool) -> None:
        if not self.parts and self.large is None:
            self.start(path, "string")
        self.check()
        if self.large is None:
            self.parts.append(text)
            self.parts_chars += len(text)
            if self.parts_chars > 65_536:
                self.large = DiskBackedText()
                for part in self.parts:
                    self.large.append_text(part)
                self.parts.clear()
        else:
            self.large.append_text(text)
        if not final:
            return
        if self.large is None:
            value: Text = "".join(self.parts)
        else:
            self.large.finish()
            value, self.large = self.large, None
        self.parts.clear()
        self.parts_chars = 0
        if self.section is not None and path == (*self.section, "name"):
            self.section_name = value
            self.section_identity = _identity(value)
            if not self.identities.claim("section:" + self.section_identity):
                self.invalid()
            if self.pending is not None:
                for row in self.pending:
                    self.publish(row)
                self.pending = None
        elif self.option is not None and path[:-1] == self.option:
            self.fields[str(path[-1])] = value
        elif self.option is not None and path[:-2] == self.option:
            self.pair.append(value)
        else:
            self.invalid()

    def publish(self, row: Mapping[str, Any]) -> None:
        self.check()
        assert self.section_name is not None and self.section_identity is not None
        if not self.identities.claim("option:" + self.section_identity + ":" + _identity(row["key"])):
            self.invalid()
        path = f"$.sections[{row['section']}].options[{row['option']}].value"
        values = row["value"] if row["pair"] else (row["value"],)
        for index, value in enumerate(values):
            self.check()
            if (
                self.on_option(path + (f"[{index}]" if row["pair"] else ""), row["key"], value, self.section_name)
                is False
            ):
                raise _StopConfig("max_findings")
        self.options_read += 1

    def end(self, path: JSONPath, kind: str) -> None:
        self.check()
        if path == ():
            if not self.sections_seen:
                self.invalid()
            self.root_closed = True
        elif path == self.option:
            if set(self.fields) != {"key", "value"} or not isinstance(self.fields["key"], (str, DiskBackedText)):
                self.invalid()
            value = self.fields["value"]
            if self.value_kind == "array":
                if len(self.pair) != 2:
                    self.invalid()
                value = self.pair
            elif not isinstance(value, (str, DiskBackedText)):
                self.invalid()
            row = {
                "section": path[1],
                "option": path[3],
                "key": self.fields["key"],
                "value": value,
                "pair": self.value_kind == "array",
            }
            if self.section_name is None:
                if self.pending is None:
                    self.pending = SpoolingRecords()
                self.pending.append(row)
            else:
                self.publish(row)
            self.option = None
            self.fields = {}
            self.pair = []
        elif path == self.section:
            if self.section_fields != {"name", "options"} or self.section_name is None:
                self.invalid()
            self.section = None
            self.section_name = self.section_identity = None

    def close(self) -> None:
        self.parser.close()
        if self.large is not None:
            self.large.close()
            self.large = None
        # Complete values passed to callbacks retain their own leases. Pending
        # rows/identity stores are reader-owned and do not escape a failed read.
        self.pending = None
        self.fields.clear()
        self.pair.clear()
        self.parts.clear()
        self.section_name = None
        for frame in self.parser.stack:
            if isinstance(frame.key, DiskBackedText):
                frame.key.close()
            for component in frame.path:
                if isinstance(component, DiskBackedText):
                    component.close()
        self.parser.stack.clear()
        self.identities.close()


def read_exposed_server_config(
    client: AirflowClient,
    generation: str,
    *,
    deadline: float | None,
    cancelled: Callable[[], bool] | None,
    on_option: Callable[[str, Text, Text, Text], Any],
) -> ConfigRead:
    """Read exactly one confirmed generation; never change exposure or actor."""
    status: int | None = None
    reason: str | None = None
    received = 0
    gzip_decoder: Any = None
    gzip_tail = b""
    accepted = False

    def check() -> None:
        if cancelled is not None and cancelled():
            raise _StopConfig("cancelled")
        if deadline is not None and time.monotonic() >= deadline:
            raise _StopConfig("discover_time")

    reader: _ConfigReader | None = None
    try:
        check()
        if generation not in {"v1", "v2"}:
            return ConfigRead(False, None, "unsupported_generation")
        reader = _ConfigReader(generation, on_option, check)

        def on_response(http_status: int, headers: Mapping[str, str]) -> None:
            nonlocal status, gzip_decoder, gzip_tail, accepted, reason
            # The shared transport reports every redirect hop. Only the
            # current response can establish config acceptance or a denial;
            # a permitted redirect's status must not taint the final body.
            status = http_status
            reason = None
            accepted = False
            gzip_decoder = None
            gzip_tail = b""
            if http_status != 200:
                reason = f"http_{http_status}"
                return
            content_type = next((str(v).lower() for k, v in headers.items() if str(k).lower() == "content-type"), "")
            if content_type.split(";", 1)[0].strip() != "application/json":
                reason = "invalid_content_type"
                return
            encoding = next(
                (str(v).strip().lower() for k, v in headers.items() if str(k).lower() == "content-encoding"), ""
            )
            if encoding == "gzip":
                gzip_decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
            elif encoding not in {"", "identity"}:
                reason = "unsupported_encoding"
                return
            accepted = True

        def feed_gzip(chunk: bytes) -> None:
            pending = chunk
            while pending:
                check()
                assert reader is not None
                reader.feed(gzip_decoder.decompress(pending, 65_536))
                pending = gzip_decoder.unconsumed_tail
                if gzip_decoder.unused_data:
                    raise ValueError("trailing_gzip_data")

        def on_chunk(chunk: bytes) -> None:
            nonlocal received, reason, gzip_tail
            assert reader is not None
            try:
                check()
                if not accepted:
                    return
                received += len(chunk)
                if gzip_decoder is None:
                    for offset in range(0, len(chunk), 65_536):
                        check()
                        reader.feed(chunk[offset : offset + 65_536])
                else:
                    # Hold the CRC/size trailer until already decoded closed
                    # options have crossed the callback boundary. A bad CRC
                    # must not erase their prefix from a single large chunk.
                    pending = gzip_tail + chunk
                    gzip_tail = pending[-8:]
                    feed_gzip(pending[:-8])
            except _StopConfig as exc:
                reason = str(exc)
                raise
            except NestedSchedulerCancelled:
                reason = "cancelled"
                raise
            except (UnicodeError, ValueError, zlib.error):
                reason = "invalid_configuration"
                raise
            except OSError:
                reason = "storage_failure"
                raise

        response = client.get_stream(
            f"/api/{generation}/config",
            on_chunk=on_chunk,
            on_response=on_response,
            extra_headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            deadline=deadline,
            allow_cross_origin_redirects=False,
            stream_response_body=True,
        )
        status = response.http_status
        if response.transport_error:
            reason = reason or "transport_error"
        elif response.truncated:
            reason = reason or "response_truncated"
        elif status != 200:
            reason = reason or f"http_{status}"
        elif not accepted:
            reason = reason or "invalid_configuration"
        else:
            if gzip_decoder is not None:
                feed_gzip(gzip_tail)
                if not gzip_decoder.eof:
                    reason = "invalid_gzip"
            if reason is None:
                reader.finish()
                if not reader.root_closed:
                    reason = "invalid_configuration"
    except _StopConfig as exc:
        reason = str(exc)
    except NestedSchedulerCancelled:
        reason = "cancelled"
    except (UnicodeError, ValueError, zlib.error):
        reason = "invalid_configuration"
    except OSError:
        reason = "storage_failure"
    finally:
        if reader is not None:
            reader.close()
    return ConfigRead(reason is None, status, reason, received, reader.options_read if reader is not None else 0)
