"""MinIO-only scanner boundary for authenticated exported plaintext records."""

from __future__ import annotations

import codecs
import re
import time
from typing import Any
from urllib.parse import urlsplit

from ...data_discovery import _scan_portioned_value
from ...discovery_spool import SpoolingRecords
from ...discovery_text import _Value
from ...discovery_values import DiskBackedText
from ...secret_detection import fingerprint
from .admin_config import ENDPOINT, SOURCE, ConfigDecodeError, read_admin_config

_SPACE = re.compile(r"\s")
_KEY_END = re.compile(r"[=\s]")
_QUOTE_END = re.compile(r'["\n]')
_NEVER = re.compile(r"(?!)")


def _chunks(value: Any):
    if isinstance(value, DiskBackedText):
        yield from value.iter_text_chunks(max_chars=65536)
    else:
        yield value


def _release(value: Any) -> None:
    if isinstance(value, DiskBackedText):
        value.close()


def _line_body(value: Any):
    # Only the formatter's final LF is removed. A literal CR/backslash in a
    # returned environment value belongs to that value, not an escape dialect.
    tail = ""
    for part in _chunks(value):
        text = tail + part
        if len(text) > 1:
            yield text[:-1]
        tail = text[-1:]
    if tail and tail != "\n":
        yield tail


class _Cursor:
    def __init__(self, value: Any, check: Any) -> None:
        self.parts, self.check = iter(_line_body(value)), check
        self.text, self.offset = "", 0

    def fill(self) -> bool:
        while self.offset >= len(self.text):
            self.check()
            self.text = next(self.parts, "")
            self.offset = 0
            if not self.text:
                return False
        return True

    def peek(self) -> str:
        return self.text[self.offset] if self.fill() else ""

    def pop(self) -> str:
        char = self.peek()
        self.offset += bool(char)
        return char

    def spaces(self) -> None:
        while self.fill():
            match = re.match(r"[ \t]+", self.text[self.offset :])
            if match is None:
                return
            self.offset += match.end()

    def take(self, delimiter: Any) -> Any:
        capture = _Value(65536)
        try:
            while self.fill():
                end = delimiter.search(self.text, self.offset)
                stop = end.start() if end is not None else len(self.text)
                capture.append(self.text[self.offset : stop])
                self.offset = stop
                if end is not None:
                    break
            return capture.finish()
        finally:
            capture.close()

    def close(self) -> None:
        close = getattr(self.parts, "close", None)
        if close is not None:
            close()


def _name(value: Any, *, environment: bool = False) -> bool:
    first = True
    for text in _chunks(value):
        if first:
            if not text or (not text.startswith("MINIO_") if environment else re.match(r"[A-Za-z_]", text) is None):
                return False
            first = False
        if re.fullmatch(r"[A-Z0-9_]+" if environment else r"[A-Za-z0-9_.-]+", text) is None:
            return False
    length = value.byte_length if isinstance(value, DiskBackedText) else len(value)
    return not first and (length > 6 if environment else True)


def _header(value: Any) -> bool:
    first, target, target_present = True, False, False
    for text in _chunks(value):
        if first:
            if not text or not "a" <= text[0] <= "z":
                return False
            first = False
        if not target:
            head, separator, text = text.partition(":")
            if re.fullmatch(r"[a-z0-9_]*", head) is None:
                return False
            target = bool(separator)
            if not target:
                continue
        if _SPACE.search(text):
            return False
        target_present |= bool(text)
    return not first and (not target or target_present)


def _native_fields(value: Any, publish: Any, line: int, check: Any) -> None:
    cursor = _Cursor(value, check)
    header = name = field = None
    staged = SpoolingRecords()
    quoted_seen = False
    try:
        cursor.spaces()
        comment = cursor.peek() == "#"
        if comment:
            cursor.pop()
            cursor.spaces()
        if not cursor.peek():
            return
        if cursor.peek() == "M":
            name = cursor.take(_KEY_END)
            if not _name(name, environment=True) or cursor.pop() != "=":
                raise ConfigDecodeError("invalid_export_text")
            field = cursor.take(_NEVER)
            publish(field, line, name)
            return
        # Opaque ordinary comments contain no KV assignment. Disabled native
        # subsystem records, which do contain assignments, are still parsed.
        if comment and not any("=" in text for text in _chunks(value)):
            return
        header = cursor.take(_SPACE)
        if not _header(header) or not cursor.peek():
            raise ConfigDecodeError("invalid_export_text")
        cursor.spaces()
        while cursor.peek():
            check()
            name = cursor.take(_KEY_END)
            if not _name(name) or cursor.pop() != "=":
                raise ConfigDecodeError("invalid_export_text")
            quoted = cursor.peek() == '"'
            if quoted:
                quoted_seen = True
                cursor.pop()
                field = cursor.take(_QUOTE_END)
                if cursor.pop() != '"' or cursor.peek() not in {"", " ", "\t"}:
                    raise ConfigDecodeError("ambiguous_export_literal")
            else:
                field = cursor.take(_SPACE)
                if any('"' in text or "\n" in text or "\r" in text for text in _chunks(field)):
                    raise ConfigDecodeError("ambiguous_export_literal")
            if cursor.peek() not in {"", " ", "\t"}:
                raise ConfigDecodeError("invalid_export_text")
            # Native values have literal backslashes. Delimiters such as comma,
            # semicolon and ampersand are data, not generic shell separators.
            # Quoted fields wait for the entire line grammar: an inner raw quote
            # must not turn an ambiguous record into a published prefix.
            if quoted_seen:
                staged.append({"name": name, "value": field})
            else:
                publish(field, line, name)
            _release(name)
            _release(field)
            name = field = None
            cursor.spaces()
        for item in staged:
            check()
            publish(item["value"], line, item["name"])
    finally:
        cursor.close()
        _release(header)
        _release(name)
        _release(field)


class _Lines:
    def __init__(self, publish: Any, check: Any) -> None:
        self.publish, self.check = publish, check
        self.decoder = codecs.getincrementaldecoder("utf-8")("strict")
        self.value = _Value(65536)
        self.line = 1

    def append(self, text: str) -> None:
        self.check()
        self.value.append(text)

    def emit(self) -> None:
        nonempty = self.value.nonspace
        value = self.value.finish()
        self.value = _Value(65536)
        try:
            if nonempty:
                _native_fields(value, self.publish, self.line, self.check)
        finally:
            if isinstance(value, DiskBackedText):
                value.close()
            self.line += 1

    def text(self, value: str) -> None:
        for part in value.splitlines(keepends=True):
            self.append(part)
            if part.endswith("\n"):
                self.emit()

    def feed(self, chunk: bytes) -> None:
        self.check()
        try:
            text = self.decoder.decode(chunk)
        except UnicodeDecodeError as exc:
            self.text(exc.object[: exc.start].decode("utf-8"))
            raise
        self.text(text)

    def finish(self) -> None:
        self.text(self.decoder.decode(b"", final=True))
        if self.value.length:
            self.emit()

    def close(self) -> None:
        self.value.close()


def scan_admin_config(
    client: Any, result: Any, budget: Any, registry: Any, on_finding: Any, cancelled: Any, checkpoint: Any
) -> bool:
    manifest = result.source_manifest
    manifest.request(SOURCE, scope="selected_actor_complete_export")
    manifest.finish(SOURCE, complete=True)
    if checkpoint is not None:
        checkpoint.sources(manifest.result(), pending=SOURCE)
    before = result._partial_events
    deadline = budget._started + budget.time_budget if budget.time_budget is not None else None
    route = urlsplit(str(getattr(client, "base_url", "") or "")).path.rstrip("/") + ENDPOINT

    def check() -> None:
        if cancelled is not None and cancelled():
            raise ConfigDecodeError("cancelled")
        if deadline is not None and time.monotonic() >= deadline:
            raise ConfigDecodeError("discover_time")

    def publish(value: Any, line: int, name: Any) -> None:
        check()
        matches, _, covered = _scan_portioned_value(
            {name: value} if isinstance(name, DiskBackedText) else value,
            "$",
            max(64, min(budget.chunk_size, 65536)),
            _deadline=deadline,
            **({} if isinstance(name, DiskBackedText) else {"_field_name": name}),
        )
        if not covered:
            result._partial("admin_configuration:unscannable_continuous_field")
        place = f"{route}#plaintext:L{line}"
        for match in matches:
            check()
            identity = ("value", fingerprint(match.value))
            finding = {
                "type": match.detector,
                "confidence": match.confidence,
                "detectors": list(match.rule_ids),
                "fingerprint": identity[1],
                "value": match.value,
                "object_path": "$",
                "configuration_field": name,
                "source_kind": "admin_configuration",
                "place": place,
                "plaintext_line": line,
            }
            created = registry.add(
                finding,
                identity=identity,
                order_key=f"admin:{line:020d}",
                location={
                    "source_kind": "admin_configuration",
                    "place": place,
                    "object_path": "$",
                    "configuration_field": name,
                    "plaintext_line": line,
                },
            )
            if created and on_finding is not None:
                if on_finding(finding) is not False:
                    registry.mark_emitted(*identity)
            if checkpoint is not None:
                checkpoint.progress(result.partial_reasons, result.bytes_read)

    lines = _Lines(publish, check)
    outcome = None
    try:
        with manifest.guard(SOURCE):
            outcome = read_admin_config(client, deadline=deadline, cancelled=cancelled, on_plaintext=lines.feed)
            if outcome.complete:
                try:
                    lines.finish()
                except (UnicodeError, ValueError):
                    result._partial("admin_configuration:invalid_plaintext")
                except OSError:
                    result._partial("admin_configuration:storage_failure")
            else:
                result._partial("admin_configuration:" + str(outcome.reason))
            result.bytes_read += outcome.bytes_read
            result.admin_config_plaintext_bytes = outcome.plaintext_bytes
            result.admin_config_argon2_memory_bytes = outcome.argon2_memory_bytes
            complete = outcome.complete and result._partial_events == before
            if complete:
                manifest.read(SOURCE)
            manifest.finish(
                SOURCE,
                complete=complete,
                denied=outcome.http_status in {401, 403},
                unsupported=outcome.http_status in {404, 405, 501}
                or outcome.reason in {"unsupported_transport", "unsupported_encryption", "unsupported_crypto_backend"},
            )
    finally:
        lines.close()
        if checkpoint is not None:
            checkpoint.sources(manifest.result())
            checkpoint.progress(result.partial_reasons, result.bytes_read)
    return outcome is not None and (outcome.http_status == 429 or outcome.reason in {"cancelled", "discover_time"})
