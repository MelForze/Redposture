"""Strict XML events with disk-backed names/attributes and bounded token state.

Raw untrusted headers never enter a parser that buffers a whole start tag.
Only UTF-8 and XML's predefined/numeric references are accepted; no DTD,
external entity, DOM, complete header or source-size limit is involved.
"""

from __future__ import annotations

import codecs
import hashlib
import re
from collections.abc import Callable
from typing import Any, cast

from ...discovery_frontier import DiscoveryFrontier
from ...discovery_paths import Text
from ...discovery_values import DiskBackedText
from ...json_stream import DiskJSONKey

_SPACE = " \t\r\n"
_INVALID = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
_INVALID11 = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f\ud800-\udfff\ufffe\uffff]")
_DECL_LINE_END = re.compile(r"[\u0085\u2028]")
_ROOT_CHAR = re.compile(r"[\w.$-]+\Z")
_ENTITIES = {"lt": "<", "gt": ">", "amp": "&", "apos": "'", "quot": '"'}


def _xml_character(number: int, *, xml11: bool = False) -> bool:
    return (
        number in {9, 10, 13}
        or (1 if xml11 else 0x20) <= number <= 0xD7FF
        or 0xE000 <= number <= 0xFFFD
        or 0x10000 <= number <= 0x10FFFF
    )


def _name_start(char: str) -> bool:
    number = ord(char)
    return (
        char in ":_"
        or "A" <= char <= "Z"
        or "a" <= char <= "z"
        or 0xC0 <= number <= 0xD6
        or 0xD8 <= number <= 0xF6
        or 0xF8 <= number <= 0x2FF
        or 0x370 <= number <= 0x37D
        or 0x37F <= number <= 0x1FFF
        or 0x200C <= number <= 0x200D
        or 0x2070 <= number <= 0x218F
        or 0x2C00 <= number <= 0x2FEF
        or 0x3001 <= number <= 0xD7FF
        or 0xF900 <= number <= 0xFDCF
        or 0xFDF0 <= number <= 0xFFFD
        or 0x10000 <= number <= 0xEFFFF
    )


def _name_character(char: str) -> bool:
    number = ord(char)
    return (
        _name_start(char)
        or char in "-."
        or "0" <= char <= "9"
        or number == 0xB7
        or 0x300 <= number <= 0x36F
        or 0x203F <= number <= 0x2040
    )


class XMLText:
    """One complete scalar/name; transfer its lease only at a closing token."""

    def __init__(self, *, name: bool = False) -> None:
        self.parts: list[str] = []
        self.length = 0
        self.disk: DiskBackedText | None = None
        self.name = name

    def append(self, text: str) -> None:
        self.length += len(text)
        if self.disk is None and self.length > 65_536:
            self.disk = DiskJSONKey() if self.name else DiskBackedText()
            for part in self.parts:
                self.disk.append_text(part)
            self.parts.clear()
        if self.disk is None:
            self.parts.append(text)
        else:
            self.disk.append_text(text)

    def finish(self) -> Text:
        if self.disk is None:
            value: Text = "".join(self.parts)
        else:
            self.disk.finish()
            value, self.disk = self.disk, None
        self.parts.clear()
        self.length = 0
        return value

    def close(self) -> None:
        if self.disk is not None:
            self.disk.close()
            self.disk = None
        self.parts.clear()


class _References:
    """XML entities only; numeric digit runs never accumulate a token string."""

    def __init__(
        self,
        emit: Callable[[str], None],
        *,
        attribute: bool = False,
        valid: Callable[[int], bool] = _xml_character,
    ) -> None:
        self.emit, self.attribute = emit, attribute
        self.valid = valid
        self.active = False
        self.name = ""
        self.numeric = False
        self.base = 10
        self.number = 0
        self.digits = False

    def feed(self, text: str) -> None:
        position = 0
        while position < len(text):
            if not self.active:
                end = text.find("&", position)
                end = len(text) if end < 0 else end
                value = text[position:end]
                if self.attribute:
                    if "<" in value:
                        raise ValueError("raw_less_than_in_attribute")
                    value = value.replace("\n", " ").replace("\t", " ")
                if value:
                    self.emit(value)
                position = end
                if position == len(text):
                    return
                self.active = True
                self.name = ""
                self.numeric = self.digits = False
                self.base, self.number = 10, 0
                position += 1
                continue
            char = text[position]
            if not self.name and not self.numeric and char == "#":
                self.numeric = True
                self.name = "#"
            elif self.numeric:
                if self.name == "#" and not self.digits and char == "x":
                    self.name = "#x"
                    self.base = 16
                elif char in ("0123456789abcdefABCDEF" if self.base == 16 else "0123456789"):
                    self.digits = True
                    self.number = min(0x110000, self.number * self.base + int(char, self.base))
                elif char == ";" and self.digits and self.valid(self.number):
                    self.emit(chr(self.number))
                    self.active = False
                else:
                    raise ValueError("invalid_xml_character_reference")
            elif char == ";" and self.name in _ENTITIES:
                self.emit(_ENTITIES[self.name])
                self.active = False
            elif char.isascii() and char.isalpha() and len(self.name) < 5:
                self.name += char
            else:
                raise ValueError("unknown_xml_entity")
            position += 1

    def finish(self) -> None:
        if self.active:
            raise ValueError("unfinished_xml_entity")


class BoundedXMLStream:
    """A strict, non-expanding XML tokenizer with at most one active value."""

    def __init__(
        self,
        start: Callable[[Text], None],
        text: Callable[[str], None],
        end: Callable[[Text], None],
        attribute: Callable[[Text, Text], None],
        *,
        check: Callable[[], Any] | None = None,
    ) -> None:
        self.on_start, self.on_text, self.on_end, self.on_attribute = start, text, end, attribute
        self.check = check
        self.decoder = codecs.getincrementaldecoder("utf-8")("strict")
        self.mode = "content"
        self.stack: list[Text] = []
        self.root_seen = self.root_closed = False
        self.declaration = False
        self.declaration_seen = False
        self.declaration_allowed = True
        self.declaration_fields: list[str] = []
        self.first = True
        self.version = "1.0"
        self.input_mode = "prefix"
        self.input_prefix = ""
        self.declaration_tail = ""
        self.cr = ""
        self.failed = self.closed = False
        self.name: XMLText | None = None
        self.name_kind = ""
        self.root_name_valid = True
        self.current_attribute: Text | None = None
        self.value: XMLText | None = None
        self.attribute_references: _References | None = None
        self.attributes_seen: DiscoveryFrontier | None = None
        self.quote = ""
        self.special = ""
        self.tail = ""
        self.text_tail = ""
        self.references = _References(self._text, valid=self._reference_character)

    def _reference_character(self, number: int) -> bool:
        return _xml_character(number, xml11=self.version == "1.1")

    def _text(self, text: str) -> None:
        if not self.stack:
            if any(char not in _SPACE for char in text):
                raise ValueError("text_outside_configuration_root")
            if text:
                self.declaration_allowed = False
            return
        self.on_text(text)

    def _content(self, raw: str) -> None:
        if not self.stack and any(char not in _SPACE for char in raw):
            raise ValueError("text_outside_configuration_root")
        if "]]>" in self.text_tail + raw:
            raise ValueError("cdata_close_outside_cdata")
        self.text_tail = (self.text_tail + raw)[-2:]
        self.references.feed(raw)

    def _begin_name(self, kind: str, first: str) -> None:
        if not _name_start(first):
            raise ValueError("invalid_xml_name")
        self.name = XMLText(name=True)
        self.name_kind = kind
        self.root_name_valid = bool(re.fullmatch(r"[A-Za-z_]", first))
        self.mode = "name"

    def _finish_name(self) -> None:
        assert self.name is not None
        value = self.name.finish()
        self.name = None
        kind = self.name_kind
        if kind == "start":
            if self.root_closed or (self.root_seen and not self.stack):
                raise ValueError("multiple_configuration_roots")
            if len(self.stack) >= 256:
                raise ValueError("configuration_nesting_unsupported")
            if isinstance(value, DiskBackedText):
                cast(Any, value)._jenkins_root_name_valid = self.root_name_valid
            self.root_seen = True
            self.stack.append(value)
            self.on_start(value)
            self.declaration_allowed = False
            self.mode = "before_attribute"
        elif kind == "end":
            if not self.stack or value != self.stack[-1]:
                raise ValueError("mismatched_xml_close")
            self.mode = "after_close_name"
        elif kind == "attribute":
            if self.attributes_seen is None:
                self.attributes_seen = DiscoveryFrontier()
            digest = value.digest if isinstance(value, DiskBackedText) else hashlib.sha256(value.encode()).hexdigest()
            if not self.attributes_seen.claim(digest):
                raise ValueError("duplicate_xml_attribute")
            self.current_attribute = value
            if self.declaration and (not isinstance(value, str) or value not in {"version", "encoding", "standalone"}):
                raise ValueError("invalid_xml_declaration_attribute")
            self.mode = "after_attribute_name"
        else:
            if value != "xml" or not self.declaration_allowed or self.declaration_seen or self.root_seen:
                raise ValueError("unsupported_xml_processing_instruction")
            self.declaration = True
            self.declaration_seen = True
            self.mode = "before_attribute"

    def _attribute_done(self) -> None:
        assert self.value is not None and self.attribute_references is not None
        assert self.current_attribute is not None
        self.attribute_references.finish()
        value = self.value.finish()
        field = self.current_attribute
        self.value = None
        self.attribute_references = None
        self.current_attribute = None
        if self.declaration:
            if not self.declaration_fields and field != "version":
                raise ValueError("xml_declaration_version_required")
            if field == "version" and (
                self.declaration_fields or not isinstance(value, str) or value not in {"1.0", "1.1"}
            ):
                raise ValueError("invalid_xml_declaration_version")
            if field == "version":
                assert isinstance(value, str)
                self.version = value
            if field == "standalone" and (not isinstance(value, str) or value not in {"yes", "no"}):
                raise ValueError("invalid_xml_declaration_standalone")
            if field == "encoding":
                if "standalone" in self.declaration_fields:
                    raise ValueError("invalid_xml_declaration_order")
                chunks = value.iter_text_chunks() if isinstance(value, DiskBackedText) else (value,)
                first = True
                for part in chunks:
                    if (first and (not part or not part[0].isascii() or not part[0].isalpha())) or not re.fullmatch(
                        r"[A-Za-z0-9._-]+", part
                    ):
                        raise ValueError("invalid_xml_encoding_name")
                    first = False
                if first:
                    raise ValueError("invalid_xml_encoding_name")
            self.declaration_fields.append(str(field))
        else:
            self.on_attribute(field, value)
        self.mode = "after_attribute_value"

    def _header_done(self, *, self_close: bool = False) -> None:
        if self.attributes_seen is not None:
            self.attributes_seen.close()
            self.attributes_seen = None
        if self.declaration:
            if not self.declaration_fields or self_close:
                raise ValueError("invalid_xml_declaration")
            self.declaration = False
            self.declaration_allowed = False
        elif self_close:
            value = self.stack[-1]
            self.on_end(value)
            self.stack.pop()
            self.root_closed = not self.stack
        self.mode = "content"

    def _process(self, data: str) -> None:
        position = 0
        while position < len(data):
            if self.check is not None:
                self.check()
            char = data[position]
            if self.mode == "content":
                end = data.find("<", position)
                end = len(data) if end < 0 else end
                self._content(data[position:end])
                position = end
                if position < len(data):
                    self.references.finish()
                    self.text_tail = ""
                    self.mode = "less_than"
                    position += 1
            elif self.mode == "less_than":
                if char == "/":
                    self.mode = "close_start"
                    position += 1
                elif char == "!":
                    self.special = ""
                    self.mode = "special"
                    self.declaration_allowed = False
                    position += 1
                elif char == "?":
                    self.mode = "pi_start"
                    position += 1
                else:
                    self._begin_name("start", char)
            elif self.mode in {"close_start", "pi_start"}:
                self._begin_name("end" if self.mode == "close_start" else "pi", char)
            elif self.mode == "name":
                start = position
                while position < len(data) and _name_character(data[position]):
                    position += 1
                part = data[start:position]
                if part:
                    assert self.name is not None
                    self.name.append(part)
                    self.root_name_valid &= _ROOT_CHAR.fullmatch(part) is not None
                if position < len(data):
                    self._finish_name()
            elif self.mode == "before_attribute":
                if char in _SPACE:
                    position += 1
                elif char == ">" and not self.declaration:
                    self._header_done()
                    position += 1
                elif char == "/" and not self.declaration:
                    self.mode = "self_close"
                    position += 1
                elif char == "?" and self.declaration:
                    self.mode = "declaration_close"
                    position += 1
                else:
                    self._begin_name("attribute", char)
            elif self.mode == "after_attribute_name":
                if char in _SPACE:
                    position += 1
                elif char == "=":
                    self.mode = "attribute_quote"
                    position += 1
                else:
                    raise ValueError("xml_attribute_equals_required")
            elif self.mode == "attribute_quote":
                if char in _SPACE:
                    position += 1
                elif char in "\"'":
                    self.quote = char
                    self.value = XMLText()
                    self.attribute_references = _References(
                        self.value.append, attribute=True, valid=self._reference_character
                    )
                    self.mode = "attribute_value"
                    position += 1
                else:
                    raise ValueError("xml_attribute_quote_required")
            elif self.mode == "attribute_value":
                end = data.find(self.quote, position)
                end = len(data) if end < 0 else end
                assert self.attribute_references is not None
                if self.declaration and "&" in data[position:end]:
                    raise ValueError("invalid_xml_declaration_reference")
                self.attribute_references.feed(data[position:end])
                position = end
                if position < len(data):
                    self._attribute_done()
                    position += 1
            elif self.mode == "after_attribute_value":
                if char in _SPACE:
                    self.mode = "before_attribute"
                    position += 1
                elif (char in "/>" and not self.declaration) or (char == "?" and self.declaration):
                    self.mode = "before_attribute"
                else:
                    raise ValueError("xml_attributes_require_whitespace")
            elif self.mode in {"self_close", "declaration_close"}:
                if char != ">":
                    raise ValueError("invalid_xml_header_close")
                self._header_done(self_close=self.mode == "self_close")
                position += 1
            elif self.mode == "after_close_name":
                if char in _SPACE:
                    position += 1
                elif char == ">":
                    value = self.stack[-1]
                    self.on_end(value)
                    self.stack.pop()
                    self.root_closed = not self.stack
                    self.mode = "content"
                    position += 1
                else:
                    raise ValueError("invalid_xml_close_tag")
            elif self.mode == "special":
                self.special += char
                position += 1
                if self.special == "--":
                    self.tail = ""
                    self.mode = "comment"
                elif self.special == "[CDATA[":
                    if not self.stack:
                        raise ValueError("cdata_outside_configuration_root")
                    self.tail = ""
                    self.mode = "cdata"
                elif not ("--".startswith(self.special) or "[CDATA[".startswith(self.special)):
                    raise ValueError("xml_dtd_or_entity_forbidden")
            elif self.mode == "comment":
                rest = self.tail + data[position:]
                marker = rest.find("--")
                if marker < 0:
                    self.tail = "-" if rest.endswith("-") else ""
                    return
                if marker + 2 == len(rest):
                    self.tail = "--"
                    return
                if rest[marker + 2] != ">":
                    raise ValueError("invalid_xml_comment")
                position += marker + 3 - len(self.tail)
                self.tail = ""
                self.mode = "content"
            elif self.mode == "cdata":
                rest = self.tail + data[position:]
                marker = rest.find("]]>")
                if marker < 0:
                    carry = min(2, len(rest))
                    if len(rest) > carry:
                        self.on_text(rest[:-carry])
                    self.tail = rest[-carry:]
                    return
                if marker:
                    self.on_text(rest[:marker])
                position += marker + 3 - len(self.tail)
                self.tail = ""
                self.mode = "content"
            else:
                raise ValueError("invalid_xml_parser_state")

    def _normalized(self, text: str, *, final: bool = False, declaration: bool = False) -> None:
        text = self.cr + text
        self.cr = ""
        if text.endswith("\r") and not final:
            text, self.cr = text[:-1], "\r"
        if declaration:
            invalid_line = _DECL_LINE_END.search(text)
            if invalid_line is not None:
                self._normalized(text[: invalid_line.start()], final=True)
                raise ValueError("invalid_xml_declaration_line_end")
        if self.version == "1.1" and not declaration:
            text = text.replace("\r\n", "\n").replace("\r\u0085", "\n").replace("\r", "\n")
            text = text.replace("\u0085", "\n").replace("\u2028", "\n")
            invalid = _INVALID11.search(text)
        else:
            text = text.replace("\r\n", "\n").replace("\r", "\n")
            invalid = _INVALID.search(text)
        if invalid is not None:
            self._process(text[: invalid.start()])
            raise ValueError("invalid_xml_character")
        if text:
            self._process(text)

    def _declaration_input(self, text: str, *, final: bool) -> None:
        text = self.declaration_tail + text
        self.declaration_tail = ""
        while text:
            end = text.find("?>")
            if end < 0:
                if not final and text.endswith("?"):
                    text, self.declaration_tail = text[:-1], "?"
                self._normalized(text, final=final, declaration=True)
                return
            self._normalized(text[: end + 2], declaration=True)
            text = text[end + 2 :]
            if self.declaration_seen and not self.declaration:
                self.input_mode = "body"
                self._normalized(text, final=final)
                return

    def _decoded(self, text: str, *, final: bool = False) -> None:
        if self.first and text:
            text = text.removeprefix("\ufeff")
            self.first = False
        if self.input_mode == "prefix":
            # Six characters suffice to distinguish an initial XML declaration
            # from ordinary root syntax. Never hold the declaration itself.
            needed = max(0, 6 - len(self.input_prefix))
            self.input_prefix += text[:needed]
            text = text[needed:]
            if not final and len(self.input_prefix) < 6 and "<?xml".startswith(self.input_prefix):
                return
            prefix, self.input_prefix = self.input_prefix, ""
            self.input_mode = (
                "declaration" if prefix.startswith("<?xml") and len(prefix) > 5 and prefix[5] in _SPACE else "body"
            )
            text = prefix + text
        if self.input_mode == "declaration":
            self._declaration_input(text, final=final)
        else:
            self._normalized(text, final=final)

    def feed(self, data: bytes) -> None:
        if self.failed or self.closed:
            raise ValueError("xml_reader_closed")
        try:
            for start in range(0, len(data), 65_536):
                if self.check is not None:
                    self.check()
                try:
                    text = self.decoder.decode(data[start : start + 65_536])
                except UnicodeDecodeError as exc:
                    if exc.start:
                        self._decoded(exc.object[: exc.start].decode("utf-8"))
                    raise
                self._decoded(text)
        except BaseException:
            self.failed = True
            raise

    def finish(self) -> None:
        if self.failed or self.closed:
            raise ValueError("xml_reader_closed")
        self._decoded(self.decoder.decode(b"", final=True), final=True)
        self.references.finish()
        if self.mode != "content" or self.stack or not self.root_seen or not self.root_closed:
            raise ValueError("incomplete_xml_document")

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        if self.name is not None:
            self.name.close()
            self.name = None
        if self.value is not None:
            self.value.close()
            self.value = None
        if self.attributes_seen is not None:
            self.attributes_seen.close()
            self.attributes_seen = None
        self.stack.clear()
        self.input_prefix = self.declaration_tail = self.cr = ""
        self.references.emit = lambda _text: None
        self.attribute_references = None
        self.on_start = self.on_text = self.on_end = lambda _value: None
        self.on_attribute = lambda _name, _value: None
        self.check = None
