"""Completed Oracle SQL literals and comments, without evaluating expressions."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from ...discovery_sql import SQLLiteral
from ...discovery_text import _Value
from ...discovery_values import DiskBackedText

_TOKEN = re.compile(r"(?<![\w$#])(?:n?q)'([^\s])|(?<![\w$#])n'|--|/\*|['\"]", re.I)
_BOUNDARY_WORDS = frozenset(
    {
        "AS",
        "BEGIN",
        "BODY",
        "CREATE",
        "DECLARE",
        "DEFAULT",
        "ELSE",
        "ELSIF",
        "END",
        "EXCEPTION",
        "FOR",
        "FUNCTION",
        "IF",
        "IN",
        "IS",
        "LOOP",
        "OR",
        "OUT",
        "PACKAGE",
        "PROCEDURE",
        "REPLACE",
        "RETURN",
        "THEN",
        "TRIGGER",
        "TYPE",
        "WHEN",
        "WHILE",
    }
)


class _Binding:
    """One lexical candidate, not a suffix of arbitrarily formatted code.

    Whitespace/comments can separate tokens but cannot join identifiers or the
    two characters of an operator. Retain a <=128-byte identifier and the
    finite declaration shape: name [CONSTANT] qualified_type [(...)]
    [NOT NULL] :=. Other values, literals and quoted identifiers clear it.
    """

    def __init__(self) -> None:
        self.word = ""
        self.word_bytes = 0
        self.word_open = self.word_overflow = False
        self.operator = ""
        self.binding: str | None = None
        self.name: str | None = None
        self.phase = "none"
        self.last_word: str | None = None
        self.last_kind = ""
        self.parameters = 0

    def clear(self) -> None:
        self.binding = self.name = self.last_word = None
        self.phase = "none"
        self.last_kind = ""
        self.parameters = 0

    def identifier(self, value: str | None, *, quoted: bool = False) -> None:
        prior = self.last_word if self.last_kind == "identifier" else None
        self.binding = None
        if value is None:
            self.clear()
            return
        # A quoted name can use a reserved word; its case and spelling are
        # significant. It is still a binding name, never a string value.
        keyword = "" if quoted else value.upper()
        if keyword == "CONSTANT" and self.phase == "name":
            self.phase = "constant"
        elif keyword == "NOT" and self.phase in {"type", "after_parameters"}:
            self.phase = "not"
        elif keyword == "NULL" and self.phase == "not":
            self.phase = "null"
        elif keyword in _BOUNDARY_WORDS or keyword in {"CONSTANT", "NOT", "NULL"}:
            self.clear()
            return
        elif self.phase in {"name", "constant", "dot"}:
            self.phase = "type"
        elif self.phase == "type" and prior is not None:
            # A new declaration can follow structural words or an unrelated
            # identifier; keep only its final name/type pair, never all code.
            self.name, self.phase = prior, "type"
        else:
            self.name, self.phase = value, "name"
        self.last_word, self.last_kind = value, "identifier"

    def symbol(self, value: str) -> None:
        if value in {":=", "=>", "="}:
            label = self.last_word if self.last_kind == "identifier" else None
            if value == ":=" and self.phase in {"type", "after_parameters", "null"}:
                label = self.name
            self.clear()
            self.binding = label
            return
        self.binding = None
        if value == "." and self.phase == "type":
            self.phase = "dot"
        elif value == "(" and self.phase == "type":
            self.phase, self.parameters = "parameters", 0
        else:
            self.clear()
        self.last_word, self.last_kind = None, "symbol"

    def boundary(self) -> None:
        """Finish a token at trivia/literal boundaries without erasing it."""
        if self.word_open:
            self.identifier(None if self.word_overflow else self.word)
            self.word = ""
            self.word_bytes = 0
            self.word_open = self.word_overflow = False
        if self.operator:
            operator, self.operator = self.operator, ""
            self.symbol(operator)

    def feed(self, text: str) -> None:
        for char in text:
            if self.phase == "parameters":
                if char == ")":
                    self.phase, self.last_kind = "after_parameters", "symbol"
                elif char == "(" or self.parameters >= 128:
                    self.clear()
                else:
                    self.parameters += 1
                continue
            is_word = char.isalnum() or char in "_$#"
            if self.word_open and is_word:
                self.word_bytes += len(char.encode("utf-8"))
                if self.word_bytes <= 128:
                    self.word += char
                else:
                    self.word_overflow = True
                continue
            if self.word_open:
                self.boundary()
            if self.operator:
                operator, self.operator = self.operator, ""
                if (operator, char) in {(":", "="), ("=", ">")}:
                    self.symbol(operator + char)
                    continue
                self.symbol(operator)
            if char.isalpha():
                self.word, self.word_bytes = char, len(char.encode("utf-8"))
                self.word_open = True
            elif char.isspace():
                continue
            elif char in ":=":
                self.operator = char
            else:
                self.symbol(char)

    def literal(self) -> str | None:
        self.boundary()
        label = self.binding
        self.clear()
        return label

    def unrelated(self) -> None:
        self.boundary()
        self.clear()


def scan(
    value: str | DiskBackedText,
    *,
    check: Callable[[], None],
    emit: Callable[[Any, str | None, int, int, str], None],
    partial: Callable[[str], None],
) -> None:
    """Decode Oracle quotes exactly, retaining only one disk-backed scalar.

    Returned strings are inspected as data. Concatenation, functions, dynamic
    code, named program references and job scheduling are never evaluated.
    """
    state = "code"
    pending = marker = ""
    binding = _Binding()
    offset = start = 0
    label: str | None = None
    literal: SQLLiteral | None = None
    builder: _Value | None = None

    def consume(count: int) -> str:
        nonlocal offset, pending
        text, pending = pending[:count], pending[count:]
        offset += count
        return text

    def publish(current: Any, kind: str) -> None:
        emit(current, label if kind == "literal" else None, start, offset, kind)

    def process(final: bool) -> None:
        nonlocal state, marker, start, label, literal, builder
        while pending:
            check()
            if state == "code":
                event = _TOKEN.search(pending)
                if event is None:
                    amount = len(pending) if final else max(0, len(pending) - 4)
                    if amount:
                        binding.feed(consume(amount))
                    return
                # An alternative quote head can end at a transport boundary
                # before its delimiter is available. Do not reinterpret the
                # opening quote as an ordinary literal in that case.
                if not final and event.group() == "'" and event.end() == len(pending):
                    before = pending[: event.start()]
                    if re.search(r"(?<![\w$#])n?q$", before, re.I):
                        amount = max(0, event.start() - 3)
                        binding.feed(consume(amount))
                        return
                binding.feed(consume(event.start()))
                head = event.group()
                start = offset
                consume(len(head))
                label = None
                if event[1] is not None:
                    label = binding.literal()
                    marker = {"[": "]", "{": "}", "<": ">", "(": ")"}.get(event[1], event[1]) + "'"
                    builder = _Value(65536)
                    state = "alternative"
                elif head == "'" or head.lower() == "n'":
                    label = binding.literal()
                    literal = SQLLiteral("'", dialect="standard")
                    state = "literal"
                elif head == '"':
                    binding.boundary()
                    literal = SQLLiteral('"', dialect="standard")
                    state = "identifier"
                else:
                    binding.boundary()
                    builder = _Value(65536)
                    marker = "\n" if head == "--" else "*/"
                    state = "line_comment" if head == "--" else "block_comment"
                continue
            if state in {"literal", "identifier"}:
                assert literal is not None
                consume(literal.feed(pending, final=final))
                if not literal.complete:
                    return
                current = literal.take()
                if state == "literal" and current is not None:
                    publish(current, "literal")
                elif state == "identifier":
                    if (
                        isinstance(current, str)
                        and 0 < len(current.encode("utf-8")) <= 128
                        and not any(char in current for char in ('"', "\x00", "\r", "\n"))
                    ):
                        binding.identifier(current, quoted=True)
                    else:
                        binding.unrelated()
                    if isinstance(current, DiskBackedText):
                        current.close()
                literal.close()
                literal = None
                state = "code"
                continue
            assert builder is not None
            position = pending.find(marker)
            if position < 0:
                keep = 0 if final else len(marker) - 1
                amount = max(0, len(pending) - keep)
                if amount:
                    builder.append(consume(amount))
                return
            builder.append(consume(position))
            consume(len(marker))
            publish(builder.finish(), "literal" if state == "alternative" else "comment")
            builder.close()
            builder = None
            state = "code"

    try:
        chunks = (
            value.iter_text_chunks()
            if isinstance(value, DiskBackedText)
            else (value[i : i + 65536] for i in range(0, len(value), 65536))
        )
        for chunk in chunks:
            check()
            pending += chunk
            process(False)
        process(True)
        if state in {"literal", "identifier"}:
            assert literal is not None
            literal.feed("", final=True)
            current = literal.take()
            if literal.complete and state == "literal" and current is not None:
                publish(current, "literal")
            elif not literal.complete:
                partial("unclosed_sql_" + state)
        elif state == "line_comment":
            assert builder is not None
            publish(builder.finish(), "comment")
        elif state != "code":
            partial("unclosed_sql_" + state)
    finally:
        if literal is not None:
            literal.close()
        if builder is not None:
            builder.close()
