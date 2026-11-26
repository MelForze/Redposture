"""Completed assignment literals shared by materialized discovery scanners.

Without a declared input dialect, retain literal contents exactly. Backslashes
affect quote termination, not decoding; JSON decoding belongs to its parser.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from itertools import chain

from .discovery_values import DiskBackedText

_HEAD = re.compile(r"""(?i)(?<![\w.])(?:--)?([A-Za-z][A-Za-z0-9._-]{0,127})["']?\s*(?:=>|[:=])\s*(["'])""")
# A quote around the entire key=value carrier is distinct from a quoted key
# or a quote around only the value. Do not consume the latter's whitespace.
WRAPPED_ASSIGNMENT_HEAD = re.compile(
    r"""(?i)(?<![\w.\"'])(["'])(?:--)?([A-Za-z][A-Za-z0-9._-]{0,127})[^\S\r\n]*(?:=>|[:=])[^\S\r\n]*(?![\s"'])"""
)
# A complete empty outer carrier must be consumed before its closing quote
# can be mistaken for the start of an inner value-quoted assignment.
EMPTY_WRAPPED_ASSIGNMENT = re.compile(
    r"""(?i)(?<![\w.\"'])(["'])(?:--)?([A-Za-z][A-Za-z0-9._-]{0,127})[^\S\r\n]*(?:=>|[:=])[^\S\r\n]*\1(?=$|[\s,;)\]}])"""
)
_BOUNDARY = re.compile(r"""\\.|["']""", re.S)


def has_toml_assignment(text: str, sensitive: Callable[[str], bool]) -> bool:
    return any(sensitive(head[1]) and text.startswith(head[2] * 3, head.end() - 1) for head in _HEAD.finditer(text))


@dataclass(frozen=True)
class AssignmentLiteral:
    name: str
    start: int
    end: int
    value: str | DiskBackedText | None


def quoted_assignments(text: str, sensitive: Callable[[str], bool]) -> Iterator[AssignmentLiteral]:
    """Yield completed values or a blocked span for an unfinished candidate."""
    consumed = 0
    heads = sorted(
        chain(
            ((m, False) for m in _HEAD.finditer(text)),
            ((m, True) for m in WRAPPED_ASSIGNMENT_HEAD.finditer(text)),
            ((m, True) for m in EMPTY_WRAPPED_ASSIGNMENT.finditer(text)),
        ),
        key=lambda item: item[0].start(),
    )
    for head, wrapped in heads:
        name = head[2] if wrapped else head[1]
        if head.start() < consumed or not sensitive(name):
            continue
        if head.re is EMPTY_WRAPPED_ASSIGNMENT:
            consumed = head.end()
            yield AssignmentLiteral(name, head.start(), consumed, "")
            continue
        if wrapped:
            from .discovery_sql import SQLLiteral

            wrapper_reader = SQLLiteral(head[1], portion=max(64, len(text)))
            try:
                consumed = head.end() + wrapper_reader.feed(text[head.end() :], final=True)
                yield AssignmentLiteral(name, head.start(), consumed, wrapper_reader.take())
            finally:
                wrapper_reader.close()
            continue
        if text.startswith(head[2] * 3, head.end() - 1):
            from .discovery_toml import TOMLMultiline

            reader = TOMLMultiline(head[2], lambda _reason: None)
            try:
                start = head.end() + 2
                read = reader.feed(text[start:], final=True)
                consumed = start + read
                yield AssignmentLiteral(head[1], head.start(), consumed, reader.take())
            finally:
                reader.close()
            continue
        closing = next((m for m in _BOUNDARY.finditer(text, head.end()) if m.group() == head[2]), None)
        if closing is None:
            yield AssignmentLiteral(head[1], head.start(), len(text), None)
            return
        consumed = closing.end()
        yield AssignmentLiteral(head[1], head.start(), consumed, text[head.end() : closing.start()])


class AssignmentLiterals:
    """Sorted disjoint spans; overlap checks never rescan the whole catalog."""

    def __init__(self, text: str, sensitive: Callable[[str], bool]) -> None:
        self.items = tuple(quoted_assignments(text, sensitive)) if '"' in text or "'" in text else ()
        self.ends = tuple(item.end for item in self.items)

    def overlap(self, start: int, end: int) -> AssignmentLiteral | None:
        index = bisect_right(self.ends, start)
        if index < len(self.items) and self.items[index].start < end:
            return self.items[index]
        return None
