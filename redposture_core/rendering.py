"""Shared text rendering helpers for stage modules."""

from __future__ import annotations

import re
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from re import Pattern

from .console import Console

_DEFAULT_MARKER_COLORS = {
    "[*]": "cyan",
    "[+]": "bright_green",
    "[-]": "true_red",
    "[!]": "true_red",
}


@dataclass(frozen=True)
class LiteralColorRule:
    fragment: str
    color: str


@dataclass(frozen=True)
class RegexColorRule:
    pattern: str | Pattern[str]
    color: str
    skip_zero_group: int | None = None


@dataclass(frozen=True)
class BooleanColorRule:
    field: str
    true_color: str = "true_red"
    false_color: str = "bright_green"
    unknown_color: str = "yellow"


@dataclass(frozen=True)
class CountColorRule:
    field: str
    color: str
    skip_zero: bool = True
    unknown_color: str = "yellow"
    zero_color: str | None = None


# Control characters (C0 range, DEL, and the C1 range) never belong in a TXT
# report payload. Target-supplied names carry them to forge report lines (\n), add
# TSV fields (\t), or drive the terminal (ESC, \r). Each is replaced with a single
# space rather than dropped, so an injected `a\nb` collapses to a readable `a b`
# instead of `ab`.
_REPORT_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_REPORT_ASCII_CONTROLS = tuple(chr(value) for value in (*range(32), 127))
_REPORT_DETECTION_START_RE = re.compile(r"\s*\[\*\] ")
_REPORT_VERSION_RE = re.compile(r"\(version:[^()]*\)")


def _report_payload_start(line: str) -> int | None:
    """Locate the fourth TSV field without copying an arbitrarily large value."""
    first = line.find("\t")
    if first < 0:
        return None
    second = line.find("\t", first + 1)
    if second < 0:
        return None
    third = line.find("\t", second + 1)
    return third + 1 if third >= 0 else None


def sanitize_report_payload(text: str) -> str:
    """Neutralise control characters in a value bound for a TXT report line.

    Structural tabs between the `LABEL host port` fields are added by the line
    builders, never by this function's input, so callers pass only the payload
    (the field after `LABEL\\thost\\tport\\t`). See ``sanitize_report_line``."""

    return _REPORT_CONTROL_RE.sub(" ", str(text))


def sanitize_report_line(line: str) -> str:
    """Scrub the payload of a `LABEL\\thost\\tport\\tPAYLOAD` TXT report line.

    Every module builds detail lines with exactly three leading structural tabs
    (`LABEL\\thost\\tport\\t`); the payload is the fourth field and is the only
    part carrying target-supplied names. Those three separators — and any line
    with fewer than four fields (JSON output, run-level summaries, debug markers,
    all of which carry no target data) — are left untouched, so this is a no-op
    for everything except a record payload that actually contains a control
    character."""

    # A clean finding can contain a multi-megabyte value. Splitting its fourth
    # field and joining it back duplicates that entire payload even when there
    # is nothing to scrub. Find the three structural separators without copying
    # the value, and only allocate a replacement for an actual control byte.
    start = _report_payload_start(line)
    if start is None:
        return line
    if line.isascii() and len(line) - start >= 65536:
        # Large token/config values are commonly ASCII. Vectorized str.find
        # avoids the per-character regex class engine without allocating a
        # payload slice. Keep the first chunk on regex so a newline near the
        # beginning does not require many whole-value scans. Non-ASCII retains
        # the exact C1/control handling below; small lines keep the faster regex.
        boundary = start + 1024
        dirty = _REPORT_CONTROL_RE.search(line, start, boundary) is not None or any(
            line.find(character, boundary) >= 0 for character in _REPORT_ASCII_CONTROLS
        )
        if not dirty:
            return line
    elif _REPORT_CONTROL_RE.search(line, start) is None:
        return line
    return line[:start] + sanitize_report_payload(line[start:])


def order_detection_fields(line: str) -> str:
    """Keep the version last in detection headers, preserving data/detail rows."""
    if "(version:" not in line:
        return line
    start = _report_payload_start(line)
    if (
        start is None
        or _REPORT_DETECTION_START_RE.match(line, start) is None
        or line.find("(auth required:", start) < 0
    ):
        return line
    match = _REPORT_VERSION_RE.search(line, start)
    if match is None or match.end() == len(line) or _REPORT_VERSION_RE.search(line, match.end()) is not None:
        return line
    return line[:start] + line[start : match.start()].rstrip() + " " + line[match.end() :].strip() + " " + match[0]


def normalize_report_line_for_storage(line: str) -> str:
    """Return a machine-friendly TXT/TSV record without display padding.

    Several legacy renderers pad the module label before the first structural
    tab so terminal columns line up. Keep that display form on stdout, while
    storing the first field as the exact module label for reliable TSV tools.
    JSON and run-level messages have fewer than four tab-separated fields and
    remain unchanged.
    """

    line = order_detection_fields(line)
    first = line.find("\t")
    if first < 0:
        return line
    label = line[:first].rstrip(" ")
    if len(label) == first or _report_payload_start(line) is None:
        return line
    return label + line[first:]


def format_report_line_for_console(line: str) -> str:
    """Align every module's console label without changing structural TSV tabs.

    Use the same label width for marker and detail lines, regardless of legacy
    renderer padding. Stored reports keep the unpadded label; structured output
    and run-level messages remain unchanged.
    """

    line = order_detection_fields(line)
    first = line.find("\t")
    if first < 0:
        return line
    original = line[:first]
    label = f"{original.rstrip(' '):<15}"
    if label == original or _report_payload_start(line) is None:
        return line
    return label + line[first:]


def suppress_redundant_auth_requirement(lines: Iterable[str]) -> list[str]:
    """Keep auth failures, omitting a bare requirement already in a service row."""

    materialized = list(lines)
    confirmed_prefixes: set[tuple[str, ...]] = set()
    for line in materialized:
        parts = line.split("\t", 3)
        if len(parts) == 4 and parts[3].lstrip().startswith("[*] "):
            if re.search(r"\(auth required:(?:True|sso)\)", parts[3]):
                confirmed_prefixes.add(tuple(part.rstrip(" ") for part in parts[:3]))
    result: list[str] = []
    for line in materialized:
        parts = line.split("\t", 3)
        if (
            len(parts) == 4
            and tuple(part.rstrip(" ") for part in parts[:3]) in confirmed_prefixes
            and parts[3].strip() == "[-] authentication required"
        ):
            continue
        result.append(line)
    return result


def format_count_value(value: object, *, state: str | None = None) -> str:
    """Render a text count without conflating unknown values with zero."""

    normalized_state = str(state or "").strip().lower()
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return f"{value}+" if normalized_state == "partial" else str(value)
    return "unknown partial" if normalized_state == "partial" else "unknown"


def collect_color_spans(
    text: str,
    *,
    literals: Iterable[LiteralColorRule | tuple[str, str]] = (),
    regexes: Iterable[
        RegexColorRule | tuple[str | Pattern[str], str] | tuple[str | Pattern[str], str, int | None]
    ] = (),
) -> list[tuple[int, int, str]]:
    """Collect stable color spans from literal and regex rules.

    Modules should describe *what* should be highlighted. This helper owns the
    repeated details: repeated literal matches, regex iteration, and optional
    "do not color zero counts" behavior.
    """

    spans: list[tuple[int, int, str]] = []
    for rule in literals:
        if isinstance(rule, LiteralColorRule):
            fragment = rule.fragment
            color = rule.color
        else:
            fragment, color = rule
        if not fragment:
            continue
        start = 0
        while True:
            idx = text.find(fragment, start)
            if idx < 0:
                break
            spans.append((idx, idx + len(fragment), color))
            start = idx + len(fragment)

    for regex_rule in regexes:
        if isinstance(regex_rule, RegexColorRule):
            pattern = regex_rule.pattern
            color = regex_rule.color
            skip_zero_group = regex_rule.skip_zero_group
        elif len(regex_rule) == 3:
            pattern, color, skip_zero_group = regex_rule
        else:
            pattern, color = regex_rule
            skip_zero_group = None
        compiled = re.compile(pattern) if isinstance(pattern, str) else pattern
        for match in compiled.finditer(text):
            if skip_zero_group is not None:
                candidate = match.group(skip_zero_group)
                if str(candidate).isdigit() and int(candidate) == 0:
                    continue
            spans.append((match.start(), match.end(), color))
    return spans


def collect_boolean_spans(text: str, rules: Iterable[BooleanColorRule | str]) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    for rule in rules:
        spec = BooleanColorRule(rule) if isinstance(rule, str) else rule
        pattern = re.compile(rf"\({re.escape(spec.field)}:(True|False|true|false|unknown)\)")
        for match in pattern.finditer(text):
            value = match.group(1).lower()
            if value == "true":
                color = spec.true_color
            elif value == "false":
                color = spec.false_color
            else:
                color = spec.unknown_color
            spans.append((match.start(), match.end(), color))
    return spans


def collect_count_spans(text: str, rules: Iterable[CountColorRule | tuple[str, str]]) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    for rule in rules:
        spec = CountColorRule(*rule) if isinstance(rule, tuple) else rule
        pattern = re.compile(rf"\({re.escape(spec.field)}:(\d+|unknown)(?:\+| partial)?(?: [^)]*)?\)")
        for match in pattern.finditer(text):
            raw_value = match.group(1)
            if raw_value == "unknown":
                spans.append((match.start(), match.end(), spec.unknown_color))
                continue
            value = int(raw_value)
            if value == 0:
                if spec.zero_color is not None:
                    spans.append((match.start(), match.end(), spec.zero_color))
                elif not spec.skip_zero:
                    spans.append((match.start(), match.end(), spec.color))
                continue
            spans.append((match.start(), match.end(), spec.color))
    return spans


def collect_stage_payload_spans(
    text: str,
    *,
    include_auth_required: bool = True,
    literals: Iterable[LiteralColorRule | tuple[str, str]] = (),
    regexes: Iterable[
        RegexColorRule | tuple[str | Pattern[str], str] | tuple[str | Pattern[str], str, int | None]
    ] = (),
    booleans: Iterable[BooleanColorRule | str] = (),
    counts: Iterable[CountColorRule | tuple[str, str]] = (),
) -> list[tuple[int, int, str]]:
    """Collect common stage payload spans using declarative field rules."""

    spans = collect_color_spans(text, literals=literals, regexes=regexes)
    if include_auth_required:
        spans.extend(
            collect_boolean_spans(
                text,
                (
                    BooleanColorRule(
                        "auth required",
                        true_color="bright_green",
                        false_color="true_red",
                        unknown_color="yellow",
                    ),
                ),
            )
        )
    spans.extend(collect_boolean_spans(text, booleans))
    spans.extend(collect_count_spans(text, counts))
    return spans


def colorize_spans(
    console: Console,
    text: str,
    spans: Iterable[tuple[int, int, str]],
    *,
    default_color: str = "white",
    strip_paren_wrappers: bool = True,
) -> str:
    """Color selected text spans while preserving uncolored gaps.

    ``strip_paren_wrappers`` (default True) preserves the historical
    behavior of `(auth required:True)`-style markers where the outer
    parens stay in the default color and only the inner payload is
    highlighted. Pass ``False`` when the whole `(name:value)` token
    should be painted uniformly (e.g. counts like `(topics:N)` where the
    brackets are visually part of the counter, not neutral structure).
    """

    normalized: list[tuple[int, int, str]] = []
    text_len = len(text)
    for start, end, color in spans:
        bounded_start = max(0, min(text_len, int(start)))
        bounded_end = max(bounded_start, min(text_len, int(end)))
        if bounded_start == bounded_end:
            continue
        if (
            strip_paren_wrappers
            and text[bounded_start : bounded_start + 1] == "("
            and text[bounded_end - 1 : bounded_end] == ")"
        ):
            bounded_start += 1
            bounded_end -= 1
        if bounded_start == bounded_end:
            continue
        normalized.append((bounded_start, bounded_end, str(color)))

    if not normalized:
        return console._paint(text, default_color, sys.stdout)

    chunks: list[str] = []
    cursor = 0
    for start, end, color in sorted(normalized, key=lambda item: item[0]):
        if start < cursor:
            continue
        if start > cursor:
            chunks.append(console._paint(text[cursor:start], default_color, sys.stdout))
        chunks.append(console._paint(text[start:end], color, sys.stdout))
        cursor = end
    if cursor < len(text):
        chunks.append(console._paint(text[cursor:], default_color, sys.stdout))
    return "".join(chunks)


_DETAIL_COUNT_PATTERN = re.compile(r"\(\w+:[^)]+\)")


def _detect_count_pattern_spans(text: str, color: str) -> list[tuple[int, int, str]]:
    """Auto-highlight parenthesised `(word:value)` count markers embedded in
    detail lines (e.g. `... users_table (rows:1234)`). Cross-module modules
    render their detail payloads in a warm default (currently orange); count
    markers are pushed to a neutral color so they don't shout as loudly as
    the resource name itself. Callers can override by passing explicit spans."""
    return [(m.start(), m.end(), color) for m in _DETAIL_COUNT_PATTERN.finditer(text)]


def render_tagged_detail_line(
    console: Console,
    line: str,
    *,
    tag: str,
    spans: Iterable[tuple[int, int, str]] = (),
    default_color: str = "white",
    count_pattern_color: str = "white",
    strip_paren_wrappers: bool = True,
    resource_counts: Iterable[str] = (),
) -> bool:
    """Render a standard TAG host port detail payload line without marker.

    When ``spans`` is empty, `(word:value)` fragments in the payload are
    auto-colorised in ``count_pattern_color`` (default white) — see
    ``_detect_count_pattern_spans``. Explicit spans win (used by gRPC).

    ``strip_paren_wrappers`` (default True) preserves the historical
    behavior where outer parens stay in the default color while the inner
    payload is highlighted. Pass ``False`` when the whole `(name:value)`
    token should be painted uniformly — e.g. `(topics:N)` on a Kafka
    detail line, where the parens are part of the counter, not neutral
    structure.
    """

    if not line.startswith(tag) or "\t" not in line:
        return False
    # Test doubles for Console may implement only `plain()` without the private
    # `_paint()` used for ANSI coloring. Fall through to a plain emit so the
    # colorizer stays no-op-safe in unit tests that stub out the console.
    if not hasattr(console, "_paint"):
        console.plain(line)
        return True
    left, right = line.rsplit("\t", 1)
    rest = left[len(tag) :] if left.startswith(tag) else left
    resolved_spans = list(spans) if spans else _detect_count_pattern_spans(right, count_pattern_color)
    count_spans = collect_count_spans(
        right,
        (
            CountColorRule(field, "true_red", unknown_color="orange", zero_color="bright_green")
            for field in resource_counts
        ),
    )
    if count_spans:
        resolved_spans = [
            span
            for span in resolved_spans
            if not any(span[0] < count[1] and count[0] < span[1] for count in count_spans)
        ]
        if not strip_paren_wrappers:
            framed_spans: list[tuple[int, int, str]] = []
            for start, end, color in count_spans:
                framed_spans.extend(
                    (
                        (start, start + 1, count_pattern_color),
                        (start + 1, end - 1, color),
                        (end - 1, end, count_pattern_color),
                    )
                )
            count_spans = framed_spans
        resolved_spans.extend(count_spans)
    right_colored = colorize_spans(
        console,
        right,
        resolved_spans,
        default_color=default_color,
        strip_paren_wrappers=strip_paren_wrappers,
    )
    colored = f"{console._paint(tag, 'blue', sys.stdout)}{console._paint(rest, 'white', sys.stdout)}\t{right_colored}"
    console.plain(colored)
    return True


_CREDENTIAL_PAIR_PREFIX = re.compile(r"^(?![\[{\"])[^\s:]*:")
_URI_PREFIX = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


def _credential_pair_end(payload: str) -> int | None:
    """Locate the leading user:password, excluding report metadata suffixes.

    Marker rows use a leading pair for authentication, while inventory rows
    have resource labels. Do not mistake a URL or a JSON object for a pair.
    Passwords may contain spaces, colons, Unicode and ordinary parentheses.
    """
    if not _CREDENTIAL_PAIR_PREFIX.match(payload) or _URI_PREFIX.match(payload):
        return None
    end = len(payload.rstrip())
    while end and payload[end - 1] == ")":
        start = payload.rfind(" (", 0, end)
        if start < 0:
            break
        field = payload[start + 2 : end - 1]
        if "(" in field or ")" in field:
            break
        if field in {"UI", "backend", "no access to protected znodes; credentials unverified"} or ":" in field:
            end = start
        else:
            break
    return end


def _override_color_span(
    spans: Iterable[tuple[int, int, str]], start: int, end: int, color: str
) -> list[tuple[int, int, str]]:
    """Replace an overlapping local palette without losing its outside spans."""
    result: list[tuple[int, int, str]] = []
    for left, right, original in spans:
        if right <= start or left >= end:
            result.append((left, right, original))
        else:
            if left < start:
                result.append((left, start, original))
            if right > end:
                result.append((end, right, original))
    result.append((start, end, color))
    return result


def render_module_marker_line(
    console: Console,
    line: str,
    *,
    tag: str,
    spans: Iterable[tuple[int, int, str]] = (),
    marker_colors: dict[str, str] | None = None,
) -> bool:
    """Render a standard TAG host port marker payload line.

    Stage modules still own semantic span detection, but tag/marker/layout
    painting is centralized here to keep new modules visually consistent.
    """

    if not line.startswith(tag):
        return False

    colors = marker_colors or _DEFAULT_MARKER_COLORS
    for marker in ("[!]", "[-]", "[+]", "[*]"):
        token = f" {marker} "
        if token not in line:
            continue
        left, right = line.split(token, 1)
        rest = left[len(tag) :] if left.startswith(tag) else left
        payload_spans = spans
        if marker in {"[+]", "[-]"}:
            pair_end = _credential_pair_end(right)
            if pair_end is not None:
                payload_spans = _override_color_span(
                    payload_spans, 0, pair_end, "true_red" if marker == "[+]" else "white"
                )
                for suffix in (" (UI)", " (backend)"):
                    if right.endswith(suffix):
                        payload_spans = _override_color_span(
                            payload_spans, len(right) - len(suffix) + 1, len(right), "white"
                        )
        if marker == "[+]":
            for accepted in (
                "Vault token accepted",
                "Bearer token accepted",
                "Token accepted",
                "token auth",
                "apikey auth",
            ):
                if right == accepted or right.startswith(accepted + " "):
                    payload_spans = _override_color_span(payload_spans, 0, len(accepted), "true_red")
                    if right.endswith(" (UI)"):
                        payload_spans = _override_color_span(payload_spans, len(right) - 4, len(right), "white")
                    break
        if marker == "[-]" and right.removesuffix(" (UI)") in {
            "Vault token rejected",
            "Token rejected",
            "Bearer token rejected",
        }:
            payload_spans = _override_color_span(payload_spans, 0, len(right), "white")
        right_colored = colorize_spans(console, right, payload_spans)
        colored = (
            f"{console._paint(tag, 'blue', sys.stdout)}"
            f"{console._paint(rest, 'white', sys.stdout)} "
            f"{console._paint(marker, colors[marker], sys.stdout)} "
            f"{right_colored}"
        )
        console.plain(colored)
        return True
    return False


def render_colored_marker_line(
    console: Console,
    line: str,
    *,
    tag: str,
    include_auth_required: bool = True,
    literals: Iterable[LiteralColorRule | tuple[str, str]] = (),
    regexes: Iterable[
        RegexColorRule | tuple[str | Pattern[str], str] | tuple[str | Pattern[str], str, int | None]
    ] = (),
    booleans: Iterable[BooleanColorRule | str] = (),
    counts: Iterable[CountColorRule | tuple[str, str]] = (),
    extra_spans: Callable[[str, str], Iterable[tuple[int, int, str]]] | None = None,
) -> bool:
    """Render a standard module marker line from declarative color rules."""

    if not line.startswith(tag):
        return False
    for marker in ("[!]", "[-]", "[+]", "[*]"):
        token = f" {marker} "
        if token not in line:
            continue
        _left, right = line.split(token, 1)
        if marker == "[!]" and re.match(r"^Possibly CVE-\d{4}-\d+ may affect this service\b", right):
            # A version-unknown candidate is a weaker signal than a version
            # match. Keep its marker and text yellow in every audit module.
            return render_module_marker_line(
                console,
                line,
                tag=tag,
                spans=((0, len(right), "yellow"),),
                marker_colors={**_DEFAULT_MARKER_COLORS, "[!]": "yellow"},
            )
        spans = collect_stage_payload_spans(
            right,
            include_auth_required=include_auth_required,
            literals=literals,
            regexes=regexes,
            booleans=booleans,
            counts=counts,
        )
        if marker == "[!]" and re.match(r"^CVE-\d{4}-\d+ potentially affected\b", right):
            # A version match is a warning, and its whole explanatory payload
            # should remain visually grouped across every audit module.
            spans.append((0, len(right), "orange"))
        if marker == "[!]" and re.match(r"^CVE-\d{4}-\d+ confirmed\b", right):
            spans.append((0, len(right), "true_red"))
        if marker == "[*]" and re.match(r"^CVE-\d{4}-\d+ check negative\b", right):
            spans.append((0, len(right), "bright_green"))
        if extra_spans is not None:
            spans.extend(extra_spans(marker, right))
        return render_module_marker_line(console, line, tag=tag, spans=spans)
    return False
