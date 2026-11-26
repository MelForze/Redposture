"""TXT/JSON rendering and terminal coloring for the MinIO module.

Mirrors the house convention used by other modules (see clickhouse/grafana):
- `_format_detect_record` — the one-line detection summary `[*] MinIO (auth required:X)`.
- `_format_record` — the per-credential line `[+] <access-key> (admin:True)`.
- `_format_minio_detail_records` — enumeration/discovery detail lines.
Coloring goes through the shared `render_colored_marker_line` (declarative
BooleanColorRule + span helpers); no hardcoded ANSI. JSON output is produced by
the runtime from the AuditRecord, so the renderers emit nothing for `json`.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ...console import Console
from ...credential_evidence import attempt_capabilities
from ...discovery_paths import concat_discovery_text
from ...discovery_rendering import discovery_color_spans, format_discovery_finding_line
from ...discovery_values import DiskBackedText
from ...rendering import (
    BooleanColorRule,
    CountColorRule,
    render_colored_marker_line,
    render_tagged_detail_line,
    sanitize_report_payload,
)

_UNDETECTED = {"not_minio", "not_service", "transport_failure", ""}


def _prefix(record: dict[str, Any]) -> str:
    return f"MINIO\t{record.get('host') or '?'}\t{int(record.get('port') or 0)}\t"


def _bool_text(value: Any) -> str:
    return "True" if value is True else "False" if value is False else "unknown"


def _format_detect_record(record: dict[str, Any], output_format: str) -> str:
    """One-line detection summary: `[*] MinIO (auth required:X) [(version:Y)]`."""
    if output_format != "txt":
        return ""
    detection_status = str(record.get("detection_detail_status") or record.get("detection_status") or "")
    if detection_status in _UNDETECTED:
        return ""
    if detection_status == "console":
        # Console-only exposure: MinIO is present but the S3 API is not verified
        # here, so no `auth required` claim is made.
        return f"{_prefix(record)} [*] MinIO Console (S3 API:unverified)"
    line = f"{_prefix(record)} [*] MinIO (auth required:{_bool_text(record.get('auth_required'))})"
    version = record.get("version")
    if version:
        line += f" (version:{version})"
    api_endpoint = record.get("api_endpoint")
    if record.get("console_endpoint") and api_endpoint and api_endpoint != record.get("console_endpoint"):
        line += f" (S3 API:{api_endpoint})"
    return line


def _admin_text(record: dict[str, Any]) -> str:
    # Boolean-style like clickhouse's (read/execute/admin) fields: an
    # admin-equivalent identity is True, a plain S3 user False, an unreachable
    # admin plane unknown. The precise 4-state capability stays in JSON.
    capability = str(record.get("admin_capability") or "")
    if capability in {"confirmed", "partial"}:
        return "True"
    if capability == "not_confirmed":
        return "False"
    # A failed or unreachable Admin API probe is not proof of a non-admin user.
    return "unverified"


def _format_record(record: dict[str, Any], output_format: str) -> str:
    """Render only a verified credential result.

    The `[+]` marker already means the credential is valid, so the line does not
    repeat a `(credential:valid)` field. Capabilities are boolean (`admin:True`).
    When enumeration ran, the discovered counts are appended as `(buckets:N)` /
    `(objects:N)`, mirroring zookeeper's `(znodes:N)`.
    """
    if output_format != "txt":
        return ""
    state = str(record.get("credential_state") or "")
    if state not in {"valid", "valid_but_restricted", "verification_unavailable"}:
        return ""  # anonymous / invalid: the detect line already carries the summary
    results = record.get("credential_results") or []
    access_key = None
    if results and isinstance(results[0], dict):
        access_key = results[0].get("access_key")
    if state == "verification_unavailable":
        # An opaque proxy response is not evidence that this access key worked
        # or failed. Keep the aggregate state in JSON, never as a TXT result.
        return ""
    parts = [f"(admin:{_admin_text(record)})"]
    # A present list means the corresponding flag ran; show the count (even 0).
    buckets = record.get("buckets")
    bucket_count = record.get("bucket_count")
    evidence = record.get("credential_capabilities")
    evidence = evidence if isinstance(evidence, dict) else {}
    if isinstance(buckets, list):
        bucket_count = len(buckets)
    if "bucket_count" in evidence and evidence.get("inventory_error"):
        bucket_count = evidence["bucket_count"]
    if (isinstance(buckets, list) or "bucket_count" in record) and not record.get("_discover_auth_before_data"):
        parts.append(f"(buckets:{bucket_count if isinstance(bucket_count, int) else 'unknown'})")
    # Objects are streamed to a file (not held in the record); the count is
    # captured while streaming, so `(objects:N)` still shows the real total.
    objects_count = record.get("objects_count")
    if "objects_count" in evidence and evidence.get("inventory_error"):
        objects_count = evidence["objects_count"]
    if "objects_count" in record and not record.get("_discover_auth_before_data"):
        parts.append(f"(objects:{objects_count if isinstance(objects_count, int) else 'unknown'})")
    # `credential_secret` is a TXT-only echo of the accepted secret (redacted from
    # JSON as a duplicate root field); the per-pair ledger retains the pair.
    secret = _password_text(record.get("credential_secret")) if "credential_secret" in record else None
    identity = f"{access_key or '?'}:{secret}" if secret is not None else (access_key or "?")
    return f"{_prefix(record)} [+] {identity} {' '.join(parts)}"


def _password_text(password: Any) -> str:
    if password is None:
        return "<no-password>"
    if password == "":
        return "<empty>"
    return str(password)


def _format_credential_attempts_records(record: dict[str, Any], output_format: str) -> list[str]:
    """Per-credential lines for `--defcreds` (every pair checked), like zookeeper.

    The accepted, selected credential is rendered by `_format_record` (with its
    admin/enumeration suffix), so it is skipped here. The remaining attempts
    appear only when a signed response proves them valid or invalid. Ambiguous
    attempts are omitted from TXT; the aggregate state remains in JSON.
    """
    if output_format != "txt":
        return []
    attempts = record.get("attempted_credentials")
    if not isinstance(attempts, list) or not attempts:
        return []
    prefix = _prefix(record)
    results = record.get("credential_results") or []
    selected_key = results[0].get("access_key") if results and isinstance(results[0], dict) else None
    winner_skipped = False
    lines: list[str] = []
    unavailable = 0
    transient = 0
    for attempt in attempts:
        if not isinstance(attempt, dict):
            continue
        username = str(attempt.get("username") or "")
        accepted = str(attempt.get("credential_state") or "") in {"valid", "valid_but_restricted"}
        selected_password_matches = (
            attempt.get("password") == record["credential_secret"]
            if "credential_secret" in record
            else sum(item.get("username") == selected_key for item in attempts if isinstance(item, dict)) == 1
        )
        if accepted and not winner_skipped and username == selected_key and selected_password_matches:
            winner_skipped = True  # the winning credential is shown by _format_record
            continue
        # Show the password on both outcomes: the operator must be able to see
        # which exact credential worked, not just that some default did (several
        # defaults can share a username). Mirrors the other 13 default-cred modules.
        if accepted:
            capabilities = attempt_capabilities(record, attempt)
            lines.append(
                _format_record(
                    {
                        **capabilities,
                        "host": record.get("host"),
                        "port": record.get("port"),
                        "credential_state": "valid",
                        "credential_results": [{"access_key": username}],
                        "credential_secret": attempt.get("password"),
                    },
                    output_format,
                )
            )
        elif attempt.get("credential_state") == "invalid":
            lines.append(f"{prefix} [-] {username}:{_password_text(attempt.get('password'))}")
        elif attempt.get("credential_state") == "transient_failure":
            transient += 1
        else:
            unavailable += 1
    if unavailable:
        lines.append(
            f"{prefix} [*] Credential verification unavailable ({unavailable} pair(s); signed response inconclusive)"
        )
    if transient:
        lines.append(f"{prefix} [*] Credential verification interrupted ({transient} pair(s); transport failure)")
    return lines


def object_stream_line(host: Any, port: Any, obj: dict[str, Any], output_format: str) -> str:
    """Format one streamed object as its final output line (TXT bare item or NDJSON).

    `data_record` writes these into the stream file; the runtime emits them
    verbatim (TXT lines get colored orange by the colorize hook on emit).
    """
    if output_format == "json":
        return json.dumps(
            {
                "type": "object",
                "host": host,
                "port": int(port or 0),
                "bucket": obj.get("bucket"),
                "key": obj.get("key"),
                "size": obj.get("size", 0),
            },
            ensure_ascii=False,
        )
    meta = f"(size:{obj.get('size', 0)})"
    if obj.get("content_type"):
        meta += f" (ctype:{obj['content_type']})"
    return f"MINIO\t{host or '?'}\t{int(port or 0)}\t {obj.get('bucket', '?')}/{obj.get('key', '?')} {meta}"


def _prefix_hp(host: Any, port: Any) -> str:
    return f"MINIO\t{host or '?'}\t{int(port or 0)}\t"


def format_finding_line(host: Any, port: Any, finding: dict[str, Any]) -> str:
    """One common discovery line with severity, type, value and object location.

    Shows the full value, including in real-time discovery.
    """
    shown = finding.get("value")
    if isinstance(shown, DiskBackedText):
        # Direct renderer callers have no streaming sink; normal CLI output
        # uses live_discovery_value to keep this path out of large scans.
        shown = "".join(shown.iter_text_chunks())
    place = (
        finding.get("place")
        if finding.get("source_kind") == "admin_configuration"
        else concat_discovery_text(
            f"{finding.get('bucket', '?')}/{finding.get('key', '?')}", finding.get("object_path", "$")
        )
    )
    if isinstance(place, DiskBackedText):
        place = "".join(place.iter_text_chunks())
    return format_discovery_finding_line(
        "MINIO",
        host,
        port,
        severity=finding.get("confidence"),
        finding_type=finding.get("type"),
        value=shown or "",
        place=place,
    )


def format_discover_summary(
    host: Any, port: Any, *, status: str, coverage_percent: float | None, findings: int, objects_scanned: int
) -> str:
    """The clickhouse-style `[*] Discover Secrets (...)` summary line."""
    coverage = "unknown" if coverage_percent is None else f"{float(coverage_percent):.2f}%"
    return (
        f"{_prefix_hp(host, port)} [*] Discover Secrets (status:{status}) "
        f"(coverage:{coverage}) (findings:{int(findings)}) (objects:{int(objects_scanned)})"
    )


def _format_minio_detail_records(record: dict[str, Any], output_format: str) -> list[str]:
    """Enumeration + discovery detail lines (buckets / objects / secrets).

    Buckets and objects follow zookeeper's listing shape: a `[*] Show … (Count:N)`
    section header followed by bare, unmarked items (the header names the type, so
    the items carry no `[+]` and no type word). The coloring path paints those
    marker-less items orange.
    """
    if output_format != "txt":
        return []
    if str(record.get("detection_status") or "") in _UNDETECTED:
        return []
    prefix = _prefix(record)
    lines: list[str] = []
    grouped_stream = bool(record.get("_inventory_grouped_stream"))
    dumps = record.get("object_dumps")
    dump_rows = [item for item in dumps if isinstance(item, dict)] if isinstance(dumps, list) else []
    emitted_dumps: set[int] = set()
    write_probe = record.get("write_probe")
    write_probe = write_probe if isinstance(write_probe, dict) else {}
    evidence = record.get("credential_capabilities")
    evidence = evidence if isinstance(evidence, dict) else {}
    buckets = [b for b in (record.get("buckets") or []) if isinstance(b, dict) and b.get("name")]
    if isinstance(record.get("buckets"), list):
        bucket_count = evidence.get("bucket_count", len(buckets))
        lines.append(
            f"{prefix} [*] Buckets Enumeration (Count:{bucket_count if isinstance(bucket_count, int) else 'unknown'})"
        )
        for bucket in [] if grouped_stream else buckets:
            name = bucket["name"]
            wp = write_probe.get(name)
            suffix = f" (write:{wp.get('write')})" if isinstance(wp, dict) else ""
            lines.append(f"{prefix} {name}{suffix}")
            if not record.get("objects_streamed"):
                for index, dump in enumerate(dump_rows):
                    if str(dump.get("bucket")) == str(name):
                        lines.extend(
                            format_object_dump_lines(record, dump, labeled=bool(record.get("object_dumps_labeled")))
                        )
                        emitted_dumps.add(index)
    elif write_probe:
        # --probe-write without --show-buckets: dedicated write-probe section.
        lines.append(f"{prefix} [*] Write Probe (Count:{len(write_probe)})")
        for name, wp in write_probe.items():
            state = wp.get("write") if isinstance(wp, dict) else "unknown"
            lines.append(f"{prefix} {name} (write:{state})")
    # Objects are streamed from a file by the runtime; here we only emit the
    # section header carrying the total count captured during streaming.
    objects_count = record.get("objects_count")
    if record.get("objects_streamed") and isinstance(objects_count, int):
        exhaustive_count = evidence.get("objects_count", objects_count)
        lines.append(
            f"{prefix} [*] Objects Enumeration (Count:{exhaustive_count if isinstance(exhaustive_count, int) else 'unknown'})"
        )
    for leftover in record.get("write_probe_leftovers") or []:
        if isinstance(leftover, dict):
            state = write_probe.get(leftover.get("bucket"))
            label = (
                "canary cleanup unverified"
                if isinstance(state, dict) and state.get("cleanup") == "unknown"
                else "canary left behind"
            )
            lines.append(f"{prefix} [!] {label}: {leftover.get('bucket', '?')}/{leftover.get('key', '?')}")
    # Secret discovery follows clickhouse's shape: a `[*] Discover Secrets` summary
    # over common severity/type/value/place finding lines. The same
    # formatters are reused for real-time (self-emitted) discovery output.
    host, port = record.get("host"), record.get("port")
    if not record.get("_discover_findings_streamed"):
        for finding in record.get("secret_findings") or []:
            if isinstance(finding, dict):
                lines.append(format_finding_line(host, port, finding))
    if record.get("discover_requested"):
        lines.append(
            format_discover_summary(
                host,
                port,
                status=str(record.get("discover_coverage") or "unknown"),
                coverage_percent=record.get("discover_coverage_percent"),
                findings=int(record.get("discover_findings_count") or len(record.get("secret_findings") or [])),
                objects_scanned=int(record.get("discover_objects_scanned") or 0),
            )
        )
    reasons = record.get("discover_partial_reasons") or []
    if reasons:
        lines.append(f"{prefix} [!] Discover partial: {','.join(str(r) for r in reasons)}")
    if isinstance(dumps, list) and not grouped_stream:
        # A bucket-wide dump labels each object with a `=== bucket/key ===` header so
        # the concatenated content stays legible; a single --object dump does not.
        labeled = bool(record.get("object_dumps_labeled"))
        for index, dump in enumerate(dumps):
            if isinstance(dump, dict) and index not in emitted_dumps:
                lines.extend(format_object_dump_lines(record, dump, labeled=labeled))
    downloads = record.get("object_downloads")
    if isinstance(downloads, list):
        for download in downloads:
            if not isinstance(download, dict):
                continue
            lines.append(
                f"{prefix} [+] downloaded {download.get('bucket', '?')}/{download.get('key', '?')}"
                f" -> {download.get('path', '?')} (size:{download.get('size', 0)})"
            )
    for listing_error in record.get("listing_errors") or []:
        lines.append(f"{prefix} [!] inventory partial: {listing_error}")

    op_error = record.get("object_op_error")
    if op_error:
        lines.append(f"{prefix} [!] object error: {op_error}")
    for extra_error in record.get("object_op_errors") or []:
        if extra_error != op_error:
            lines.append(f"{prefix} [!] object error: {extra_error}")
    if record.get("object_dump_partial"):
        lines.append(f"{prefix} [*] Dump coverage:partial")
    return lines


def format_object_dump_lines(record: dict[str, Any], dump: dict[str, Any], *, labeled: bool) -> list[str]:
    # Object names are target-controlled; the bare header bypasses the common
    # tab-separated emit scrubber, so sanitize it here as well.
    b = sanitize_report_payload(str(dump.get("bucket", "?")))
    k = sanitize_report_payload(str(dump.get("key", "?")))
    size = dump.get("size", 0)
    heading = f"=== {b}/{k} ({size}) ===" if labeled else f"{_prefix(record)} [*] Dump {b}/{k} (size:{size})"
    if "base64" in dump:
        return [heading, f"base64:{dump['base64']}"]
    return [heading, *str(dump.get("content") or "").splitlines()]


_DISCOVER_STATUS_RE = re.compile(r"\(status:([a-z_]+)\)")
_DISCOVER_COVERAGE_RE = re.compile(r"\(coverage:([0-9.]+)%\)")
_DISCOVER_FINDINGS_RE = re.compile(r"\(findings:(\d+)\)")


def _minio_extra_spans(_marker: str, payload: str) -> list[tuple[int, int, str]]:
    if payload.startswith("canary cleanup unverified:"):
        return [(0, len(payload), "orange")]
    if payload.startswith("inventory partial:"):
        return [(0, len(payload), "orange")]
    if "admin:unverified" in payload:
        start = payload.index("admin:unverified")
        return [(start, start + len("admin:unverified"), "orange")]
    for verdict in ("unavailable", "interrupted"):
        marker = f"Credential verification {verdict}"
        if marker in payload:
            start = payload.index(verdict, payload.index("Credential verification"))
            return [(start, start + len(verdict), "orange")]
    if "Dump coverage:partial" in payload:
        start = payload.index("coverage:partial")
        return [(start, start + len("coverage:partial"), "orange")]
    shared = discovery_color_spans(_marker, payload)
    if shared:
        return shared
    # Legacy field-specific summary spans remain as a fallback for callers that
    # provide a non-standard summary; common summaries are fully orange above.
    if not payload.startswith("Discover Secrets"):
        return []
    spans: list[tuple[int, int, str]] = []
    status_match = _DISCOVER_STATUS_RE.search(payload)
    if status_match:
        value = status_match.group(1).strip().lower()
        color = "bright_green" if value == "complete" else "yellow" if value == "partial" else "true_red"
        spans.append((status_match.start(), status_match.end(), color))
    coverage_match = _DISCOVER_COVERAGE_RE.search(payload)
    if coverage_match:
        try:
            coverage = float(coverage_match.group(1))
        except ValueError:
            coverage = 0.0
        color = "bright_green" if coverage >= 100.0 else "yellow" if coverage >= 50.0 else "true_red"
        spans.append((coverage_match.start(), coverage_match.end(), color))
    findings_match = _DISCOVER_FINDINGS_RE.search(payload)
    if findings_match:
        spans.append(
            (
                findings_match.start(),
                findings_match.end(),
                "bright_green" if findings_match.group(1) == "0" else "true_red",
            )
        )
    return spans


_WRITE_RE = re.compile(r"\((write:(True|False|unknown))\)")


def _minio_detail_spans(line: str) -> tuple[tuple[int, int, str], ...]:
    # A bucket line may carry a write-probe verdict. Render `(write:...)` like the
    # credential-line fields — neutral white parens with a red (True) / green
    # (False) value — so it reads as a clean verdict, not orange. The bucket name
    # keeps the bare-item orange (the default color). Object lines carry no
    # `(write:...)`, so they keep the auto count-pattern path.
    right = line.rsplit("\t", 1)[1] if "\t" in line else line
    match = _WRITE_RE.search(right)
    if not match:
        return ()
    value = match.group(2)
    color = "true_red" if value == "True" else "bright_green" if value == "False" else "yellow"
    return (
        (match.start(0), match.start(1), "white"),  # opening paren
        (match.start(1), match.end(1), color),  # write:True / write:False
        (match.end(1), match.end(0), "white"),  # closing paren
    )


def _render_colored_minio_line(console: Console, line: str) -> bool:
    if render_colored_marker_line(
        console,
        line,
        tag="MINIO",
        # Own the `auth required` coloring below (use true_red, not the built-in
        # ANSI red) so it matches the rest of the module on orange-red themes.
        include_auth_required=False,
        booleans=(
            # auth required:True == server enforces auth (good) -> green;
            # False == anonymous access is open (exposure) -> red. `true_red` (256)
            # stays clearly red beside the orange listing on themes where ANSI
            # bright-red reads orange.
            BooleanColorRule("auth required", true_color="bright_green", false_color="true_red"),
            # admin:True == admin-capable credential (high risk) -> red.
            BooleanColorRule("admin", true_color="true_red"),
        ),
        counts=(
            # Enumerated data resources are exposure -> red (like zookeeper znodes).
            CountColorRule("buckets", "true_red", unknown_color="orange", zero_color="bright_green"),
            CountColorRule("objects", "true_red", unknown_color="orange", zero_color="bright_green"),
            # The `[*] Show … (Count:N)` section headers tie to their orange items.
            CountColorRule("Count", "true_red", unknown_color="orange", zero_color="bright_green"),
        ),
        extra_spans=_minio_extra_spans,
    ):
        return True
    if line.startswith("MINIO") and "\t" in line:
        # Bare bucket/object items (no marker) are exposure -> orange, with their
        # (size:..) metadata kept a dimmer white (mirrors zookeeper's listing).
        # A `(write:...)` verdict on a bucket line is colored by exposure instead.
        return render_tagged_detail_line(
            console,
            line,
            tag="MINIO",
            spans=_minio_detail_spans(line),
            default_color="orange",
            count_pattern_color="white",
            strip_paren_wrappers=False,
        )
    return False


__all__ = [
    "_format_detect_record",
    "_format_record",
    "_format_credential_attempts_records",
    "_format_minio_detail_records",
    "_render_colored_minio_line",
]
