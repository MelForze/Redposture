"""Bounded TXT detail views for discovery-owned Qdrant catalogues and info."""

from __future__ import annotations

import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from ...discovery_values import DiskBackedText
from ...rendering import format_count_value, sanitize_report_line


def write_views(record: dict[str, Any], *, debug: bool = False) -> str:
    from . import actions

    handle = tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix="redposture-qdrant-output-", delete=False)
    prefix = actions._nxc_prefix(record)
    names = record.get("collections")
    items = record.get("collection_dump_items") or ()
    current = iter(items)
    pending = next(current, None)
    dump = bool(record.get("dump")) and (
        record.get("collection_dump_items") is not None or record.get("collection_dump_error") is not None
    )
    show = bool(record.get("show_collections"))
    selector = str(record.get("collection_name") or "").strip()
    heading_written = False

    def line(text: str) -> None:
        handle.write(sanitize_report_line(text) + "\n")

    def heading() -> None:
        nonlocal heading_written
        suffix = f" (name:{selector})" if selector else ""
        line(f"{prefix} [*] Collections Dump{suffix}")
        heading_written = True

    def item(value: Mapping[str, Any]) -> None:
        name = str(value.get("name") or "-")
        if not value.get("ok"):
            status = value.get("status")
            suffix = f" status={status}" if status is not None else ""
            line(
                f"{prefix} [-] collection dump failed name={name}{suffix} err={actions._clip(str(value.get('error') or 'unknown'), 120)}"
            )
            return
        line(f"{prefix} [*] Collection (name:{name})")
        raw = value.get("info_raw")
        if isinstance(raw, DiskBackedText):
            handle.write(f"{prefix} info=")
            for chunk in raw.iter_text_chunks():
                handle.write(chunk)
            handle.write("\n")
        elif raw:
            line(f"{prefix} info={str(raw).strip()}")

    try:
        if show:
            source = str(record.get("collections_source") or "-")
            suffix = f" (source:{source})" if source != "-" else ""
            line(f"{prefix} [*] Collections (count:{format_count_value(record.get('collections_count'))}){suffix}")
            if dump and pending is not None:
                heading()
            if isinstance(names, list):
                if not names:
                    line(f"{prefix} <no collections>")
                for name in names:
                    line(f"{prefix} {name}")
                    # Actual dump targets have catalogue order (or one explicit
                    # selector). A streaming merge needs no per-name dict/set.
                    if dump and isinstance(pending, Mapping) and pending.get("name") == name:
                        item(pending)
                        pending = next(current, None)
            else:
                error = str(record.get("collections_list_error") or "").strip()
                line(f"{prefix} [-] collections unavailable" + (f" err={actions._clip(error, 120)}" if error else ""))
        tail = {
            **record,
            "show_collections": False,
            "dump": False,
            "collections": None,
            "collection_dump_items": None,
            "_qdrant_views_streamed": False,
        }
        tail_lines = actions._format_detail_records(tail, "txt", debug=debug)
        # The established layout places RCE/debug details before a standalone
        # dump and the SSRF block after it. Preserve that order without asking
        # the legacy formatter to index the complete dump catalogue.
        split = next(
            (i for i, text in enumerate(tail_lines) if text.startswith(f"{prefix} [*] Snapshot-recover SSRF")),
            len(tail_lines),
        )
        for text in tail_lines[:split]:
            line(text)
        if dump:
            if not heading_written:
                heading()
            error = str(record.get("collection_dump_error") or "").strip()
            if error:
                line(f"{prefix} [-] dump unavailable err={actions._clip(error, 120)}")
            if not items and not error:
                line(f"{prefix} <collection not found>" if selector else f"{prefix} <no collections>")
            while pending is not None:
                if isinstance(pending, Mapping):
                    item(pending)
                pending = next(current, None)
        for text in tail_lines[split:]:
            line(text)
        handle.close()
        return handle.name
    except BaseException:
        handle.close()
        Path(handle.name).unlink(missing_ok=True)
        raise
    finally:
        close = getattr(current, "close", None)
        if callable(close):
            close()
