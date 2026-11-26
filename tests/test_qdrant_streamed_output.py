"""Full Qdrant info output must use bounded module views and the value palette."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.discovery_values import DiskBackedText
from redposture_core.modules.qdrant import stage
from redposture_core.stage_runtime import LineOutputSink
from tests.test_qdrant_full_info_reader import URI, _context, _encode, _info, _Pool, _prior


@pytest.mark.parametrize("output_format", ["txt", "json"])
def test_requested_dump_does_not_claim_missing_collection_before_info_read(output_format):
    from redposture_core.modules.qdrant import actions

    record = actions._empty_qdrant_record(
        "qa.invalid",
        6333,
        show_collections=False,
        dump_requested=True,
        dump_limit=None,
        collection_name="qa-selected",
        ssrf_urls=[],
    )
    assert actions._format_detail_records(record, output_format) == []
    record["collection_dump_items"] = [
        {"name": "qa-selected", "ok": True, "status": 200, "error": None, "info_raw": "{}"}
    ]
    lines = actions._format_detail_records(record, output_format)
    assert lines and not any("collection not found" in line for line in lines)


def test_completed_empty_dump_still_reports_a_real_empty_result():
    from redposture_core.modules.qdrant import actions

    record = actions._empty_qdrant_record(
        "qa.invalid",
        6333,
        show_collections=False,
        dump_requested=True,
        dump_limit=None,
        collection_name=None,
        ssrf_urls=[],
    )
    record["collection_dump_items"] = []
    assert any("<no collections>" in line for line in actions._format_detail_records(record, "txt"))


def test_disk_catalogue_is_not_expanded_by_phase_formatter_but_stream_view_contains_all_names(monkeypatch):
    from redposture_core.discovery_spool import SpoolingStrings
    from redposture_core.modules.qdrant import actions
    from redposture_core.modules.qdrant.discovery_output import write_views

    names = SpoolingStrings(["qa-a", "qa-b"])
    names.finish()
    record = actions._empty_qdrant_record(
        "qa.invalid",
        6333,
        show_collections=True,
        dump_requested=True,
        dump_limit=None,
        collection_name=None,
        ssrf_urls=[],
    )
    record.update(collections=names, collections_count=2)
    with monkeypatch.context() as patcher:
        patcher.setattr(
            SpoolingStrings,
            "__iter__",
            lambda _self: (_ for _ in ()).throw(AssertionError("phase must not expand catalogue")),
        )
        lines = actions._format_detail_records(record, "txt")
    assert len(lines) == 1 and "Collections (count:2)" in lines[0]
    path = Path(write_views(record))
    try:
        rows = path.read_text().splitlines()
        assert any(row.endswith(" qa-a") for row in rows) and any(row.endswith(" qa-b") for row in rows)
        assert not any("no collections" in row or "Collections Dump" in row for row in rows)
    finally:
        path.unlink()


def test_actual_spec_data_spools_full_info_instead_of_an_object_repr(tmp_path):
    body = _encode(_info({"dsn": URI, "note": "ordinary-value-" * 10_000}))
    pool = _Pool({"/collections/qa-selected": body})
    ctx = _context(pool)
    args = parse_args(
        [
            "qdrant",
            "-t",
            "http://qa.invalid:6333",
            "--api-key",
            "qa-static-reader-key",
            "--discover",
            "--dump",
            "--collection",
            "qa-selected",
            "--no-color",
        ]
    )
    ctx.args = args
    ctx.target = None
    prior = AuditRecord.from_mapping(
        {
            **_prior(["qa-selected"]).to_dict(),
            "dump": True,
            "show_collections": False,
            "collection_name": "qa-selected",
        },
        module="qdrant",
    )
    data = stage.build_qdrant_spec(args).data
    assert data is not None
    record = data(ctx, prior)
    payload = record.to_dict()
    assert isinstance(payload["collection_dump_items"][0]["info_raw"], DiskBackedText)
    path = Path(payload["_stream_lines_file"])
    try:
        raw = path.read_bytes()
        assert b"\x1b" not in raw and b"object at 0x" not in raw
        info = next(line.split(b" info=", 1)[1] for line in raw.splitlines() if b" info=" in line)
        assert hashlib.sha256(info).hexdigest() == hashlib.sha256(body).hexdigest()
    finally:
        path.unlink()


def test_long_qdrant_info_continuation_uses_orange_and_saved_text_has_no_ansi(tmp_path, capsys):
    class Console:
        def __init__(self):
            self.calls = []

        def _paint(self, text, color, _stream):
            self.calls.append((text, color))
            return text

    console = Console()
    saved = tmp_path / "output.txt"
    sink = LineOutputSink(str(saved), lambda _line: None, console=console)
    try:
        sink.emit_text_chunks(("QDRANT\tqa.invalid\t6333\t info=", '{"large":"payload-fragment"}'))
    finally:
        sink.close()
    assert ('{"large":"payload-fragment"}', "orange") in console.calls
    assert saved.read_text() == 'QDRANT\tqa.invalid\t6333\t info={"large":"payload-fragment"}\n'
    assert "\x1b" not in capsys.readouterr().out


@pytest.mark.parametrize("show", [False, True])
@pytest.mark.parametrize("selected", [None, "qa-b", "qa-absent"])
def test_small_stream_views_match_existing_detail_order_and_text(show, selected):
    from redposture_core.modules.qdrant import actions
    from redposture_core.modules.qdrant.discovery_output import write_views

    names = ["qa-a", "qa-b"]
    targets = [selected] if selected else names
    record = actions._empty_qdrant_record(
        "qa.invalid",
        6333,
        show_collections=show,
        dump_requested=True,
        dump_limit=None,
        collection_name=selected,
        ssrf_urls=["http://127.0.0.1/owned"],
    )
    record.update(
        collections=names,
        collections_count=2,
        collections_source="api_key",
        collection_dump_items=[
            {"name": name, "ok": True, "status": 200, "error": None, "info_raw": "{}"} for name in targets
        ],
        ghsa_f632_vm87_2m2f={
            "assessment": "potentially_vulnerable",
            "version_affected": True,
            "logger_reachable": True,
        },
        logger_probe={"response_raw": "owned response"},
        ssrf_collection=selected,
        ssrf_results=[],
    )
    expected = actions._format_detail_records(record, "txt", debug=True)
    path = Path(write_views(record, debug=True))
    try:
        assert path.read_text().splitlines() == expected
    finally:
        path.unlink()
