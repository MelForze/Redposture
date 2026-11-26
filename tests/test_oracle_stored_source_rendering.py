"""Oracle stored-source findings follow the existing Airflow discovery palette."""

from __future__ import annotations

import json

from redposture_core.console import Console
from redposture_core.data_discovery import render_discovery
from redposture_core.discovery_rendering import iter_discovery_source_lines
from redposture_core.discovery_values import iter_json_chunks
from redposture_core.modules.oracle import actions
from redposture_core.stage_runtime import LineOutputSink
from tests.test_oracle_discover import _collect
from tests.test_oracle_stored_sources import OWNER, SECRET, Client, context, source_rows


class Palette:
    def __init__(self):
        self.calls = []

    def _paint(self, text, color, _stream):
        self.calls.append((text, color))
        return text

    def plain(self, _text):
        pass


def test_real_stored_source_output_palette_and_plain_saved_forms(tmp_path, capsys):
    record = {
        "host": "qa",
        "port": 1521,
        **_collect(Client({"SYS.ALL_SOURCE": source_rows()}), schema=OWNER, implicit=True, discover_ctx=context()),
    }
    lines = render_discovery("oracle", record)
    palette = Palette()
    for line in lines:
        assert actions._render_colored_oracle_line(palette, line)
    assert any("Discover Secrets" in text and color == "white" for text, color in palette.calls)
    # Console findings use JSON quoting, including the literal backslash in
    # this fixture. Check the full encoded value rather than an unescaped match.
    assert any(json.dumps(SECRET) in text and color == "orange" for text, color in palette.calls)
    assert any("findings:1" in text and color == "true_red" for text, color in palette.calls)
    assert any("status:complete" in text and color == "bright_green" for text, color in palette.calls)
    for line in lines:
        assert actions._render_colored_oracle_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    for fmt in ("txt", "json"):
        saved = tmp_path / ("saved." + fmt)
        sink = LineOutputSink(str(saved), lambda _line: None)
        try:
            sink.prepare()
            if fmt == "json":
                sink.emit_json_chunks(iter_json_chunks(record))
            else:
                sink.emit_many(lines)
        finally:
            sink.close()
        raw = saved.read_text()
        assert "\x1b" not in raw
        if fmt == "json":
            assert SECRET in {row["value"] for row in json.loads(raw)["content_discovery"]["findings"]}
        else:
            assert json.dumps(SECRET) in raw


def test_source_denial_is_green_without_changing_global_query_evidence():
    record = {
        "host": "qa",
        "port": 1521,
        **_collect(
            Client({"SYS.ALL_SOURCE": RuntimeError("ORA-01031: insufficient privileges")}),
            schema=OWNER,
            implicit=True,
            discover_ctx=context(),
        ),
    }
    assert record["capabilities"]["can_query"] is True
    lines = [
        line
        for line in iter_discovery_source_lines("oracle", "qa", 1521, record)
        if "oracle.stored_program_sources" in line
    ]
    assert len(lines) == 1
    palette = Palette()
    assert actions._render_colored_oracle_line(palette, lines[0])
    assert any("denied:1" in text and color == "bright_green" for text, color in palette.calls)
    assert any("read:0" in text and color == "bright_green" for text, color in palette.calls)
    assert any("complete:False" in text and color == "orange" for text, color in palette.calls)
