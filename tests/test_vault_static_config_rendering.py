"""Returned Vault configuration uses the common discovery palette and output."""

from __future__ import annotations

import json

import pytest

from redposture_core.console import Console
from redposture_core.data_discovery import render_discovery
from redposture_core.discovery_rendering import iter_discovery_source_lines
from redposture_core.modules.vault import actions, render
from tests.test_vault_static_engine_configuration import CARRIER, MOUNT, Pool, context, mount, prior, routes


class Palette:
    def __init__(self):
        self.calls = []

    def _paint(self, value, color, _stream):
        self.calls.append((value, color))
        return value

    def plain(self, _value):
        pass


def test_static_config_finding_and_summary_share_airflow_palette_and_plain_saved_output(capsys, tmp_path):
    from redposture_core.discovery_values import iter_json_chunks
    from redposture_core.stage_runtime import LineOutputSink

    record = actions.data_record(context(Pool({MOUNT: mount("pki")}, routes())), prior())
    lines = render_discovery("vault", record)
    finding = next(line for line in lines if CARRIER in line)
    summary = next(line for line in lines if "Discover Secrets" in line)
    console = Palette()
    assert render._render_colored_vault_line(console, finding)
    assert any(CARRIER in value and color == "orange" for value, color in console.calls)
    assert render._render_colored_vault_line(console, summary)
    assert any("Discover Secrets" in value and color == "white" for value, color in console.calls)
    assert any("findings:1" in value and color == "true_red" for value, color in console.calls)
    for line in lines:
        assert render._render_colored_vault_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    for fmt in ("txt", "json"):
        saved = tmp_path / ("saved." + fmt)
        sink = LineOutputSink(str(saved), lambda _line: None)
        try:
            sink.prepare()
            if fmt == "txt":
                sink.emit_many(lines)
            else:
                sink.emit_json_chunks(iter_json_chunks(record))
        finally:
            sink.close()
        raw = saved.read_text()
        assert CARRIER in raw and "\x1b" not in raw
        if fmt == "json":
            assert json.loads(raw)["content_discovery"]["findings"][0]["value"] == CARRIER


@pytest.mark.parametrize("code", [403, 503])
def test_static_config_denied_and_unknown_source_colors_remain_distinct(code):
    responses = routes()
    for route in responses:
        responses[route] = (code, {"errors": ["owned source fault"]})
    record = actions.data_record(context(Pool({MOUNT: mount("pki")}, responses)), prior())
    summary = next(line for line in render_discovery("vault", record) if "Discover Secrets" in line)
    console = Palette()
    assert render._render_colored_vault_line(console, summary)
    assert any("findings:0" in value and color == "bright_green" for value, color in console.calls)
    sources = [
        line for line in iter_discovery_source_lines("vault", "qa", 8200, record) if "vault.static_pki_urls" in line
    ]
    assert len(sources) == 1
    assert render._render_colored_vault_line(console, sources[0])
    assert any("complete:False" in value and color == "orange" for value, color in console.calls)
    if code == 403:
        assert any("denied:1" in value and color == "bright_green" for value, color in console.calls)
