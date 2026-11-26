"""Credential-accepted rows use the same palette as identity-verified rows."""

from __future__ import annotations

import json

import pytest

from redposture_core.console import _COLORS, Console
from redposture_core.modules.elastic import actions


@pytest.mark.parametrize("probe_status", ["accepted", "verified"])
def test_native_accepted_attempt_palette_and_saved_forms(capsys: pytest.CaptureFixture[str], probe_status: str) -> None:
    record = {
        "host": "127.0.0.1",
        "port": 9200,
        "status": "valid_credentials",
        "attempted_credentials": [
            {
                "username": "reader",
                "password": "fixture-pass",
                "status": "valid_credentials",
                "auth_probe_status": probe_status,
            }
        ],
    }
    lines = actions._format_credential_attempts_records(record, "txt")
    assert len(lines) == 1 and "[+] reader:fixture-pass" in lines[0]
    assert actions._render_colored_elastic_line(Console(no_color=False), lines[0])
    colored = capsys.readouterr().out
    assert "\x1b[" + _COLORS["bright_green"] + "m[+]" in colored
    assert "\x1b[" + _COLORS["true_red"] + "mreader:fixture-pass" in colored
    assert actions._render_colored_elastic_line(Console(no_color=True), lines[0])
    plain = capsys.readouterr().out
    saved_json = actions._format_record(record, "json")
    assert "\x1b" not in plain + lines[0] + saved_json
    assert json.loads(saved_json)["attempted_credentials"][0]["password"] == "fixture-pass"
