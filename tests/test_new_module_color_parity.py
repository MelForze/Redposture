"""Compare effective spans with the actual Airflow renderer, not isolated values."""

from __future__ import annotations

import contextlib
import io
import re

import pytest

from redposture_core.console import Console
from redposture_core.inventory_live import _render
from redposture_core.inventory_output import write_discovery, write_objects
from redposture_core.modules.airflow.render import _render_colored_airflow_line
from redposture_core.stage_scan import _text


def characters(ansi: str) -> tuple[str, list[str]]:
    text, shades, cursor, shade = [], [], 0, "default"
    for match in re.finditer(r"\x1b\[([0-9;]*)m", ansi):
        part = ansi[cursor : match.start()]
        text.extend(part)
        shades.extend([shade] * len(part))
        shade = "default" if match.group(1) in {"", "0"} else match.group(1)
        cursor = match.end()
    text.extend(ansi[cursor:])
    shades.extend([shade] * len(ansi[cursor:]))
    return "".join(text), shades


def colors(ansi: str, fragment: str) -> set[str]:
    text, shades = characters(ansi)
    start = text.index(fragment)
    return set(shades[start : start + len(fragment)])


def airflow(payload: str) -> str:
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        assert _render_colored_airflow_line(Console(no_color=False), f"AIRFLOW\tref.invalid\t443\t {payload}")
    return output.getvalue()


@pytest.mark.parametrize("module", ["zabbix", "veeam", "ksc", "awx", "splunk", "graylog", "netbox", "fleetdm"])
def test_full_fields_and_marker_match_airflow(monkeypatch, module):
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    reference = airflow("[*] Airflow (auth required:False) (keys:1) (connections:0)")
    row = {
        "host": "ref.invalid",
        "port": 443,
        "status": "identified",
        "product_version": "7.0.32",
        "auth_required": False,
        "auth": {"status": "anonymous"},
        "sources": {},
        "inventory": {"hosts": 1, "templates": 0},
    }
    actual = _render(module, row, color=True)
    for field, baseline in [
        ("[*]", "[*]"),
        ("auth required:False", "auth required:False"),
        ("Hosts:1", "keys:1"),
        ("Templates:0", "connections:0"),
    ]:
        assert colors(actual, field) == colors(reference, baseline), field
    assert characters(actual)[0] == _render(module, row, color=False)


def test_record_labels_and_enumeration_fields_match_airflow(monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    stream = io.StringIO()
    write_objects(
        stream,
        "zabbix",
        {
            "host": "ref.invalid",
            "port": 443,
            "objects": {"hosts": [{"id": "1", "name": "sample"}]},
            "object_inventory": {"status": "complete"},
        },
        color=True,
    )
    actual = stream.getvalue()
    reference = airflow("[*] Discover Secrets (status:complete) (findings:1)")
    assert colors(actual, "Count:1") == colors(reference, "findings:1")
    assert colors(actual, "status:complete") == colors(reference, "status:complete")
    data = airflow('[+] Variable Name="sample" Value="value"')
    assert colors(actual, 'Name:"sample"') == colors(data, 'Name="sample"')


def test_identified_is_debug_only_in_scan(monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    row = {
        "module": "redis",
        "host": "ref.invalid",
        "port": 6379,
        "status": "identified",
        "product": "Redis",
        "version": "7.4.11",
        "auth_required": False,
    }
    assert "status:identified" not in characters(_text(row, Console(no_color=False), io.StringIO()))[0]
    assert "status:identified" in characters(_text(row, Console(debug=True, no_color=False), io.StringIO()))[0]


def test_marker_shaped_user_data_keeps_its_data_color(monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    row = {
        "host": "ref.invalid",
        "port": 443,
        "status": "identified",
        "product_version": "7.0.32",
        "auth_required": True,
        "auth": {"status": "accepted"},
        "credential": {"username": "[*] reader", "password": "password"},
        "sources": {},
        "inventory": {},
    }
    assert colors(_render("zabbix", row, color=True), "[*] reader:password") == {"1;38;5;196"}
    stream = io.StringIO()
    write_discovery(
        stream,
        "zabbix",
        {
            "host": "ref.invalid",
            "port": 443,
            "content_discovery": {
                "status": "complete",
                "findings": [{"type": "Token", "value": "[*] fixture-data", "object_path": "$.token"}],
            },
        },
        color=True,
    )
    assert colors(stream.getvalue(), "[*] fixture-data") == {"1;38;5;208"}
