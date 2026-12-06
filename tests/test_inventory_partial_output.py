"""Readable inventory partial fields preserve structured evidence and Airflow colors."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import re
from pathlib import Path
from typing import Any

import pytest

from redposture_core.console import Console
from redposture_core.inventory_output import emit_report, write_discovery
from redposture_core.modules.airflow.render import _render_colored_airflow_line


def characters(ansi: str) -> tuple[str, list[str]]:
    text: list[str] = []
    shades: list[str] = []
    cursor, shade = 0, "default"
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


def reference(payload: str) -> str:
    stream = io.StringIO()
    with contextlib.redirect_stdout(stream):
        assert _render_colored_airflow_line(Console(no_color=False), "AIRFLOW\tref.invalid\t443\t " + payload)
    return stream.getvalue()


def record(reason: str) -> dict[str, Any]:
    return {
        "host": "ref.invalid",
        "port": 443,
        "content_discovery": {
            "status": "partial",
            "partial_reasons": [reason],
            "findings": [
                {
                    "type": "password",
                    "value": "postgres://qa:p%40ss@db.invalid/db",
                    "object_path": "source:/config/path:/uri",
                }
            ],
            "sources": [
                {
                    "id": "awx.awx_projects",
                    "requested": 1,
                    "read": 0,
                    "denied": 1,
                    "unsupported": False,
                    "complete": False,
                    "implemented": True,
                }
            ],
        },
    }


@pytest.mark.parametrize(
    "source,label",
    [
        ("awx_projects", "Projects"),
        ("project_count", "Projects"),
        ("awx_job_templates", "Job Templates"),
        ("fleet_policies", "Policies"),
        ("netbox_netbox_devices", "Devices"),
        ("policy_sections", "Policy Settings"),
        ("/api/v2/projects/?page=5", "Projects"),
        ("/api/v1.0/Tasks.GetNextTask", "Tasks"),
        ("wazuh_manager_configuration", "Manager Configuration"),
        ("/_nodes/settings", "Node Settings"),
        ("/hosts/apis", "API Hosts"),
    ],
)
def test_readable_source_labels_hide_internal_keys_and_keep_full_json(source: str, label: str) -> None:
    row = record(source + ": access_denied")
    before = copy.deepcopy(row)
    stream = io.StringIO()
    write_discovery(stream, "awx", row, color=False)
    text = stream.getvalue()
    assert "[!] Discover partial (" + label + ":Access Denied)" in text
    assert source + ": access_denied" not in text
    assert 'Value="postgres://qa:p%40ss@db.invalid/db"' in text
    assert 'Place="source:/config/path:/uri"' in text
    assert row == before


def test_semantic_full_field_colors_match_airflow_and_plain_text_is_identical(monkeypatch: Any) -> None:
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    row = record("awx_projects: access_denied")
    colored, plain = io.StringIO(), io.StringIO()
    write_discovery(colored, "awx", row, color=True)
    write_discovery(plain, "awx", row, color=False)
    actual = colored.getvalue()
    ref = reference("[*] Airflow (Connections:Access Denied) (Keys:Unknown)")
    partial_line = next(line for line in actual.splitlines() if "Discover partial" in line)
    marker_ref = reference('[!] Pass Value="sample" Place="$"')
    assert colors(partial_line, "[!]") == colors(marker_ref, "[!]")
    assert colors(partial_line, "(") == colors(ref, "(")
    assert colors(actual, "AWX") == colors(ref, "AIRFLOW")
    assert colors(actual, "ref.invalid") == colors(ref, "ref.invalid")
    assert colors(actual, "Projects:Access Denied") == colors(ref, "Connections:Access Denied")
    assert colors(actual, "Discover partial") == colors(ref, "Airflow")
    assert colors(actual, "Projects:Access Denied") != colors(actual, "Discover partial")
    assert characters(actual)[0] == plain.getvalue()
    assert "\x1b" not in plain.getvalue()


@pytest.mark.parametrize(
    "reason,label,message",
    [
        ("budget: discover_time", "Discovery", "Timed Out"),
        ("tasks: cursor_cleanup_unconfirmed", "Tasks", "Cleanup Unconfirmed"),
        ("netbox_devices: invalid_pagination_schema", "Devices", "Invalid Response"),
        ("configuration: source_storage_failure", "Configuration", "Storage Unavailable"),
        ("/internal/opaque/path: secret_backend_exception_7", "Sources", "Read Incomplete"),
    ],
)
def test_non_denial_causes_remain_short_orange_fields(reason: str, label: str, message: str, monkeypatch: Any) -> None:
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    stream = io.StringIO()
    write_discovery(stream, "ksc", record(reason), color=True)
    ref = reference("[*] Airflow (Keys:Unknown)")
    assert colors(stream.getvalue(), label + ":" + message) == colors(ref, "Keys:Unknown")
    assert reason not in characters(stream.getvalue())[0]


def test_saved_txt_json_have_no_ansi_and_json_preserves_diagnostics(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    row = record("fleet_policies: access_denied")
    report = {"module": "fleetdm", "targets": [row]}
    original = copy.deepcopy(report)
    for fmt in ("txt", "json"):
        target = tmp_path / ("report." + fmt)
        emit_report(report, module="fleetdm", fmt=fmt, output=str(target), color=True, render_metadata=lambda _row: "")
        text = target.read_text()
        assert "\x1b" not in text
        if fmt == "json":
            assert json.loads(text) == original
        else:
            assert "(Policies:Access Denied)" in text
            assert "fleet_policies: access_denied" not in text
    assert report == original


def test_production_cli_uses_readable_partial_fields_in_color_plain_and_saved_formats(
    monkeypatch: Any,
    capsys: Any,
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    from redposture_core import inventory_live
    from redposture_core.cli import main
    from redposture_core.inventory_adapters import awx

    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    fixture = record("awx_projects: access_denied")
    fixture.update(
        product="awx",
        status="identified",
        product_version="24.6.1",
        auth_required=True,
        auth={"status": "anonymous"},
        inventory={},
        sources={},
    )
    monkeypatch.setattr(awx, "inspect", lambda *_args, **_kwargs: copy.deepcopy(fixture))
    monkeypatch.setattr(inventory_live, "HttpSessionPool", lambda **_kwargs: SimpleNamespace(close=lambda: None))
    args = ["awx", "-t", "https://ref.invalid", "--discover"]
    assert main(args) == 0
    colored = capsys.readouterr().out
    assert "\x1b" in colored
    assert colors(colored, "Projects:Access Denied") == colors(
        reference("[*] Airflow (Connections:Access Denied)"), "Connections:Access Denied"
    )
    assert main(args + ["--no-color"]) == 0
    plain = capsys.readouterr().out
    assert "\x1b" not in plain and characters(colored)[0] == plain
    for fmt in ("txt", "json"):
        target = tmp_path / ("cli." + fmt)
        assert main(args + ["-f", fmt, "-o", str(target)]) == 0
        saved = target.read_text()
        assert "\x1b" not in saved
        if fmt == "txt":
            assert "(Projects:Access Denied)" in saved and "awx_projects: access_denied" not in saved
        else:
            row = json.loads(saved)["targets"][0]
            assert row["content_discovery"] == fixture["content_discovery"]
