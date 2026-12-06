"""VMware output follows service confirmation, tri-state and Airflow colors."""

from __future__ import annotations

import argparse
import io
import json
from typing import Any

import pytest

from redposture_core import vmware_live as live
from redposture_core.discovery_spool import SpoolingFindings


def target(**options: Any) -> dict[str, Any]:
    record = {
        "target": "https://vmware.test",
        "detected": True,
        "product": "vmware.nsx",
        "inventory": [{"version": "4.2.1", "build": None}],
        "auth": {"status": "not_requested"},
    }
    record.update(options)
    return record


def render(records, *, color=False, format="txt", stream=None):
    stream = stream if stream is not None else io.StringIO()
    live._write({"targets": records}, format, stream, color=color, args=argparse.Namespace(username=None))
    return stream.getvalue() if hasattr(stream, "getvalue") else None


def painted(value, color):
    codes = {"white": "1;97", "green": "1;92", "red": "1;38;5;196", "orange": "1;38;5;208"}
    if value.startswith("[*] "):
        return "\x1b[1;96m[*]\x1b[0m " + painted(value[4:], color)
    if value.startswith("[!] "):
        return "\x1b[1;38;5;196m[!]\x1b[0m " + painted(value[4:], color)
    return "\x1b[" + codes[color] + "m" + value + "\x1b[0m"


@pytest.mark.parametrize("color", [False, True])
def test_unconfirmed_targets_are_json_evidence_not_text_services(monkeypatch, color):
    monkeypatch.setenv("FORCE_COLOR", "1")
    missing = target(target="https://foreign.test", detected=False, product=None, probes=[{"error": "transport_error"}])
    confirmed = target()
    assert render([missing], color=color) == ""
    assert "foreign.test" not in render([missing, confirmed], color=color)
    data = json.loads(render([missing, confirmed], format="json", color=color))
    assert len(data["targets"]) == 2 and data["targets"][0]["probes"] == missing["probes"]


@pytest.mark.parametrize("count", [0, 1])
@pytest.mark.parametrize("spooled", [False, True])
def test_findings_count_has_its_own_color_and_values_still_stream(monkeypatch, count, spooled):
    monkeypatch.setenv("FORCE_COLOR", "1")
    finding = {
        "type": "password",
        "value": "whole-fixture-secret",
        "object_path": "/config/password",
        "fingerprint": "one",
    }
    findings: list[dict[str, Any]]
    if spooled:
        findings = SpoolingFindings()
        if count:
            findings.add(finding)
    else:
        findings = [finding] if count else []
    record = target(discovery={"status": "partial", "findings": findings})
    output = render([record], color=True)
    assert painted(f"(findings:{count})", "red" if count else "green") in output
    assert painted("(status:partial)", "orange") in output
    assert painted("[*] Discover Complete", "white") in output
    plain = render([record])
    assert "\x1b" not in plain and "Spooling" not in plain
    if count:
        assert 'Value="whole-fixture-secret" Place="/config/password"' in plain
        assert plain.index("Value=") < plain.index("Discover Complete")


def test_cve_section_heading_is_white_with_separate_unknown_state(monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    output = render([target(cve={"status": "unsupported", "reason": "no_catalog_coverage"})], color=True)
    assert painted("[*] CVE Enumeration", "white") in output
    assert painted("(status:unsupported) (reason:no catalog coverage)", "orange") in output


@pytest.mark.parametrize(
    "state,hosts,label,shade",
    [
        ("complete", [], "(count:0)", "green"),
        ("complete", [{"id": "host-1"}], "(count:1)", "red"),
        ("partial", [], "(count:unknown)", "orange"),
        ("unavailable", None, "(count:unknown)", "orange"),
        ("partial", [{"id": "host-1"}], "(observed:1)", "red"),
    ],
)
def test_unknown_inventory_does_not_claim_a_safe_zero(monkeypatch, state, hosts, label, shade):
    monkeypatch.setenv("FORCE_COLOR", "1")
    inventory = {"status": state}
    if hosts is not None:
        inventory["hosts"] = hosts
    record = target(auth={"status": "accepted", "host_inventory": inventory})
    output = render([record], color=True)
    assert painted(label, shade) in output
    assert painted(f"(status:{state})", "green" if state == "complete" else "orange") in output
    if hosts:
        assert "host-1" in output
    if state != "complete":
        assert "(count:0)" not in output


@pytest.mark.parametrize("format", ["txt", "json"])
def test_saved_reports_ignore_force_color(monkeypatch, tmp_path, format):
    monkeypatch.setenv("FORCE_COLOR", "1")
    report = tmp_path / ("saved." + format)
    with report.open("w") as stream:
        render([target(discovery={"status": "partial", "findings": []})], format=format, stream=stream)
    text = report.read_text()
    assert "\x1b" not in text
    if format == "json":
        assert json.loads(text)["targets"][0]["detected"]


def test_appliance_build_and_product_build_have_separate_output(monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    record = target(
        inventory=[
            {
                "version": None,
                "build": "product-12345",
                "version_kind": "appliance",
                "appliance_version": "9.0.0-10010",
                "appliance_build": "10010",
            }
        ]
    )
    output = render([record], color=True)
    assert painted("[*] Appliance", "white") in output
    assert "(version:unknown) (build:product-12345)" in output
    assert "(version:9.0.0-10010) (build:10010)" in output
