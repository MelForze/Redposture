"""Live VMware lines use the same target prefix and palette as service stages."""

from __future__ import annotations

import io
import json
import re

import pytest

from redposture_core import vmware_live


def _paint(value, code):
    if value.startswith("[*] "):
        return "\x1b[1;96m[*]\x1b[0m " + _paint(value[4:], code)
    if value.startswith("[!] "):
        return "\x1b[1;38;5;196m[!]\x1b[0m " + _paint(value[4:], code)
    return f"\x1b[{code}m{value}\x1b[0m"


def _record():
    return {
        "target": "https://server.invalid",
        "detected": True,
        "product": "vmware.esxi",
        "auth_required": True,
        "inventory": [{"version": "8.0.3", "build": "24022515"}],
        "auth": {"status": "accepted"},
        "credential_attempts": [
            {"username": "root", "password": "good", "status": "accepted"},
            {"username": "root", "password": "bad", "status": "rejected"},
            {"username": "root", "password": "maybe", "status": "unknown", "reason": "identity_not_verified"},
        ],
        "capabilities": [{"endpoint": "/sdk", "can_read": True}],
        "cve": {
            "status": "assessed",
            "findings": [
                {"id": "CVE-2099-0001", "assessment": "confirmed", "severity": "high", "score": 8, "title": "Proof"},
                {"id": "CVE-2099-0002", "assessment": "not_vulnerable"},
            ],
        },
        "discovery": {
            "status": "complete",
            "findings": [{"type": "password", "value": "secret", "object_path": "/config"}],
        },
    }


def test_every_vmware_line_has_one_colored_service_prefix(monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    stream = io.StringIO()
    vmware_live._write({"targets": [_record()]}, "txt", stream, color=True)
    output = stream.getvalue()
    prefix = _paint("VMWARE", "1;94") + _paint("\tserver.invalid\t443\t ", "1;97")
    assert all(line.startswith(prefix) for line in output.splitlines())
    plain = re.sub(r"\x1b\[[0-9;]*m", "", output)
    assert all(line.count("VMWARE\tserver.invalid\t443\t ") == 1 for line in plain.splitlines())
    assert _paint("[!] CVE-2099-0001 confirmed (high 8) Proof", "1;38;5;196") in output
    assert _paint("[*] CVE-2099-0002 check negative (scope:reported check)", "1;92") in output
    assert _paint("[!] Pass", "1;38;5;208") in output
    assert _paint("secret", "1;38;5;208") in output
    assert 'Value="secret" Place="/config"' in plain
    assert _paint("[*] /sdk", "1;97") in output
    assert _paint("(read:True)", "1;38;5;196") in output


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_vmware_plain_output_keeps_all_evidence_without_ansi(monkeypatch, fmt):
    monkeypatch.setenv("FORCE_COLOR", "1")
    stream = io.StringIO()
    vmware_live._write({"targets": [_record()]}, fmt, stream, color=False)
    output = stream.getvalue()
    assert "\x1b" not in output
    if fmt == "json":
        assert json.loads(output)["targets"][0]["credential_attempts"][2]["status"] == "unknown"
    else:
        assert "[*] root:maybe (unverified:identity not verified)" in output
        assert "[+] root:good" in output and "[-] root:bad" in output
        assert "(auth required:True)" in output
        assert "(auth:" not in output


@pytest.mark.parametrize("value,shade", [(True, "1;38;5;196"), (False, "1;92"), (None, "1;38;5;208")])
def test_vmware_capability_headings_stay_white_while_values_use_access_palette(monkeypatch, value, shade):
    monkeypatch.setenv("FORCE_COLOR", "1")
    record = _record()
    record["auth"]["capabilities"] = {
        "observations": [{"entity": "Service Instance", "privilege": "System.View", "granted": value}]
    }
    record["capabilities"] = [{"endpoint": "/sdk", "can_read": value}]
    stream = io.StringIO()
    vmware_live._write({"targets": [record]}, "txt", stream, color=True)
    output = stream.getvalue()
    state = value if value is not None else "unknown"
    assert _paint("[*] Service Instance", "1;97") in output
    assert _paint("(privilege:System.View)", "1;38;5;208") in output
    assert _paint(f"(granted:{state})", shade) in output
    assert _paint("[*] /sdk", "1;97") in output
    assert _paint(f"(read:{state})", shade) in output
