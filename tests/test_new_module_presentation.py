"""The new API modules use the ordinary service output, not adapter internals."""

from __future__ import annotations

import io
import re
from types import SimpleNamespace

import pytest

from redposture_core import inventory_live, inventory_output
from redposture_core.cli import main
from redposture_core.cli_modules.inventory import INVENTORY_PRODUCT_LABELS


def row(**overrides):
    return {
        "host": "api.invalid",
        "port": 443,
        "status": "identified",
        "product_version": "7.0.32",
        "auth_required": True,
        "auth": {"status": "accepted"},
        "credential": {"username": "reader", "password": "fixture-pass"},
        "inventory": {"hosts": 2, "templates": 0},
        "sources": {"zabbix_api": "allowed", "zabbix_host_inventory": "allowed", "session_cleanup": "allowed"},
        **overrides,
    }


@pytest.mark.parametrize("module", tuple(INVENTORY_PRODUCT_LABELS))
def test_new_module_prefix_and_credential_palette_match_airflow(monkeypatch, module):
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    output = inventory_live._render(module, row(), color=True)
    tag = "VEEAM" if module == "veeam_enterprise_manager" else module.upper()
    assert f"\x1b[1;94m{tag}\x1b[0m" in output
    assert "\x1b[1;92m[+]\x1b[0m \x1b[1;38;5;196mreader:fixture-pass\x1b[0m" in output
    assert "auth:accepted" not in output
    plain = inventory_live._render(module, row(), color=False)
    assert "(auth required:True)" in plain and plain.splitlines()[0].endswith("(version:7.0.32)")
    assert "zabbix_host_inventory" not in plain and "session_cleanup" not in plain
    assert "(Hosts:2)" in plain.splitlines()[1] and "(Templates:0)" in plain.splitlines()[1]
    assert re.sub(r"\x1b\[[0-9;]*m", "", output) == plain


@pytest.mark.parametrize(
    "required,value,code", [(True, "True", "1;92"), (False, "False", "1;38;5;196"), (None, "unknown", "1;38;5;208")]
)
def test_service_auth_is_separate_from_credential_status(monkeypatch, required, value, code):
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    output = inventory_live._render(
        "zabbix", row(auth_required=required, auth={"status": "unknown", "reason": "transport_error"}), color=True
    )
    assert f"\x1b[{code}mauth required:{value}\x1b[0m" in output.splitlines()[0]
    assert "unverified:" in output and "auth:unknown" not in output


def test_enumeration_is_readable_and_has_blue_prefix(monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    stream = io.StringIO()
    inventory_output.write_objects(
        stream,
        "zabbix",
        row(objects={"hostgroups": [{"id": "7", "name": "Fixture group"}]}, object_inventory={"status": "complete"}),
        color=True,
    )
    output = stream.getvalue()
    assert "\x1b[1;94mZABBIX\x1b[0m" in output
    plain = re.sub(r"\x1b\[[0-9;]*m", "", output)
    assert "Host Groups Enumeration" in plain and "Name:" in plain
    assert '{"' not in plain


def test_public_metadata_does_not_make_service_noauth():
    output = inventory_live._render(
        "ksc", row(auth_required=None, auth={"status": "anonymous"}, credential=None), color=False
    )
    assert "(auth required:unknown)" in output and "auth:anonymous" not in output


def test_default_pairs_have_one_service_heading_and_independent_results(monkeypatch, capsys):
    from redposture_core.inventory_adapters import awx

    pairs = [
        SimpleNamespace(username="first", password="wrong", source="default"),
        SimpleNamespace(username="second", password="valid", source="default"),
    ]
    monkeypatch.setattr(inventory_live, "credential_runs", lambda _args: pairs)

    def inspect(_base, _pool, **kwargs):
        accepted = kwargs["username"] == "second"
        return row(auth={"status": "accepted" if accepted else "rejected"}, inventory={"hosts": 2}, credential=None)

    monkeypatch.setattr(awx, "inspect", inspect)
    assert main(["awx", "-t", "https://api.invalid", "--defcreds", "--no-color"]) == 0
    output = capsys.readouterr().out
    assert output.count("[*] Ansible AWX") == 1
    assert "[-] first:wrong" in output and "[+] second:valid (Hosts:2)" in output
    assert output.index("[*] Ansible AWX") < output.index("[-] first:wrong") < output.index("[+] second:valid")


@pytest.mark.parametrize(
    "state,expected",
    [
        ("accepted", "[+] Token accepted"),
        ("rejected", "[-] Token rejected"),
        ("unknown", "[*] Token (unverified:verification unavailable)"),
    ],
)
def test_token_verdict_is_reported_without_changing_service_auth(state, expected):
    output = inventory_live._render(
        "ksc", row(credential=None, credential_kind="token", auth={"status": state}, auth_required=True), color=False
    )
    assert "(auth required:True)" in output and expected in output


def test_streamed_discovery_has_blue_prefix_and_summary_last(monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.delenv("NO_COLOR", raising=False)
    record = row(
        content_discovery={
            "status": "complete",
            "findings": [{"type": "Token", "value": "fixture-value", "object_path": "config$.token"}],
        }
    )
    stream = io.StringIO()
    inventory_output.write_discovery(stream, "zabbix", record, color=True)
    lines = stream.getvalue().splitlines()
    assert all(line.startswith("\x1b[1;94mZABBIX\x1b[0m") for line in lines)
    assert "\x1b[1;38;5;196m[!]\x1b[0m \x1b[1;38;5;208mToken\x1b[0m" in lines[0]
    assert "Discover Secrets" in lines[-1]
    plain = io.StringIO()
    inventory_output.write_discovery(plain, "zabbix", record, color=False)
    assert "\x1b" not in plain.getvalue()
    assert re.sub(r"\x1b\[[0-9;]*m", "", stream.getvalue()) == plain.getvalue()
