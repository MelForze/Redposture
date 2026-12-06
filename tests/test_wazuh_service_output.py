"""Wazuh service output separates access proof, credentials and metadata."""

from __future__ import annotations

import json
import re

import pytest

from redposture_core import wazuh_live
from redposture_core.clients.http_api import HttpResponse
from redposture_core.wazuh_dashboard import read_dashboard


def _paint(value, code):
    if value.startswith("[*] "):
        return "\x1b[1;96m[*]\x1b[0m " + _paint(value[4:], code)
    if value.startswith("[!] "):
        return "\x1b[1;38;5;196m[!]\x1b[0m " + _paint(value[4:], code)
    return f"\x1b[{code}m{value}\x1b[0m"


def _row(**overrides):
    row = {
        "host": "manager.invalid",
        "port": 55000,
        "surface": "manager",
        "status": "identified",
        "product": "wazuh.manager",
        "product_version": "4.14.11",
        "auth_required": True,
        "auth": {"status": "accepted"},
        "credential_attempts": [
            {"username": "reader", "password": "good", "status": "accepted"},
            {"username": "reader", "password": "bad", "status": "rejected"},
            {"username": "reader", "password": "maybe", "status": "unknown", "reason": "current_principal_unverified"},
        ],
        "inventory": {"agent_catalog_access": "allowed", "visible_agent_count": 1},
        "cve_enumeration": {
            "status": "assessed",
            "findings": [
                {"id": "CVE-2099-0001", "assessment": "confirmed", "severity": "high", "score": 8, "title": "Proof"}
            ],
        },
    }
    row.update(overrides)
    return row


def test_wazuh_service_prefix_palette_and_credential_lines(monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    output = wazuh_live._render({"targets": [_row()]}, "txt", color=True)
    prefix = _paint("WAZUH", "1;94") + _paint("\tmanager.invalid\t55000\t ", "1;97")
    assert all(line.startswith(prefix) for line in output.splitlines())
    assert _paint("[*] Wazuh API", "1;97") in output
    assert _paint("(auth required:True)", "1;92") in output
    assert _paint("[+]", "1;92") + " " + _paint("reader:good", "1;38;5;196") in output
    assert _paint("[-]", "1;38;5;196") + " " + _paint("reader:bad", "1;97") in output
    assert _paint("(unverified:current principal unverified)", "1;38;5;208") in output
    assert _paint("[*] Agent Catalog", "1;97") in output
    assert _paint("(read:True)", "1;38;5;196") in output
    assert _paint("[!] CVE-2099-0001 confirmed (high 8) Proof", "1;38;5;196") in output
    plain = re.sub(r"\x1b\[[0-9;]*m", "", output)
    assert "(auth:" not in plain
    assert all(line.count("WAZUH\tmanager.invalid\t55000\t ") == 1 for line in plain.splitlines())


@pytest.mark.parametrize("required,shade", [(True, "1;92"), (False, "1;38;5;196"), (None, "1;38;5;208")])
def test_wazuh_auth_requirement_uses_proof_field_not_auth_status(monkeypatch, required, shade):
    monkeypatch.setenv("FORCE_COLOR", "1")
    row = _row(auth_required=required, auth={"status": "anonymous"}, credential_attempts=[])
    output = wazuh_live._render({"targets": [row]}, "txt", color=True)
    assert _paint(f"(auth required:{required if required is not None else 'unknown'})", shade) in output


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_wazuh_no_color_keeps_full_pairs_and_json_auth_evidence(monkeypatch, fmt):
    monkeypatch.setenv("FORCE_COLOR", "1")
    output = wazuh_live._render({"targets": [_row()]}, fmt, color=False)
    assert "\x1b" not in output
    if fmt == "json":
        assert json.loads(output)["targets"][0]["credential_attempts"][2]["status"] == "unknown"
    else:
        assert "[*] reader:maybe (unverified:current principal unverified)" in output


@pytest.mark.parametrize(
    "status,shade", [("no_matches", "1;92"), ("unsupported", "1;38;5;208"), ("unknown", "1;38;5;208")]
)
def test_empty_cve_enumeration_has_consistent_heading_and_status_color(monkeypatch, status, shade):
    monkeypatch.setenv("FORCE_COLOR", "1")
    row = _row(cve_enumeration={"status": status, "findings": []})
    output = wazuh_live._render({"targets": [row]}, "txt", color=True)
    assert _paint("[*] CVE Enumeration", "1;97") in output
    assert _paint("status:" + status, shade) in output
    assert "CVE catalog" not in output


def _response(value, status=200):
    return HttpResponse(status=status, headers={}, body=json.dumps(value).encode())


class _Pool:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.calls = []

    def request_once(self, method, url, **options):
        self.calls.append((method, url, options))
        return next(self.replies)


@pytest.mark.parametrize("protected", [False, True])
def test_manager_auth_required_comes_from_anonymous_inventory_response(protected):
    info = _response({}, 401) if protected else _response({"data": {"affected_items": [{"version": "4.14.11"}]}})
    agents = _response({}, 403) if protected else _response({"data": {"total_affected_items": 0}})
    pool = _Pool([_response({"title": "Wazuh API", "api_version": "4.14.11"}), info, agents])
    row = wazuh_live._manager("https://manager.invalid", pool, None, None)
    assert row["auth"]["status"] == "anonymous"
    assert row["auth_required"] is protected
    assert len(pool.calls) == 3


def test_authenticated_manager_does_not_infer_auth_required_without_anonymous_probe():
    pool = _Pool(
        [
            _response({"data": {"token": "session"}}),
            _response({"title": "Wazuh API", "api_version": "4.14.11"}),
            _response({"data": {"affected_items": [{"version": "4.14.11"}]}}),
            _response({"data": {"affected_items": [{"username": "reader"}]}}),
            _response({"data": {"total_affected_items": 0}}),
        ]
    )
    row = wazuh_live._manager("https://manager.invalid", pool, "reader", "pass")
    assert row["auth"]["status"] == "accepted"
    assert row["auth_required"] is None
    assert len(pool.calls) == 5


def test_manager_public_version_and_generic_inventory_keep_auth_unknown():
    pool = _Pool(
        [
            _response({"title": "Wazuh API", "api_version": "4.14.11"}),
            _response({"data": {"affected_items": [{"message": "login"}]}}),
            _response({"data": {"message": "login"}}),
        ]
    )
    row = wazuh_live._manager("https://manager.invalid", pool, None, None)
    assert row["auth"]["status"] == "anonymous"
    assert row["auth_required"] is None
    assert len(pool.calls) == 3


def test_public_indexer_version_without_inventory_proof_keeps_auth_unknown():
    pool = _Pool(
        [
            _response({"version": {"number": "2.19.0", "distribution": "opensearch"}}),
            _response({"status": "not cluster metadata"}),
        ]
    )
    row = wazuh_live._indexer("https://indexer.invalid", pool, None, None)
    assert row["auth"]["status"] == "anonymous"
    assert row["auth_required"] is None
    assert len(pool.calls) == 2


def test_indexer_requirement_uses_existing_anonymous_identity_denial():
    pool = _Pool(
        [
            _response({"version": {"number": "2.19.0", "distribution": "opensearch"}}),
            _response({"user_name": "reader"}),
            _response({}, 401),
            _response({"status": "green", "number_of_nodes": 1}),
        ]
    )
    row = wazuh_live._indexer("https://indexer.invalid", pool, "reader", "pass")
    assert row["auth"]["status"] == "accepted"
    assert row["auth_required"] is True
    assert len(pool.calls) == 4


@pytest.mark.parametrize(
    "anonymous_status,principal,required", [(401, None, True), (200, "guest", False), (200, "reader", False)]
)
def test_dashboard_requirement_uses_anonymous_principal_probe(anonymous_status, principal, required):
    status = _response({"statuses": [{"id": "plugin:wazuh@4.14.11"}]})
    login = HttpResponse(
        status=200,
        headers={"Set-Cookie": "owned=session; Path=/"},
        body=json.dumps({"user_name": "reader"}).encode(),
    )
    pool = _Pool(
        [
            status,
            login,
            _response({"user_name": "reader"}),
            status,
            _response({"user_name": principal} if principal else {}, anonymous_status),
            _response({}),
        ]
    )
    row = read_dashboard("https://dashboard.invalid", pool, "reader", "pass")
    assert row["auth_required"] is required
    assert row["auth"]["status"] == ("unknown" if principal == "reader" else "accepted")
    assert len(pool.calls) == 6


def test_dashboard_public_status_is_not_anonymous_inventory_proof():
    pool = _Pool([_response({"statuses": [{"id": "plugin:wazuh@4.14.11"}]})])
    row = read_dashboard("https://dashboard.invalid", pool, None, None)
    assert row["auth"]["status"] == "anonymous"
    assert row["auth_required"] is None
    assert len(pool.calls) == 1
