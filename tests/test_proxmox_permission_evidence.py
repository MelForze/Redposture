"""PVE permissions values are propagation flags, not grant/deny booleans.

The API contract is a path -> privilege -> propagate map. An absent privilege
is denied in a complete map; a present privilege with propagate=0 still exists.
"""

from __future__ import annotations

import json
from urllib.parse import parse_qs, urlsplit

import pytest

from redposture_core.modules.proxmox import actions


def audit(monkeypatch, body, *, status=200, error=None, debug_emit=None):
    calls = []

    def request(_host, _port, path, *_args, **_kwargs):
        calls.append(path)
        if path == "/access/permissions?path=/":
            return status, json.dumps(body).encode(), {}, error
        if path.startswith("/access/permissions?"):
            scope = parse_qs(urlsplit(path).query)["path"][0]
            # This fixture grants only root privileges. Child ACLs are
            # independently complete/empty; malformed bodies stay malformed.
            child = {"data": {scope: {}}} if isinstance(body, dict) and body.get("data") in ({}, {"/": {}}) else body
            if (
                isinstance(body, dict)
                and isinstance(body.get("data"), dict)
                and isinstance(body["data"].get("/"), dict)
            ):
                child = {"data": {scope: {}}}
            return status, json.dumps(child).encode(), {}, error
        if path == "/access":
            return 200, b'{"data":[{"subdir":"ticket"},{"subdir":"users"}]}', {"Server": "pve-api-daemon"}, None
        return 404, b'{"data":null}', {}, None

    monkeypatch.setattr(actions, "_proxmox_request", request)
    record = actions._audit_proxmox_host(
        "qa.invalid", 8006, 1, 0, "reader@pve!qa=fixture", False, False, None, _debug_emit=debug_emit
    )
    assert record["is_proxmox"] is True
    assert calls.count("/access/permissions?path=/") == 1
    return record


@pytest.mark.parametrize(
    "privilege,cap",
    [("Sys.Audit", "read"), ("VM.Config.CPU", "modify"), ("VM.Backup", "backup")],
)
@pytest.mark.parametrize("propagate", [0, 1, False, True])
def test_present_privilege_remains_granted_without_propagation(monkeypatch, privilege, cap, propagate):
    record = audit(monkeypatch, {"data": {"/": {privilege: propagate}}})
    assert record["cap_" + cap] is True
    assert all(record["cap_" + other] is False for other in ("read", "adduser", "modify", "backup") if other != cap)


@pytest.mark.parametrize(
    "body",
    [
        None,
        [],
        {},
        {"error": "upstream"},
        {"data": None},
        {"data": []},
        {"data": {"error": "Sys.Audit"}},
        {"data": {"/": {"error": "Sys.Audit"}}},
        {"data": {"/vms/100": {"Sys.Audit": 1}}},
        {"data": {"/": False}},
    ],
)
def test_malformed_or_wrong_scope_map_is_unknown_not_four_denials(monkeypatch, body):
    record = audit(monkeypatch, body)
    assert all(record["cap_" + cap] is None for cap in ("read", "modify", "backup"))
    assert record.get("permissions_error")


@pytest.mark.parametrize("body", [{"data": {}}, {"data": {"/": {}}}])
def test_complete_empty_permission_map_proves_no_grants(monkeypatch, body):
    record = audit(monkeypatch, body)
    assert all(record["cap_" + cap] is False for cap in ("read", "adduser", "modify", "backup"))
    assert record.get("permissions_error") is None


@pytest.mark.parametrize("value", [None, "false", "true", 2, -1, 1.0, [], {}])
def test_invalid_propagation_value_does_not_invent_a_grant_or_denial(monkeypatch, value):
    record = audit(monkeypatch, {"data": {"/": {"Sys.Audit": value, "VM.Backup": 0}}})
    assert record["cap_read"] is None
    assert record["cap_backup"] is True
    assert record.get("permissions_error")


@pytest.mark.parametrize("status,error", [(403, None), (429, None), (503, None), (0, "connection reset: full cause")])
def test_permissions_query_failure_keeps_unknown_with_reason(monkeypatch, status, error):
    record = audit(monkeypatch, {"data": {"/": {"Sys.Audit": 1}}}, status=status, error=error)
    assert all(record["cap_" + cap] is None for cap in ("read", "adduser", "modify", "backup"))
    assert error in record["permissions_error"] if error else str(status) in record["permissions_error"]


@pytest.mark.parametrize("value,color", [(True, "true_red"), (False, "bright_green"), (None, "orange")])
def test_permission_palette_and_complete_json_reason(capsys, value, color):
    from redposture_core.console import _COLORS, Console

    reason = "permission response unavailable " + "x" * 300 + "-full-tail"
    record = {
        "host": "qa.invalid",
        "port": 8006,
        "status": "token_ok",
        "cap_read": value,
        "permissions_scope": "/",
        "permissions_error": reason,
    }
    line = actions._format_record(record, "txt")
    actions._render_colored_proxmox_line(Console(no_color=False), line)
    expected = str(value).lower() if value is not None else "unknown"
    assert "\x1b[" + _COLORS[color] + "mread:" + expected in capsys.readouterr().out
    actions._render_colored_proxmox_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    encoded = actions._format_record(record, "json")
    assert json.loads(encoded)["permissions_error"] == reason
    assert "\x1b" not in encoded


def test_verified_token_with_resource_denial_is_not_a_rejected_credential(capsys):
    from redposture_core.console import _COLORS, Console

    line = actions._format_record({"host": "qa.invalid", "port": 8006, "status": "insufficient_privileges"}, "txt")
    assert "[+] token valid but insufficient privileges" in line
    assert "[-]" not in line
    actions._render_colored_proxmox_line(Console(no_color=False), line)
    colored = capsys.readouterr().out
    assert "\x1b[" + _COLORS["bright_green"] + "m[+]" in colored
    assert "\x1b[" + _COLORS["true_red"] + "mtoken valid" in colored
    assert "\x1b[" + _COLORS["bright_green"] + "minsufficient privileges" in colored
    actions._render_colored_proxmox_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out


def test_permissions_debug_keeps_the_full_unknown_reason(monkeypatch):
    events = []
    error = "upstream interrupted " + "x" * 500 + "-full-tail"
    record = audit(monkeypatch, {}, status=0, error=error, debug_emit=events.append)
    assert record["permissions_error"].startswith(error)
    assert len(events) == 1 and events[0].startswith("proxmox permissions scope=/ unverified reason=" + error)
    assert events[0].endswith(error)
