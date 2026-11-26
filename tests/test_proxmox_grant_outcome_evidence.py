"""A lost ACL update response cannot prove that the grant was rejected."""

import json

import pytest

from redposture_core.modules.proxmox import actions


@pytest.mark.parametrize(
    "status,error,expected",
    [
        (200, None, True),
        (201, None, True),
        (403, None, False),
        (401, None, False),
        (429, None, None),
        (500, None, None),
        (502, None, None),
        (503, None, None),
        (0, "response lost after ACL PUT " + "x" * 400, None),
    ],
)
def test_grant_operation_retains_unknown_for_transport_or_server_failure(monkeypatch, status, error, expected):
    calls = []
    events = []

    def request(_host, _port, path, *_args, **options):
        calls.append((options.get("method", "GET"), path))
        if path == "/access/acl":
            return status, b'{"data":null,"message":"ACL update response"}', {}, error
        if path.startswith("/access/permissions?"):
            return 200, b'{"data":{}}', {}, None
        return (
            200,
            json.dumps({"data": None if path == "/access/users" else []}).encode(),
            {"Server": "pve-api-daemon"},
            None,
        )

    monkeypatch.setattr(actions, "_proxmox_request", request)
    record = actions._audit_proxmox_host(
        "qa.invalid",
        8006,
        1,
        0,
        "root@pam!qa=fixture",
        True,
        True,
        None,
        add_user="new-user@pve",
        grant_role="PVEAuditor",
        _debug_emit=events.append,
    )
    assert record["added_user"] == "new-user@pve"
    assert record["add_user_privileges_granted"] is expected
    assert calls.count(("PUT", "/access/acl")) == 1
    if error:
        assert record["add_user_privileges_error"] == error
    elif expected is not True:
        assert record["add_user_privileges_error"]
    if expected is None:
        assert "proxmox ACL grant outcome unverified reason=" + record["add_user_privileges_error"] in events


def test_uncertain_grant_output_palette_no_ansi_and_full_json(capsys):
    from redposture_core.console import _COLORS, Console

    error = "response lost " + "x" * 400 + "-full-tail"
    record = {
        "host": "qa.invalid",
        "port": 8006,
        "add_user": "new@pve",
        "added_user": "new@pve",
        "added_password": "full:password",
        "grant_role": "PVEAuditor",
        "add_user_privileges_granted": None,
        "add_user_privileges_error": error,
    }
    line = actions._format_add_user_detail_records(record, "txt")[0]
    assert "ACL grant outcome unverified" in line and "privileges were not granted" not in line
    actions._render_colored_proxmox_line(Console(no_color=False), line)
    colored = capsys.readouterr().out
    assert "\x1b[" + _COLORS["orange"] + "mACL grant outcome unverified" in colored
    assert "\x1b[" + _COLORS["true_red"] + "mUser new@pve" in colored
    actions._render_colored_proxmox_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out and "\x1b" not in line
    encoded = actions._format_add_user_detail_records(record, "json")[0]
    assert "\x1b" not in encoded
    result = json.loads(encoded)
    assert result["privileges_granted"] is None and result["privileges_error"] == error
