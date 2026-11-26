"""An unreadable PVE catalogue is not an empty, fully enumerated catalogue."""

import json

import pytest

from redposture_core.modules.proxmox import actions
from tests.proxmox_configuration_helpers import EmptyGlobalConfigurationPool


@pytest.fixture(autouse=True)
def explicit_empty_global_config_sources(monkeypatch):
    # These catalogue tests mock only legacy requests. New config-reader
    # routes are explicit empty fixtures, never a live qa.invalid request.
    monkeypatch.setattr(actions, "HttpSessionPool", EmptyGlobalConfigurationPool)


@pytest.mark.parametrize("field,path,key", [("nodes", "/nodes", "node"), ("users", "/access/users", "userid")])
@pytest.mark.parametrize(
    "case", ["empty", "one", "null", "object", "malformed-json", "bad-row", "mixed", "denied", "unavailable", "timeout"]
)
def test_catalogue_count_requires_complete_typed_data(monkeypatch, field, path, key, case, capsys):
    events = []
    bodies = {
        "empty": {"data": []},
        "one": {"data": [{key: "qa-entry"}]},
        "null": {"data": None},
        "object": {"data": {}},
        "bad-row": {"data": ["not-an-object"]},
        "mixed": {"data": [{key: "qa-entry"}, {"unrelated": "entry"}]},
    }
    error = "catalogue timeout " + "x" * 400 + "-full-tail"

    def request(_host, _port, route, *_args, **_kwargs):
        if route == path:
            if case in {"denied", "unavailable", "timeout"}:
                return (
                    {"denied": 403, "unavailable": 503, "timeout": 0}[case],
                    b"{}",
                    {},
                    error if case == "timeout" else None,
                )
            return 200, b"{" if case == "malformed-json" else json.dumps(bodies[case]).encode(), {}, None
        return 200, b'{"data":{}}', {"Server": "pve-api-daemon"}, None

    monkeypatch.setattr(actions, "_proxmox_request", request)
    record = actions._audit_proxmox_host(
        "qa.invalid",
        8006,
        1,
        0,
        "qa@pve!test=fixture",
        True,
        True,
        None,
        show_nodes=field == "nodes",
        show_users=field == "users",
        _debug_emit=events.append,
    )
    formatter = actions._format_nodes_detail_records if field == "nodes" else actions._format_users_detail_records
    lines = formatter(record, "txt")
    from redposture_core.console import _COLORS, Console

    if case in {"empty", "one"}:
        assert record[field] == ([] if case == "empty" else ["qa-entry"])
        assert record[field + "_error"] is None
        assert f"(Count:{0 if case == 'empty' else 1})" in lines[0]
    else:
        assert record[field + "_error"]
        assert "(Count:unknown)" in lines[0]
        assert not any("<no " + field + ">" in line for line in lines)
        if case == "mixed":
            assert record[field] == ["qa-entry"], "completed entries must not disappear"
        if case == "timeout":
            assert record[field + "_error"] == error
            assert any(line.endswith(error) for line in events)
        actions._render_colored_proxmox_line(Console(no_color=False), lines[0])
        assert "\x1b[" + _COLORS["orange"] + "mCount:unknown" in capsys.readouterr().out
    for line in lines:
        assert "\x1b" not in line
        actions._render_colored_proxmox_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    detail = json.loads(formatter(record, "json")[0])
    assert detail["error"] == record[field + "_error"]
    if case not in {"empty", "one", "mixed"}:
        assert detail[field] is None


@pytest.mark.parametrize("field", ["nodes", "users"])
def test_absent_catalogue_is_unavailable_not_a_complete_empty_list(field, capsys):
    from redposture_core.console import _COLORS, Console

    record = {"host": "qa.invalid", "port": 8006, "show_" + field: True, field: None}
    formatter = actions._format_nodes_detail_records if field == "nodes" else actions._format_users_detail_records
    lines = formatter(record, "txt")
    assert "(Count:unknown)" in lines[0] and "<" + field + " unavailable>" in lines[1]
    actions._render_colored_proxmox_line(Console(no_color=False), lines[1])
    colored = capsys.readouterr().out
    assert "\x1b[" + _COLORS["orange"] + "m" in colored and field + " unavailable" in colored
    for line in lines:
        actions._render_colored_proxmox_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    assert json.loads(formatter(record, "json")[0])[field] is None


@pytest.mark.parametrize(
    "path,source", [("/nodes", "proxmox.node_catalog"), ("/access/users", "proxmox.auth_metadata")]
)
def test_invalid_catalogue_is_not_a_completed_discovery_source(monkeypatch, path, source):
    def request(_host, _port, route, *_args, **_kwargs):
        return 200, b'{"data":{}}', {"Server": "pve-api-daemon"}, None

    monkeypatch.setattr(actions, "_proxmox_request", request)
    record = actions._audit_proxmox_host(
        "qa.invalid",
        8006,
        1,
        0,
        "qa@pve!test=fixture",
        True,
        True,
        None,
        discover_creds=True,
        show_users=path == "/access/users",
        show_nodes=path == "/nodes",
    )
    rows = {item["id"]: item for item in record["discover_sources"]}
    assert rows[source]["requested"] > 0
    assert rows[source]["complete"] is False
    assert record["partial"] is True
