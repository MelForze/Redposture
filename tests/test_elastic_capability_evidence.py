"""Permission and response evidence for individual Elastic API scopes."""

import json

import pytest

from redposture_core.modules.elastic import actions


@pytest.mark.parametrize(
    "permissions,expected",
    [
        ({"read": False, "view_index_metadata": True, "write": False, "create_index": True}, (False, False)),
        ({"view_index_metadata": True, "create_index": True}, (None, None)),
        ({"read": True, "view_index_metadata": False, "write": True, "create_index": False}, (True, True)),
        ({"read": False, "write": False}, (False, False)),
        ({"read": "false", "view_index_metadata": True, "write": 1, "create_index": True}, (None, None)),
        ({}, (None, None)),
    ],
)
def test_metadata_or_index_creation_never_substitutes_document_privileges(monkeypatch, permissions, expected):
    body = {"cluster": {"manage": False, "manage_security": True}, "index": {"*": permissions}}
    monkeypatch.setattr(actions, "_elastic_request", lambda *a, **k: (200, json.dumps(body).encode(), {}, None))
    read, write, manage, security, error = actions._check_privileges(
        "qa.invalid", 9200, 1, scheme="http", insecure=False, ca_file=None, auth_headers={}
    )
    assert (read, write) == expected
    assert manage is False and security is True and error is None


@pytest.mark.parametrize(
    "cat,body,expected",
    [
        (True, [], []),
        (True, [{"index": "qa-index"}], ["qa-index"]),
        (True, [{"index": "qa-index"}, {"unexpected": "payload"}], None),
        (True, [{"unexpected": "payload"}], None),
        (True, [True], None),
        (False, {"indices": []}, []),
        (False, {"indices": [{"name": "qa-index"}]}, ["qa-index"]),
        (False, {"indices": [{"name": "qa-index"}, {"name": False}]}, None),
        (False, {"indices": [{}]}, None),
    ],
)
def test_visible_indices_need_complete_catalogue_shape(cat, body, expected):
    assert actions._parse_visible_indices(json.dumps(body).encode(), cat=cat) == expected


@pytest.mark.parametrize("body", [{}, {"ok": True}, {"error": "upstream unavailable"}, {"status": "healthy"}])
def test_arbitrary_json_does_not_prove_search_or_cluster_access(monkeypatch, body):
    def request(_host, _port, path, *args, **kwargs):
        if path.startswith("/_nodes"):
            return 200, b'{"nodes":{}}', {}, None
        if path.startswith(("/_resolve", "/_cat")):
            return 200, b'{"indices":[]}' if path.startswith("/_resolve") else b"[]", {}, None
        return 200, json.dumps(body).encode(), {}, None

    monkeypatch.setattr(actions, "_elastic_request", request)
    monkeypatch.setattr(actions, "_fetch_security_users", lambda *a, **k: (None, "Access Denied"))
    result = actions._probe_credential_resource_access(
        "qa.invalid", 9200, 1, scheme="http", insecure=False, ca_file=None, auth_headers={}, vendor="elasticsearch"
    )
    assert result["credential_indices_access"] == "allowed"
    assert result["credential_indices_count"] == 0
    assert result["credential_documents_access"] == "unknown"
    assert result["credential_cluster_access"] == "unknown"
    assert result["credential_nodes_access"] == "allowed"
    assert result["credential_nodes_count"] == 0
    assert result["credential_users_access"] == "denied"


@pytest.mark.parametrize("other_status,expected", [(403, "denied"), (429, "unknown"), (503, "unknown")])
def test_one_denied_api_does_not_hide_an_unavailable_alternative(monkeypatch, other_status, expected):
    def request(_host, _port, path, *args, **kwargs):
        if path.startswith("/_resolve"):
            return 403, b'{"error":"denied"}', {}, None
        if path.startswith("/_cat"):
            return other_status, b"{}", {}, None
        return 503, b"{}", {}, None

    monkeypatch.setattr(actions, "_elastic_request", request)
    monkeypatch.setattr(actions, "_fetch_security_users", lambda *a, **k: (None, "unavailable"))
    result = actions._probe_credential_resource_access(
        "qa.invalid", 9200, 1, scheme="http", insecure=False, ca_file=None, auth_headers={}, vendor="elasticsearch"
    )
    assert result["credential_indices_access"] == expected


@pytest.mark.parametrize("other_status,expected", [(403, "denied"), (429, "unknown"), (503, "unknown")])
def test_one_denied_index_does_not_hide_an_unavailable_index(monkeypatch, other_status, expected):
    def request(_host, _port, path, *args, **kwargs):
        if path.startswith("/_resolve"):
            return 200, b'{"indices":[{"name":"a"},{"name":"b"}]}', {}, None
        if path.startswith("/a/_search"):
            return 403, b'{"error":"denied"}', {}, None
        if path.startswith("/b/_search"):
            return other_status, b"{}", {}, None
        return 503, b"{}", {}, None

    monkeypatch.setattr(actions, "_elastic_request", request)
    monkeypatch.setattr(actions, "_fetch_security_users", lambda *a, **k: (None, "unavailable"))
    result = actions._probe_credential_resource_access(
        "qa.invalid", 9200, 1, scheme="http", insecure=False, ca_file=None, auth_headers={}, vendor="elasticsearch"
    )
    assert result["credential_documents_access"] == expected


@pytest.mark.parametrize("other", [{}, {"read": False, "write": False}, {"read": True, "write": True}, []])
def test_privilege_summary_preserves_an_unread_scope(monkeypatch, other):
    body = {"index": {"one": {"read": False, "write": False}, "two": other}}
    monkeypatch.setattr(actions, "_elastic_request", lambda *a, **k: (200, json.dumps(body).encode(), {}, None))
    actual = actions._check_privileges(
        "qa.invalid", 9200, 1, scheme="http", insecure=False, ca_file=None, auth_headers={}
    )
    expected = True if isinstance(other, dict) and other.get("read") is True else False if other else None
    assert actual[:2] == (expected, expected)
    assert actual[2:4] == (None, None)


@pytest.mark.parametrize("status", ["green", "yellow", "red"])
def test_complete_api_shapes_preserve_empty_success_and_cluster_access(monkeypatch, status):
    def request(_host, _port, path, *args, **kwargs):
        body = (
            {"indices": []}
            if path.startswith("/_resolve")
            else {"nodes": {}}
            if path.startswith("/_nodes")
            else {"cluster_name": "qa-cluster", "status": status}
            if path == "/_cluster/health"
            else {"hits": {"hits": []}}
        )
        return 200, json.dumps(body).encode(), {}, None

    monkeypatch.setattr(actions, "_elastic_request", request)
    monkeypatch.setattr(actions, "_fetch_security_users", lambda *a, **k: ([], None))
    result = actions._probe_credential_resource_access(
        "qa.invalid", 9200, 1, scheme="http", insecure=False, ca_file=None, auth_headers={}, vendor="elasticsearch"
    )
    for scope in ("indices", "documents", "cluster", "nodes", "users"):
        assert result[f"credential_{scope}_access"] == "allowed"
    assert (
        result["credential_indices_count"] == result["credential_nodes_count"] == result["credential_users_count"] == 0
    )
    assert "credential_resource_diagnostics" not in result


def test_unknown_access_retains_complete_cause_in_saved_json(monkeypatch):
    error = "fixture connection interrupted " + "x" * 500
    monkeypatch.setattr(actions, "_elastic_request", lambda *a, **k: (0, b"", {}, error))
    monkeypatch.setattr(actions, "_fetch_security_users", lambda *a, **k: (None, error))
    result = actions._probe_credential_resource_access(
        "qa.invalid", 9200, 1, scheme="http", insecure=False, ca_file=None, auth_headers={}, vendor="elasticsearch"
    )
    structured = json.loads(actions._format_record({**result, "host": "qa.invalid", "port": 9200}, "json"))
    assert set(structured["credential_resource_diagnostics"]) == {"indices", "documents", "cluster", "nodes", "users"}
    for scope in ("indices", "documents", "cluster", "nodes", "users"):
        assert structured[f"credential_{scope}_access"] == "unknown"
        assert all(row["error"] == error for row in structured["credential_resource_diagnostics"][scope])
    assert "\x1b" not in actions._format_record(structured, "json")


@pytest.mark.parametrize("field,vendor", [("enabled", "elasticsearch"), ("disabled", "opensearch")])
@pytest.mark.parametrize("value", [True, False, None, 0, 1, "false", "true"])
def test_user_enabled_state_requires_boolean_evidence(monkeypatch, field, vendor, value):
    metadata = {"roles": [], "backend_roles": [], field: value}
    monkeypatch.setattr(
        actions, "_elastic_request", lambda *a, **k: (200, json.dumps({"fixture": metadata}).encode(), {}, None)
    )
    users, error = actions._fetch_security_users(
        "qa.invalid", 9200, 1, scheme="http", insecure=False, ca_file=None, auth_headers={}, vendor=vendor
    )
    assert error is None and users is not None and len(users) == 1
    expected = (not value if field == "disabled" else value) if type(value) is bool else None
    assert users[0]["enabled"] is expected


@pytest.mark.parametrize("body", [{"ok": True}, {"error": {}}, {"qa": {"roles": "admin"}}, {"qa": {"roles": [True]}}])
def test_unrelated_or_malformed_users_response_is_not_an_empty_catalogue(monkeypatch, body):
    monkeypatch.setattr(actions, "_elastic_request", lambda *a, **k: (200, json.dumps(body).encode(), {}, None))
    users, error = actions._fetch_security_users(
        "qa.invalid", 9200, 1, scheme="http", insecure=False, ca_file=None, auth_headers={}, vendor="elasticsearch"
    )
    assert users is None
    assert error is not None and "invalid users" in error


def test_partial_users_preserve_valid_entries_without_exact_total(monkeypatch):
    body = {"qa": {"roles": ["reader"], "enabled": True}, "broken": False}
    monkeypatch.setattr(actions, "_elastic_request", lambda *a, **k: (200, json.dumps(body).encode(), {}, None))
    users, error = actions._fetch_security_users(
        "qa.invalid", 9200, 1, scheme="http", insecure=False, ca_file=None, auth_headers={}, vendor="elasticsearch"
    )
    assert users is not None and [entry["username"] for entry in users] == ["qa"]
    assert error is not None and "invalid users" in error
    result = actions._probe_credential_resource_access(
        "qa.invalid", 9200, 1, scheme="http", insecure=False, ca_file=None, auth_headers={}, vendor="elasticsearch"
    )
    assert result["credential_users_access"] == "allowed"
    assert result["credential_users_count"] is None
    assert result["credential_users_partial"] is True
    assert "users" in result["credential_resource_diagnostics"]
    assert result["credential_resource_diagnostics"]["users"][0]["error"] == error
    record = {
        "host": "qa.invalid",
        "port": 9200,
        "status": "valid_credentials",
        "show_users": True,
        "users": users,
        "users_error": error,
    }
    text = "\n".join(actions._format_detail_records(record, "txt"))
    assert "1+ Users" in text and "user=qa" in text
    assert error in text
    assert "\x1b" not in text + actions._format_record(record, "json")


def test_unread_users_are_unknown_and_complete_empty_catalogue_is_zero():
    for users, error, expected in [(None, "Access Denied", "unknown"), (None, "timeout", "unknown"), ([], None, "0")]:
        text = "\n".join(
            actions._format_detail_records(
                {
                    "host": "qa.invalid",
                    "port": 9200,
                    "status": "valid_credentials",
                    "show_users": True,
                    "users": users,
                    "users_error": error,
                },
                "txt",
            )
        )
        assert f"[*] {expected} Users" in text


@pytest.mark.parametrize("value,color", [("unknown", "orange"), ("0", "bright_green"), ("1+", "true_red")])
def test_user_count_heading_palette_and_plain_output(capsys, value, color):
    from redposture_core.console import _COLORS, Console

    line = f"ELASTIC\t127.0.0.1\t9200\t[*] {value} Users"
    assert actions._render_colored_elastic_line(Console(no_color=False), line)
    assert "\x1b[" + _COLORS[color] + "m" + value in capsys.readouterr().out
    assert actions._render_colored_elastic_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
