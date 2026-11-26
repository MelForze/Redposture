"""Scoped native reads and ownership are independent of catalogue access."""

from __future__ import annotations

import json
from typing import Any

import pytest

from redposture_core.modules.elastic import actions


@pytest.mark.parametrize("vendor", ["elasticsearch", "opensearch"])
def test_denied_global_search_with_unread_catalogue_is_not_global_document_denial(
    monkeypatch: Any, vendor: str
) -> None:
    calls = []

    def request(_host: str, _port: int, path: str, *_a: Any, **_k: Any) -> Any:
        calls.append(path)
        return 403, b'{"error":"no global listing privileges"}', {}, None

    monkeypatch.setattr(actions, "_elastic_request", request)
    monkeypatch.setattr(actions, "_fetch_security_users", lambda *_a, **_k: (None, "Access Denied"))
    result = actions._probe_credential_resource_access(
        "qa.invalid", 9200, 1, scheme="http", insecure=False, ca_file=None, auth_headers={}, vendor=vendor
    )
    assert result["credential_indices_access"] == "denied"
    assert result["credential_documents_access"] == "unknown"
    assert result["credential_documents_scope"]["catalogue_known"] is False
    assert result["credential_documents_scope"]["kind"] == "global_search"
    diagnostics = result["credential_resource_diagnostics"]["documents"]
    assert any("scoped" in str(row.get("error")) for row in diagnostics)
    assert not any(path.startswith("/qa-os-seed/") for path in calls), "reader must not guess QA index names"


def test_bounded_index_sample_cannot_deny_an_unprobed_visible_index(monkeypatch: Any) -> None:
    def request(_host: str, _port: int, path: str, *_a: Any, **_k: Any) -> Any:
        if path.startswith("/_resolve"):
            return 200, json.dumps({"indices": [{"name": f"index{i}"} for i in range(9)]}).encode(), {}, None
        return 403, b"{}", {}, None

    monkeypatch.setattr(actions, "_elastic_request", request)
    monkeypatch.setattr(actions, "_fetch_security_users", lambda *_a, **_k: (None, "Access Denied"))
    result = actions._probe_credential_resource_access(
        "qa.invalid", 9200, 1, scheme="http", insecure=False, ca_file=None, auth_headers={}, vendor="elasticsearch"
    )
    assert result["credential_documents_access"] == "unknown"
    assert result["credential_documents_scope"]["exhaustive_visible"] is False
    assert len(result["credential_documents_scope"]["indices"]) == 8


def test_predictable_own_index_is_not_deleted_after_ambiguous_creation_without_ownership(monkeypatch: Any) -> None:
    calls = []

    def request(_host: str, _port: int, path: str, *_a: Any, method: str = "GET", **_k: Any) -> Any:
        calls.append((method, path))
        if path.startswith("/redposture-access-probe-"):
            return 403, b"{}", {}, None
        if path == "/_plugins/_security/authinfo":
            return 200, b'{"user_name":"reader","roles":["own_index"]}', {}, None
        if path == "/reader" and method == "HEAD":
            return 404, b"", {}, None
        if path == "/reader" and method == "PUT":
            return 0, b"", {}, "connection reset while another actor created index"
        if path == "/reader/_mapping":
            return 200, b'{"reader":{"mappings":{}}}', {}, None
        if path == "/reader" and method == "DELETE":
            return 200, b'{"acknowledged":true}', {}, None
        raise AssertionError((method, path))

    monkeypatch.setattr(actions, "_elastic_request", request)
    result = actions._probe_credential_write_delete_access(
        "qa.invalid",
        9200,
        1,
        scheme="http",
        insecure=False,
        ca_file=None,
        auth_headers={"Authorization": "Basic fixture"},
    )
    assert ("DELETE", "/reader") not in calls, "foreign predictable index must survive"
    assert result["credential_probe_cleanup"] == "failed"
    assert "ownership" in str(result["credential_probe_cleanup_error"])


@pytest.mark.parametrize("status", [400, 409])
def test_random_probe_explicit_existing_index_is_never_cleaned_up(monkeypatch: Any, status: int) -> None:
    calls = []

    def request(_host: str, _port: int, path: str, *_a: Any, method: str = "GET", **_k: Any) -> Any:
        calls.append((method, path))
        if method == "PUT":
            return (
                status,
                json.dumps(
                    {
                        "error": {
                            "type": "resource_already_exists_exception",
                            "reason": "index belongs to another caller",
                        }
                    }
                ).encode(),
                {},
                None,
            )
        return 200, b'{"acknowledged":true}', {}, None

    monkeypatch.setattr(actions, "_elastic_request", request)
    result = actions._probe_credential_write_delete_access(
        "qa.invalid", 9200, 1, scheme="http", insecure=False, ca_file=None, auth_headers={}
    )
    assert len(calls) == 1 and calls[0][0] == "PUT"
    assert result["credential_probe_cleanup"] == "not_needed"


def test_preexisting_own_index_document_is_never_deleted_as_a_preflight(monkeypatch: Any) -> None:
    calls = []

    def request(_host: str, _port: int, path: str, *_a: Any, method: str = "GET", **_k: Any) -> Any:
        calls.append((method, path))
        if path.startswith("/redposture-access-probe-"):
            return 403, b"{}", {}, None
        if path == "/_plugins/_security/authinfo":
            return 200, b'{"user_name":"reader","roles":["own_index"]}', {}, None
        if method == "HEAD":
            return 200, b"", {}, None
        if method == "DELETE" and "/_doc/" in path:
            return 200, b'{"result":"deleted"}', {}, None
        raise AssertionError((method, path))

    monkeypatch.setattr(actions, "_elastic_request", request)
    actions._probe_credential_write_delete_access(
        "qa.invalid",
        9200,
        1,
        scheme="http",
        insecure=False,
        ca_file=None,
        auth_headers={"Authorization": "Basic fixture"},
    )
    assert not any(method in {"PUT", "DELETE"} and path.startswith("/reader/") for method, path in calls)


@pytest.mark.parametrize(
    "fault", ["foreign-owner", "invalid-version", "version-conflict", "read403", "read503", "readtimeout", "complete"]
)
def test_existing_document_cleanup_requires_ownership_and_conditional_delete(monkeypatch: Any, fault: str) -> None:
    calls = []
    document = {}

    def request(_host: str, _port: int, path: str, *_a: Any, method: str = "GET", **kwargs: Any) -> Any:
        calls.append((method, path))
        if path.startswith("/redposture-access-probe-"):
            return 403, b"{}", {}, None
        if path == "/_plugins/_security/authinfo":
            return 200, b'{"user_name":"reader","roles":["own_index"]}', {}, None
        if method == "HEAD":
            return (404 if "/_doc/" in path else 200), b"", {}, None
        if method == "PUT":
            assert path.endswith("?op_type=create")
            document.update(json.loads(kwargs["data"]))
            return 201, b'{"result":"created"}', {}, None
        if method == "GET" and "/_doc/" in path:
            if fault == "readtimeout":
                return 0, b"", {}, "long cleanup read timeout " + "x" * 600
            if fault in {"read403", "read503"}:
                return int(fault[4:]), b"{}", {}, None
            source = {**document, "redposture_probe_owner": "other"} if fault == "foreign-owner" else document
            return (
                200,
                json.dumps(
                    {"_source": source, "_seq_no": True if fault == "invalid-version" else 3, "_primary_term": 2}
                ).encode(),
                {},
                None,
            )
        if method == "DELETE":
            assert "?if_seq_no=3&if_primary_term=2" in path
            return (
                (409, b'{"error":{"type":"version_conflict_engine_exception"}}', {}, None)
                if fault == "version-conflict"
                else (200, b'{"result":"deleted"}', {}, None)
            )
        raise AssertionError((method, path))

    monkeypatch.setattr(actions, "_elastic_request", request)
    result = actions._probe_credential_write_delete_access(
        "qa.invalid",
        9200,
        1,
        scheme="http",
        insecure=False,
        ca_file=None,
        auth_headers={"Authorization": "Basic fixture"},
    )
    assert result["credential_write_access"] == "allowed"
    assert result["credential_delete_access"] == ("allowed" if fault == "complete" else "unknown")
    assert result["credential_probe_cleanup"] == ("complete" if fault == "complete" else "failed")
    assert not any(method == "DELETE" and path == "/reader" for method, path in calls)
    deletes = [path for method, path in calls if method == "DELETE"]
    assert len(deletes) == int(fault in {"complete", "version-conflict"})
    if fault == "readtimeout":
        assert "x" * 600 in result["credential_probe_cleanup_error"]


def test_full_scope_diagnostics_are_debug_only_and_attempt_local(capsys: pytest.CaptureFixture[str]) -> None:
    from redposture_core.cli_args import parse_args
    from redposture_core.console import _COLORS, Console
    from redposture_core.modules.elastic.stage import build_elastic_spec

    reason = "scope diagnostic " + "x" * 700 + "\x1b[31m"
    record = {
        "host": "127.0.0.1",
        "port": 9200,
        "status": "valid_credentials",
        "credential_documents_scope": {"kind": "global_search", "catalogue_known": False},
        "credential_resource_diagnostics": {"documents": [{"error": reason}]},
        "credential_probe_cleanup_error": reason,
    }
    assert actions._format_detail_records(record, "txt") == []
    lines = actions._format_detail_records(record, "txt", debug=True)
    assert len(lines) == 3 and all("[debug]" in line for line in lines)
    assert "x" * 700 in "\n".join(lines) and "\x1b" not in "\n".join(lines)
    assert actions._render_colored_elastic_line(Console(no_color=False), lines[0])
    assert "\x1b[" + _COLORS["orange"] + "m [debug]" in capsys.readouterr().out
    for line in lines:
        assert actions._render_colored_elastic_line(Console(no_color=True), line)
    assert "\x1b" not in capsys.readouterr().out
    spec = build_elastic_spec(parse_args(["elastic", "-t", "127.0.0.1:9200"]))
    assert {"credential_documents_scope", "credential_resource_diagnostics", "credential_probe_cleanup_error"} <= set(
        spec.credential_attempt_detail_fields
    )


def test_opensearch_basic_only_realm_does_not_reject_an_unverified_apikey(monkeypatch: Any) -> None:
    monkeypatch.setattr(
        actions,
        "_elastic_request",
        lambda *_a, **_k: (401, b"Unauthorized", {"WWW-Authenticate": 'Basic realm="OpenSearch Security"'}, None),
    )
    result = actions._probe_authenticate(
        "qa.invalid",
        9200,
        1,
        scheme="https",
        insecure=True,
        ca_file=None,
        auth_headers={"Authorization": "ApiKey unverified"},
        vendor="opensearch",
    )
    assert result.valid is None and actions._auth_probe_status(result) == "unverified"


def test_elastic_structured_history_keeps_exact_input_passwords() -> None:
    from redposture_core.cli_args import parse_args
    from redposture_core.modules.elastic.stage import build_elastic_spec

    spec = build_elastic_spec(parse_args(["elastic", "-t", "127.0.0.1:9200", "--defcreds"]))
    assert "provided_password" not in spec.structured_output_redact_fields
    record = {
        "host": "qa.invalid",
        "port": 9200,
        "status": "valid_credentials",
        "attempted_credentials": [{"username": "reader", "password": password} for password in ["first", "second"]],
    }
    assert [r["password"] for r in json.loads(actions._format_record(record, "json"))["attempted_credentials"]] == [
        "first",
        "second",
    ]
