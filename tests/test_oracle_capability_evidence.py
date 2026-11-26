"""SQL read proof is distinct from nonempty results and fallback metadata."""

import json

import pytest

from redposture_core.clients.oracle import OracleAuditClient, OracleClientError
from redposture_core.modules.oracle import actions
from redposture_core.scheduler import NestedSchedulerCancelled

OPTIONS = dict(
    host="qa.invalid",
    port=1521,
    protocol="tcp",
    insecure=False,
    show_pdbs=False,
    show_users=False,
    show_roles=False,
    show_privs=False,
    show_schemas=False,
    show_tables=False,
    schema=None,
    table=None,
    dump_rows=False,
    dump_limit=None,
    query=None,
    privesc_check=False,
    privesc_chain=False,
    exec_cmd=None,
    exec_method="auto",
    reverse_shell=None,
    reverse_shell_type="nc",
    os_read=None,
    os_write=None,
    download=None,
    delete=None,
    wallet_search=False,
    hashes=False,
    sensitive_scan=False,
    dblink_check=False,
)
FIELDS = ("can_list_users", "can_list_tables", "can_privesc_check", "can_read_hashes", "can_list_dblinks")


def client(monkeypatch, responder=None, context_error=None):
    peer = OracleAuditClient(object())
    calls = []

    def context():
        if context_error:
            raise OracleClientError(context_error)
        return {"session_user": "QA"}

    def query(sql, *_args, **_kwargs):
        calls.append(sql)
        return responder(sql) if responder else []

    monkeypatch.setattr(peer, "current_context", context)
    monkeypatch.setattr(peer, "server_banner", lambda: {})
    monkeypatch.setattr(peer, "query", query)
    return peer, calls


def collect(peer, **changes):
    return actions._collect_oracle_data(peer, **{**OPTIONS, **changes})


def test_unrequested_catalogues_are_not_denied_and_do_not_make_queries(monkeypatch):
    peer, calls = client(monkeypatch)
    data = collect(peer)
    assert data["capabilities"]["can_query"] is True
    assert all(data["capabilities"][field] is None for field in FIELDS)
    assert all(data["capability_evidence"][field]["state"] == "not_requested" for field in FIELDS)
    assert calls == []


def test_failed_context_is_not_a_successful_sql_probe(monkeypatch):
    reason = "connection timed out " + "x" * 400 + "-tail"
    peer, _ = client(monkeypatch, context_error=reason)
    data = collect(peer)
    assert data["capabilities"]["can_query"] is None
    assert reason in data["capability_evidence"]["can_query"]["error"]


@pytest.mark.parametrize(
    "flag,field",
    [
        ("show_users", "can_list_users"),
        ("show_tables", "can_list_tables"),
        ("hashes", "can_read_hashes"),
        ("dblink_check", "can_list_dblinks"),
    ],
)
def test_completed_empty_catalogue_proves_access(monkeypatch, flag, field):
    peer, _ = client(monkeypatch)
    data = collect(peer, **{flag: True})
    assert data["capabilities"][field] is True
    assert data["capability_evidence"][field]["state"] == "allowed"
    assert all(data["capabilities"][other] is None for other in FIELDS if other != field)


@pytest.mark.parametrize(
    "flag,field",
    [
        ("show_users", "can_list_users"),
        ("show_tables", "can_list_tables"),
        ("hashes", "can_read_hashes"),
        ("dblink_check", "can_list_dblinks"),
    ],
)
@pytest.mark.parametrize(
    "error,expected", [("ORA-01031: insufficient privileges", False), ("connection reset - full tail", None)]
)
def test_catalogue_denial_and_transport_remain_independent(monkeypatch, flag, field, error, expected):
    def fail(_sql):
        raise OracleClientError(error)

    peer, _ = client(monkeypatch, fail)
    data = collect(peer, **{flag: True})
    assert data["capabilities"][field] is expected
    assert error in data["capability_evidence"][field]["error"]
    assert all(data["capabilities"][other] is None for other in FIELDS if other != field)
    assert data["capabilities"]["can_query"] is True


def test_session_user_fallback_does_not_prove_user_catalogue_access(monkeypatch):
    def respond(sql):
        if "from dual" in sql:
            return [{"username": "QA"}]
        raise OracleClientError("ORA-01031: insufficient privileges")

    peer, calls = client(monkeypatch, respond)
    data = collect(peer, show_users=True)
    assert data["users"] == [{"username": "QA"}]
    assert data["capabilities"]["can_list_users"] is False
    assert len(calls) == 3 and data["capability_evidence"]["can_list_users"]["scope"]
    assert data["capability_evidence"]["can_list_users"]["result_scope"] == "SESSION_USER_ONLY"
    assert "SESSION_USER_ONLY" not in data["capability_evidence"]["can_list_users"]["scope"]


def test_password_versions_are_metadata_not_readable_hashes(monkeypatch):
    def respond(sql):
        if "sys.user$" in sql:
            raise OracleClientError("ORA-01031: insufficient privileges")
        return [{"username": "QA", "password_versions": "12C"}]

    peer, _ = client(monkeypatch, respond)
    data = collect(peer, hashes=True)
    assert data["capabilities"]["can_read_hashes"] is False
    assert data["hashes"] == []
    assert data["password_hash_metadata"] == [{"username": "QA", "password_versions": "12C"}]
    assert data["capability_evidence"]["can_read_hashes"]["scope"] == "SYS.USER$.SPARE4"
    assert data["capability_evidence"]["can_read_hashes"]["result_scope"] == "DBA_USERS.PASSWORD_VERSIONS"


def test_privesc_checks_with_no_positive_findings_are_completed_checks(monkeypatch):
    peer, _ = client(monkeypatch, lambda _sql: [{"result": 0}])
    data = collect(peer, privesc_check=True)
    assert all(row["result"] is False for row in data["privesc_findings"])
    assert data["capabilities"]["can_privesc_check"] is True


def test_failed_privesc_check_rows_do_not_become_successful_checks(monkeypatch):
    def fail(_sql):
        raise OracleClientError("connection timed out - retained full reason")

    peer, _ = client(monkeypatch, fail)
    data = collect(peer, privesc_check=True)
    assert data["capabilities"]["can_privesc_check"] is None
    assert all(row["result"] is None for row in data["privesc_findings"])
    assert "retained full reason" in data["capability_evidence"]["can_privesc_check"]["error"]


def test_reusing_client_does_not_reuse_previous_requested_capabilities(monkeypatch):
    peer, _ = client(monkeypatch)
    first = collect(peer, show_users=True)
    second = collect(peer)
    assert first["capabilities"]["can_list_users"] is True
    assert second["capabilities"]["can_list_users"] is None
    assert second["capability_evidence"]["can_list_users"]["state"] == "not_requested"
    encoded = actions._format_record(
        {"host": "qa.invalid", "port": 1521, "status": "valid_credentials", **second}, "json"
    )
    assert "\x1b" not in encoded
    assert json.loads(encoded)["capabilities"]["can_list_users"] is None


def test_neighboring_completed_read_survives_hash_denial(monkeypatch):
    def respond(sql):
        if "sys.user$" in sql:
            raise OracleClientError("ORA-01031: insufficient privileges")
        return []

    peer, _ = client(monkeypatch, respond)
    data = collect(peer, show_users=True, hashes=True)
    assert data["capabilities"]["can_list_users"] is True
    assert data["capabilities"]["can_read_hashes"] is False
    assert data["capabilities"]["can_query"] is True


@pytest.mark.parametrize("fault,expected", [("ORA-01031: insufficient privileges", False), ("network reset", None)])
def test_privesc_suite_denial_is_distinct_from_transport(monkeypatch, fault, expected):
    def fail(_sql):
        raise OracleClientError(fault)

    peer, _ = client(monkeypatch, fail)
    data = collect(peer, privesc_check=True)
    assert data["capabilities"]["can_privesc_check"] is expected
    assert fault in data["capability_evidence"]["can_privesc_check"]["error"]


@pytest.mark.parametrize("prefix", [False, True])
@pytest.mark.parametrize("error", [None, "ORA-01031: insufficient privileges", "network reset"])
def test_streamed_table_read_keeps_completed_proof_and_incompleteness(monkeypatch, prefix, error):
    peer, _ = client(monkeypatch)

    def tables(*_args, **_kwargs):
        if prefix:
            yield {"owner": "QA", "table_name": "T"}
        if error:
            raise OracleClientError(error)

    monkeypatch.setattr(peer, "iter_tables", tables)
    data = collect(peer, discover=True, show_tables=True)
    expected = True if prefix or error is None else False if "ORA-01031" in error else None
    assert data["capabilities"]["can_list_tables"] is expected
    assert data["capability_evidence"]["can_list_tables"]["complete"] is (error is None)
    if error:
        assert error in data["capability_evidence"]["can_list_tables"]["error"]
        assert data["discover_partial"] is True
    if prefix:
        assert len(data["tables"]) == 1


@pytest.mark.parametrize(
    "method",
    [
        "list_users",
        "password_hashes",
        "db_links",
        "check_privesc",
        "server_banner",
        "list_roles",
        "list_schemas",
        "list_privileges",
        "list_pdbs",
        "network_service_banners",
    ],
)
def test_readonly_sdk_fallback_stops_immediately_on_cancellation(monkeypatch, method):
    peer = OracleAuditClient(object())
    calls = []

    def query(sql, *_args, **_kwargs):
        calls.append(sql)
        raise NestedSchedulerCancelled("controlled stop")

    monkeypatch.setattr(peer, "query", query)
    with pytest.raises(NestedSchedulerCancelled):
        getattr(peer, method)()
    assert len(calls) == 1


def test_collector_does_not_convert_cancellation_to_denied_or_continue(monkeypatch):
    peer, calls = client(monkeypatch)

    def cancelled():
        raise NestedSchedulerCancelled("controlled stop")

    monkeypatch.setattr(peer, "list_users", cancelled)
    with pytest.raises(NestedSchedulerCancelled):
        collect(peer, show_users=True, hashes=True, dblink_check=True)
    assert calls == []


def test_bounded_catalogue_access_is_not_claimed_as_complete(monkeypatch):
    peer, _ = client(monkeypatch, lambda _sql: [{"username": f"QA{index}"} for index in range(500)])
    data = collect(peer, show_users=True)
    evidence = data["capability_evidence"]["can_list_users"]
    assert data["capabilities"]["can_list_users"] is True
    assert evidence["complete"] is False and evidence["error"] == "row_limit:500"
    assert len(data["users"]) == 500


def test_table_stream_cleanup_failure_retains_rows_and_marks_incomplete(monkeypatch):
    peer, _ = client(monkeypatch)

    class Rows:
        def __iter__(self):
            return iter([{"owner": "QA", "table_name": "T"}])

        def __next__(self):
            if hasattr(self, "done"):
                raise StopIteration
            self.done = True
            return {"owner": "QA", "table_name": "T"}

        def close(self):
            raise OracleClientError("controlled cursor close failure")

    monkeypatch.setattr(peer, "iter_tables", lambda *_a, **_k: Rows())
    data = collect(peer, discover=True, show_tables=True)
    assert data["capabilities"]["can_list_tables"] is True and len(data["tables"]) == 1
    assert data["capability_evidence"]["can_list_tables"]["complete"] is False
    assert "cursor close failure" in data["capability_evidence"]["can_list_tables"]["error"]
    assert data["discover_partial"] is True


def test_debug_and_json_keep_complete_capability_reason(monkeypatch):
    reason = "ORA-00942: " + "x" * 400 + "-full-tail"
    original = {
        "host": "qa.invalid",
        "port": 1521,
        "status": "valid_credentials",
        "is_oracle": True,
        "capabilities": {"can_read_hashes": None},
        "capability_evidence": {
            "can_read_hashes": {"state": "unknown", "scope": "SYS.USER$.SPARE4", "complete": False, "error": reason}
        },
    }
    monkeypatch.setattr(actions, "_audit_oracle_host", lambda *_a, **_k: original)
    opts = {
        **OPTIONS,
        "service": "FREEPDB1",
        "sid": None,
        "wallet": None,
        "ssl_server_dn": None,
        "credential_candidates": [],
        "as_sysdba": False,
        "run_deep_checks": True,
        "debug": True,
    }
    opts.pop("host")
    opts.pop("port")
    events = []
    record = actions._audit_oracle_host_stage("qa.invalid", 1521, 1, 0, **opts, debug_emit=events.append)
    assert any(reason in event and "can_read_hashes" in event for event in events)
    saved = actions._format_record(record, "json")
    assert "\x1b" not in saved
    assert reason == json.loads(saved)["capability_evidence"]["can_read_hashes"]["error"]
