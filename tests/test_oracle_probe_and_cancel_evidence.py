"""A credential probe isn't anonymous; cancellation keeps completed evidence."""

import json

import pytest

from redposture_core.data_discovery import prepare_discovery_request
from redposture_core.modules.oracle import actions
from redposture_core.modules.oracle.stage import run_oracle_stage
from redposture_core.scheduler import NestedSchedulerCancelled
from tests.test_oracle_authenticated_handoff import Client, run, setup
from tests.test_oracle_capability_evidence import client as sdk_client
from tests.test_oracle_capability_evidence import collect
from tests.test_stage_oracle import _args


@pytest.mark.parametrize("protocol", ["tcp", "tcps"])
def test_successful_explicit_probe_does_not_prove_anonymous_auth(monkeypatch, protocol):
    clients = []
    calls = []

    def open_client(*_args, **options):
        calls.append(options)
        peer = Client(username=options["username"], password=options["password"])
        clients.append(peer)
        return peer

    monkeypatch.setattr(actions, "_open_client", open_client)
    rows = actions._probe_listener_targets(
        "qa.invalid",
        1521,
        1,
        protocol_candidates=[protocol],
        target_candidates=[{"service": "FREEPDB1", "sid": None}],
        wallet=None,
        ssl_server_dn=None,
        insecure=False,
    )
    assert len(rows) == len(calls) == len(clients) == 1
    assert rows[0]["exists"] is True and rows[0]["status"] == "accepted"
    assert calls[0]["username"] == "REDPOSTURE_PROBE" and calls[0]["password"]
    assert rows[0]["auth_required"] is None
    assert "anonymous" in rows[0]["auth_required_reason"]
    assert clients[0].closed and clients[0].closes == 1


def test_cancelled_probe_is_not_a_failed_service_or_another_probe(monkeypatch):
    calls = []

    def stop(*_args, **options):
        calls.append(options)
        raise NestedSchedulerCancelled("controlled cancellation")

    monkeypatch.setattr(actions, "_open_client", stop)
    with pytest.raises(NestedSchedulerCancelled):
        actions._probe_listener_targets(
            "qa.invalid",
            1521,
            1,
            protocol_candidates=["tcp", "tcps"],
            target_candidates=[{"service": "FIRST", "sid": None}, {"service": "SECOND", "sid": None}],
            wallet=None,
            ssl_server_dn=None,
            insecure=False,
        )
    assert len(calls) == 1


def test_data_cancellation_preserves_verified_identity_and_previous_catalogue(monkeypatch, tmp_path):
    clients, _ = setup(monkeypatch)
    monkeypatch.setattr(Client, "list_users", lambda self: [{"username": "QA_CONFIRMED"}])

    def cancelled(self):
        raise NestedSchedulerCancelled("controlled data cancellation")

    monkeypatch.setattr(Client, "password_hashes", cancelled)
    monkeypatch.setattr(Client, "db_links", lambda self: pytest.fail("read after cancellation"))
    code, record = run(tmp_path, show_users=True, hashes=True, dblink_check=True)
    assert code == 1  # Requested data did not complete; identity remains valid.
    assert record["status"] == "valid_credentials" and record["is_oracle"] is True
    assert len(record["credential_attempts"]) == 1 and record["credential_attempts"][0]["ok"] is True
    assert record["users"] == [{"username": "QA_CONFIRMED"}]
    assert record["capabilities"]["can_list_users"] is True
    assert record["capabilities"]["can_read_hashes"] is None
    assert record["capability_evidence"]["can_read_hashes"]["state"] == "unknown"
    assert record["capability_evidence"]["can_list_dblinks"]["state"] == "unknown"
    assert record["capability_evidence"]["can_list_dblinks"]["attempted"] is False
    assert record["partial"] is True and record["cancelled"] is True
    assert "controlled data cancellation" in record["error"]
    assert all(peer.closed and peer.closes == 1 for peer in clients)


def test_retained_preflight_cancellation_does_not_reconnect_or_forget_login(monkeypatch, tmp_path):
    clients, requests = setup(monkeypatch, first_fault=NestedSchedulerCancelled("preflight cancelled"))
    monkeypatch.setattr(
        actions, "_collect_oracle_data", lambda *_a, **_k: pytest.fail("data after cancelled preflight")
    )
    code, record = run(tmp_path)
    assert code == 1 and record["status"] == "valid_credentials"
    assert record["credential_attempts"][0]["ok"] is True
    assert record["cancelled"] is True and "preflight cancelled" in record["error"]
    assert len(clients) == len(requests) == 1 and clients[0].closes == 1


def test_optional_banner_cancellation_stops_after_completed_identity(monkeypatch, tmp_path):
    clients, requests = setup(monkeypatch)

    def banner(self):
        raise NestedSchedulerCancelled("banner cancelled after login")

    monkeypatch.setattr(Client, "server_banner", banner)
    code, record = run(tmp_path)
    assert code == 1 and record["status"] == "valid_credentials"
    assert record["credential_attempts"][0]["ok"] is True
    assert record["cancelled"] is True and "banner cancelled" in record["error"]
    assert len(clients) == len(requests) == 1 and clients[0].context_calls == 1
    assert clients[0].closes == 1


def test_cancellation_before_login_proof_is_an_incomplete_auth_stage(monkeypatch, tmp_path):
    clients, requests = setup(monkeypatch)

    def cancelled(self):
        raise NestedSchedulerCancelled("cancel before identity completed")

    monkeypatch.setattr(Client, "current_context", cancelled)
    code, record = run(tmp_path)
    assert code == 1 and record["status"] == "auth_required" and record["is_oracle"] is True
    assert record["credential_attempts"][0]["ok"] is None
    assert "cancel before identity completed" in record["credential_attempts"][0]["error"]
    stages = {item["stage_name"]: item for item in record["stages"]}
    assert stages["detect_protocol"]["result"] == "ok"
    assert stages["auth_inference_credentials"]["result"] == "error"
    assert stages["access_capabilities"]["result"] == stages["data"]["result"] == "skip"
    assert len(clients) == len(requests) == 1 and clients[0].closes == 1


@pytest.mark.parametrize("previous_valid", [False, True])
@pytest.mark.parametrize("phase", ["connect", "identity"])
def test_cancelled_credential_batch_stops_and_keeps_only_completed_proofs(monkeypatch, phase, previous_valid):
    clients, requests, handoff = [], [], []
    candidates = [{"username": "QA", "password": password} for password in ("first", "second", "never")]
    stop_at = 2 if previous_valid else 1

    def open_client(*_args, **options):
        requests.append(options)
        stopped = len(requests) == stop_at
        if stopped and phase == "connect":
            raise NestedSchedulerCancelled("cancel before login proof")
        peer = Client(username=options["username"], password=options["password"])
        if stopped:

            def cancelled():
                raise NestedSchedulerCancelled("cancel during login proof")

            monkeypatch.setattr(peer, "current_context", cancelled)
        clients.append(peer)
        return peer

    monkeypatch.setattr(actions, "_open_client", open_client)
    selected, attempts, terminal = actions._try_credentials(
        "qa.invalid",
        1521,
        1,
        protocol="tcp",
        service="FREEPDB1",
        sid=None,
        wallet=None,
        ssl_server_dn=None,
        insecure=False,
        as_sysdba=False,
        credential_candidates=candidates,
        selected_client_handoff=handoff,
    )
    assert terminal == "cancelled" and len(requests) == len(attempts) == stop_at
    assert attempts[-1]["credential_state"] == "unverified" and attempts[-1]["ok"] is None
    assert "cancel" in attempts[-1]["error"]
    if previous_valid:
        assert selected is attempts[0] and selected["ok"] is True
        assert handoff == [(selected, clients[0])] and not clients[0].closed
        handoff.pop()[1].close()
    else:
        assert selected is None and handoff == []
    assert all(peer.closed and peer.closes == 1 for peer in clients)


def test_discovery_cancellation_keeps_completed_finding_and_closes_readers(monkeypatch, tmp_path):
    clients, requests = setup(monkeypatch)
    called, closed = [], []

    def tables(self, schema):
        try:
            yield {"owner": "QA", "table_name": "FIRST"}
            yield {"owner": "QA", "table_name": "NEVER"}
        finally:
            closed.append("catalog")

    def rows(self, owner, table):
        called.append(table)
        try:
            assert table == "FIRST"
            yield {"password": "qa-completed-before-cancellation!42"}
            raise NestedSchedulerCancelled("row stream cancelled after finding")
        finally:
            closed.append(table)

    monkeypatch.setattr(Client, "iter_tables", tables, raising=False)
    monkeypatch.setattr(Client, "iter_table_rows", rows, raising=False)
    args = _args(
        username="system",
        password="oracle",
        service="FREEPDB1",
        protocol="tcp",
        discover=True,
        command="oracle",
        output=str(tmp_path / "oracle.jsonl"),
        output_format="json",
    )
    prepare_discovery_request(args)
    code = run_oracle_stage(args, object())
    raw = (tmp_path / "oracle.jsonl").read_text()
    records = [json.loads(line) for line in raw.splitlines()]
    record = next(row for row in records if row.get("status") == "valid_credentials")
    assert code == 1 and record["credential_attempts"][0]["ok"] is True
    assert record["cancelled"] is True and "row stream cancelled after finding" in record["error"]
    report = record["content_discovery"]
    assert report["status"] == "partial"
    assert [finding["value"] for finding in report["findings"]] == ["qa-completed-before-cancellation!42"]
    assert called == ["FIRST"] and sorted(closed) == ["FIRST", "catalog"]
    assert len(clients) == len(requests) == 1 and clients[0].closes == 1
    assert "\x1b" not in raw and "object at" not in raw and "<function" not in raw


@pytest.mark.parametrize("completed", [0, 2, 11])
def test_privilege_suite_cancellation_preserves_each_completed_read(monkeypatch, completed):
    count = 0

    def respond(sql):
        nonlocal count
        count += 1
        if count > completed:
            raise NestedSchedulerCancelled("privilege suite cancelled")
        return [{"result": count % 2}]

    peer, calls = sdk_client(monkeypatch, respond)
    partial = {}
    with pytest.raises(NestedSchedulerCancelled):
        collect(peer, privesc_check=True, partial_state=partial)
    data = partial["interrupted"]("privilege suite cancelled")
    assert count == len(calls) == completed + 1
    assert len(data["privesc_findings"]) == completed
    assert [row["result"] for row in data["privesc_findings"]] == [bool(i % 2) for i in range(1, completed + 1)]
    assert data["capabilities"]["can_privesc_check"] is None
    assert data["capability_evidence"]["can_privesc_check"]["complete"] is False
    assert "privilege suite cancelled" in data["error"]
