"""Actual Mongo host data cancellation must not retry or erase proven identity."""

from __future__ import annotations

from typing import Any

import pytest
from pymongo.errors import OperationFailure

from redposture_core.modules.mongodb import actions, stage
from redposture_core.scheduler import NestedSchedulerCancelled
from redposture_core.stage_runtime import AuditCommandRunner, AuditCredentialRun
from tests.test_mongodb_metadata_auth_route import HELLO, run
from tests.test_stage_mongodb import _args

REASON = "Mongo data cancelled after identity proof: " + "full-cancellation-detail-" * 20 + "END-OF-REASON"


def _setup(monkeypatch, operation):
    peers = []
    requests = []

    class Client:
        client: Any

        def __init__(self, user):
            self.client = self
            self.user = user
            self.closes = 0
            peers.append(self)

        def hello(self):
            requests.append((self.user, "hello"))
            return dict(HELLO)

        def run_command(self, database, command):
            if command == {"connectionStatus": 1}:
                assert database == "admin"
                requests.append((self.user, "connectionStatus"))
                return {"authInfo": {"authenticatedUsers": [{"user": self.user, "db": "admin"}]}}
            assert database == "app" and command == {"dbStats": 1} and operation == "command"
            requests.append((self.user, "cancelled_data"))
            raise NestedSchedulerCancelled(REASON)

        def server_info(self):
            return {"version": "7.0.43"}

        def list_database_names(self):
            if self.user is None:
                raise OperationFailure("anonymous not authorized", 13)
            return ["app"]

        def list_collection_names(self, database):
            assert database == "app"
            return ["items"]

        def count_documents(self, database, collection):
            assert (database, collection) == ("app", "items")
            return 2

        def list_indexes(self, database, collection):
            assert operation == "indexes" and (database, collection) == ("app", "items")
            requests.append((self.user, "cancelled_data"))
            raise NestedSchedulerCancelled(REASON)

        def find_documents(self, database, collection, **options):
            assert operation == "find" and (database, collection) == ("app", "items")
            assert options["query"] == {} and options["projection"] is None
            requests.append((self.user, "cancelled_data"))
            raise NestedSchedulerCancelled(REASON)

        def close(self):
            self.closes += 1

    def open_client(*args, **options):
        return Client(options.get("username"))

    monkeypatch.setattr(actions, "_open_client", open_client)
    monkeypatch.setattr(actions, "_open_metadata_client", open_client)
    monkeypatch.setattr(actions, "_retry_delay", lambda _attempt: 0)
    options = dict(
        database="app",
        show_indexes=operation == "indexes",
        dump_documents=operation == "find",
        nosql_command={"dbStats": 1} if operation == "command" else None,
    )
    return peers, requests, options


@pytest.mark.parametrize("operation", ["indexes", "find", "command"])
def test_actual_host_cancellation_propagates_without_retry_and_closes_owned_clients(monkeypatch, operation):
    peers, requests, options = _setup(monkeypatch, operation)
    with pytest.raises(NestedSchedulerCancelled, match="END-OF-REASON"):
        run(
            retries=1,
            credential_candidates=[{"username": "reader", "password": "correct", "default": False}],
            **options,
        )
    assert requests.count(("reader", "cancelled_data")) == 1
    assert requests.count(("reader", "connectionStatus")) == 1
    assert peers and all(peer.closes == 1 for peer in peers)


@pytest.mark.parametrize("operation", ["indexes", "find", "command"])
def test_public_pipeline_preserves_prior_detection_after_data_cancellation(monkeypatch, operation):
    peers, requests, options = _setup(monkeypatch, operation)
    # Use the actual module spec and shared detect/auth/capability/data runner.
    # Native network detection is not invoked by this synchronous pipeline.
    args = _args(
        username="reader",
        password="correct",
        database="app",
        show_indexes=options["show_indexes"],
        dump=5 if operation == "find" else None,
        nosql_cmd='{"dbStats":1}' if operation == "command" else None,
        retries=1,
        no_color=True,
    )
    stage._normalize_mongodb_action_args(args)
    monkeypatch.setattr("redposture_core.stage_runtime.web_panels.detect_panel", lambda *_args: None)
    runner = AuditCommandRunner(args=args, spec=stage.build_mongodb_spec(args), emit_line=lambda _line: None)
    try:
        outcome = runner._run_target_pipeline(
            "qa.invalid",
            27017,
            None,
            (AuditCredentialRun(username="reader", password="correct"),),
            None,
        )
        record = outcome.record.to_dict()
        assert requests.count(("reader", "cancelled_data")) == 1, requests
        assert outcome.detected and record["is_mongodb"] is True
        assert record["error"] == REASON and record["deep_error"] == REASON
        assert record["detection_preserved"] is True
        # This existing module uses a monolithic auth+data host callback:
        # the runtime's published prior is detection, not an auth frontier.
        # Do not fabricate that a complete auth record existed beforehand.
        assert record["operational_failure"] is True
        assert not any(row["ok"] is False for row in record.get("credential_attempts", []))
        assert requests.count(("reader", "cancelled_data")) == 1
    finally:
        runner._close_all_lifecycle_states()
    assert peers and all(peer.closes == 1 for peer in peers)
