"""Opt-in completed metadata snapshots are isolated, bounded to one job and late-safe."""

from __future__ import annotations

import json
import threading
from types import SimpleNamespace

import pytest

from redposture_core import stage_runtime as runtime
from redposture_core.audit_models import AuditRecord
from redposture_core.module_registry import AUDIT_MODULE_NAMES
from redposture_core.modules.mongodb import actions
from redposture_core.scheduler import NestedSchedulerCancelled
from tests.test_mongodb_count_read_evidence import _options
from tests.test_state_evidence_runtime_lifecycle import make_runner


def _runner():
    runner = runtime.AuditCommandRunner(
        args=SimpleNamespace(debug=False),
        spec=runtime.ModuleAuditSpec(
            module="demo",
            label="DEMO",
            default_port=1234,
            preserve_completed_frontier=True,
            is_detected=lambda r: r.extra.get("is_demo") is True,
        ),
    )
    key = runtime._credential_job_key()
    runner._active_credential_ledgers[key] = {"generation": object(), "frontier": None}
    return runner, key


def _payload():
    return {
        "host": "owned",
        "port": 1234,
        "module": "demo",
        "service": "demo",
        "is_demo": True,
        "status": "valid_credentials",
        "credential_capabilities": {"actor": "first", "count": 0},
        "credential_attempts": [{"username": "first", "password": "secret", "ok": True}],
    }


@pytest.mark.parametrize("module", AUDIT_MODULE_NAMES)
def test_actual_module_specs_keep_frontier_default_off_except_mongodb(module):
    runner = make_runner(module, 1234)
    assert runner.spec.preserve_completed_frontier is (module == "mongodb")
    if module != "mongodb":
        ctx = runner._ctx(
            "owned", 1234, None, runtime.AuditCredentialRun(), phase="data", run_deep_checks=True, debug_emit=None
        )
        assert ctx.publish_completed_frontier is None


def test_snapshot_owns_plain_metadata_without_mutating_the_callers_dictionary():
    runner, key = _runner()
    publisher = runner._completed_frontier_publisher("owned", 1234)
    assert publisher is not None
    payload = _payload()
    assert publisher(payload)
    payload["credential_capabilities"]["actor"] = "another"
    payload["credential_attempts"][0]["ok"] = False
    saved = runner._active_credential_ledgers[key]["frontier"].to_dict()
    assert saved["credential_capabilities"] == {"actor": "first", "count": 0}
    assert saved["credential_attempts"][0]["ok"] is True


def test_late_callback_cannot_publish_to_reused_job_generation_or_after_eviction():
    runner, key = _runner()
    old = runner._completed_frontier_publisher("owned", 1234)
    assert old is not None and old(_payload())
    runner._active_credential_ledgers[key] = {"generation": object(), "frontier": None}
    assert old(_payload()) is False
    fresh = runner._completed_frontier_publisher("owned", 1234)
    assert fresh is not None and fresh(_payload())
    runner._audit_cancelled.set()
    assert fresh(_payload()) is False
    runner._audit_cancelled.clear()
    del runner._active_credential_ledgers[key]
    assert fresh(_payload()) is False


def test_owner_close_invalidates_frontier_and_guard_without_global_event():
    runner, key = _runner()
    publisher, cancelled = runner._completed_frontier_binding("owned", 1234)
    assert publisher is not None and publisher(_payload()) and not cancelled()
    runner._close_all_lifecycle_states()
    assert not runner._audit_cancelled.is_set()
    assert key not in runner._active_credential_ledgers
    assert cancelled() and publisher(_payload()) is False


def test_old_sdk_worker_cannot_issue_rpc_when_new_run_clears_global_cancel(monkeypatch):
    runner, key = _runner()
    ctx = runner._ctx(
        "owned", 1234, None, runtime.AuditCredentialRun(), phase="data", run_deep_checks=True, debug_emit=None
    )
    entered, release = threading.Event(), threading.Event()
    calls, errors = [], []

    class Client:
        client = None

        def __init__(self):
            self.client = self

        def hello(self):
            calls.append("hello")
            entered.set()
            assert release.wait(2)
            return {}

        def run_command(self, *_args):
            pytest.fail("retired job must not issue identity RPC")

        def close(self):
            calls.append("close")

    monkeypatch.setattr(actions, "_open_client", lambda *_args, **_kwargs: Client())

    def worker():
        try:
            actions._try_credentials(
                "owned",
                1234,
                1,
                auth_db="admin",
                credential_candidates=[{"username": "reader", "password": "correct"}],
                cancelled=ctx.cancelled,
            )
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=worker)
    thread.start()
    try:
        assert entered.wait(2)
        runner._audit_cancelled.set()
        runner._active_credential_ledgers[key] = {"generation": object(), "frontier": None}
        runner._audit_cancelled.clear()  # A new run is active on the same runner.
        assert ctx.cancelled is not None and ctx.cancelled() is True
    finally:
        release.set()
        thread.join(timeout=2)
    assert not thread.is_alive() and len(errors) == 1 and isinstance(errors[0], NestedSchedulerCancelled)
    assert calls == ["hello", "close"]


@pytest.mark.parametrize(
    "field,value", [("host", "foreign"), ("port", 4321), ("module", "foreign"), ("service", "foreign")]
)
def test_frontier_cannot_borrow_another_target_or_product(field, value):
    runner, _key = _runner()
    publish = runner._completed_frontier_publisher("owned", 1234)
    assert publish is not None
    with pytest.raises(ValueError):
        publish({**_payload(), field: value})


def test_frontier_rejects_non_plain_objects_without_calling_object_hooks():
    class Foreign:
        def __deepcopy__(self, _memo):
            pytest.fail("no object copy hooks may run")

        def __str__(self):
            pytest.fail("no object repr may be serialized")

    runner, _key = _runner()
    publish = runner._completed_frontier_publisher("owned", 1234)
    assert publish is not None
    with pytest.raises(ValueError, match="plain metadata"):
        publish({**_payload(), "client": Foreign()})


def test_mongodb_auth_snapshot_retains_listing_denial_and_excludes_data_frontiers():
    snapshot = actions._mongodb_credential_frontier(
        {"host": "owned", "port": 1234, "service": "mongodb", "documents": [object()], "query_filter": object()},
        [
            {
                "username": "reader",
                "password": "correct",
                "ok": True,
                "credential_capabilities": {
                    "database_count": None,
                    "database_error": "authentication required",
                    "collection_count": None,
                },
            }
        ],
        complete=True,
        auth_required=True,
        anon_error=None,
        hello={},
        version=None,
    )
    assert snapshot["provided_credentials_ok"] is True
    assert snapshot["capabilities"]["can_list_databases"] is None
    assert snapshot["credential_capabilities"]["database_error"] == "authentication required"
    assert snapshot["credential_attempts"][0]["ok"] is True
    assert "documents" not in snapshot and "query_filter" not in snapshot
    json.dumps(snapshot)  # No clients, rows, cursors or spools enter the auth snapshot.


def test_auth_catalogue_counts_do_not_claim_selected_database_operation_rights():
    snapshot = actions._mongodb_credential_frontier(
        {"host": "owned", "port": 1234, "service": "mongodb", "database": "different-selected-db"},
        [
            {
                "username": "reader",
                "password": "correct",
                "ok": True,
                "credential_capabilities": {"database_count": 1, "collection_count": 3},
            }
        ],
        complete=True,
        auth_required=True,
        anon_error=None,
        hello={},
        version=None,
    )
    assert snapshot["credential_capabilities"] == {"database_count": 1, "collection_count": 3}
    assert snapshot["database_count"] is None
    assert all(value is None for value in snapshot["capabilities"].values())


@pytest.mark.parametrize("skipped", [False, True])
def test_staged_opt_in_retains_generation_and_cancellation_flush_without_normal_output_duplication(tmp_path, skipped):
    def detected(ctx):
        return AuditRecord(
            host=ctx.host, port=ctx.port, module="demo", service="demo", status="open_no_auth", extra={"is_demo": True}
        )

    def data(ctx, record):
        key = runtime._credential_job_key()
        assert runner._active_credential_ledgers[key].get("generation") is not None
        assert ctx.publish_completed_frontier is not None
        payload = record.to_dict()
        payload["owner"] = {"confirmed": True}
        assert ctx.publish_completed_frontier(payload)
        raise KeyboardInterrupt

    runner = runtime.AuditCommandRunner(
        args=SimpleNamespace(debug=False),
        spec=runtime.ModuleAuditSpec(
            module="demo",
            label="DEMO",
            default_port=1234,
            detect=detected,
            data=data,
            is_detected=lambda r: r.extra.get("is_demo") is True,
            preserve_completed_frontier=True,
            record_skipped_credential_attempts=skipped,
        ),
        emit_line=lambda _line: None,
    )
    output = tmp_path / "frontier.json"
    with pytest.raises(KeyboardInterrupt):
        runner.run_plan(
            runtime.AuditCommandPlan(
                targets_by_port={1234: ("owned",)}, workers=1, output_format="json", output_path=str(output)
            )
        )
    rows = [json.loads(line) for line in output.read_text().splitlines()]
    assert len(rows) == 1 and rows[0]["owner"] == {"confirmed": True}
    assert not runner._active_credential_ledgers and not runner._completed_credential_ledgers


@pytest.mark.parametrize("cancel_after", ["count", "indexes", "find"])
def test_mongodb_stops_before_future_rpc_when_cancelled_between_data_calls(cancel_after):
    cancelled = threading.Event()
    calls = []

    class Client:
        def list_collection_names(self, _database):
            return ["first", "second"]

        def count_documents(self, *_args):
            calls.append("count")
            if cancel_after == "count":
                cancelled.set()
            return 0

        def list_indexes(self, *_args):
            calls.append("indexes")
            if cancel_after == "indexes":
                cancelled.set()
            return []

        def find_documents(self, *_args, **_options):
            calls.append("find")
            cancelled.set()
            return []

        def run_command(self, *_args):
            pytest.fail("command must not run after cancellation")

    with pytest.raises(NestedSchedulerCancelled):
        actions._collect_mongodb_data(
            Client(),
            **_options(show_indexes=True, dump_documents=True, nosql_command={"dbStats": 1}),
            cancelled=cancelled.is_set,
        )
    assert calls == ["count", "indexes", "find"][: ["count", "indexes", "find"].index(cancel_after) + 1]
