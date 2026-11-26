"""Source-accounting carriers, reader progress and QA normalization differ.

All transports are local fixtures. None of these records proves real server
authentication, a grant, catalogue cardinality or a fresh vendor API result.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from redposture_core.audit_models import AuditRecord
from redposture_core.discovery_sources import SourceManifest
from redposture_core.modules.clickhouse import actions as clickhouse
from redposture_core.modules.clickhouse.discover import DiscoverConfig, run_discovery
from redposture_core.modules.minio import actions as minio
from redposture_core.modules.minio import discover as minio_discover
from redposture_core.modules.minio import enumerate as minio_enumerate
from scripts.verify_postrun import _normalize_for_golden
from tests.test_clickhouse_discover import _inventory_query, _session
from tests.test_expansion2_clickhouse_contracts import _context, _options
from tests.test_expansion2_clickhouse_contracts import _session as _action_session

FIELDS = ("implemented", "requested", "read", "denied", "unsupported", "complete")
EXPECTED = {
    "qa.empty": (True, 1, 0, 0, False, True),
    "qa.prefix": (True, 1, 2, 1, False, False),
    "qa.unsupported": (False, 1, 0, 0, True, False),
}


def _accounting_fixture() -> SourceManifest:
    """Local event records only; no API response is being authenticated."""
    source = SourceManifest()
    source.request("qa.empty")
    source.finish("qa.empty", complete=True)
    source.request("qa.prefix")
    source.read("qa.prefix", 2)
    source.finish("qa.prefix", complete=False, denied=True)
    source.request("qa.unsupported", implemented=False)
    source.finish("qa.unsupported", complete=False, unsupported=True)
    return source


def _assert_accounting(rows) -> None:
    by_id = {row["id"]: row for row in rows}
    for source, values in EXPECTED.items():
        row = by_id[source]
        assert tuple(row[field] for field in FIELDS) == values
        for field in ("requested", "read", "denied"):
            assert type(row[field]) is int
        for field in ("implemented", "unsupported", "complete"):
            assert type(row[field]) is bool
        assert not {"auth_required", "provided_credentials_ok", "admin", "database_count", "bucket_count"} & row.keys()


@pytest.mark.parametrize("requested", [False, True])
def test_clickhouse_report_source_alias_is_accounting_not_a_grant(monkeypatch, requested):
    source = _accounting_fixture()
    report = {"status": "partial", "sources": source.result(), "findings": [], "finding_count": 0}
    session = _action_session()
    ctx = _context(session, limited=False, workers=1)
    seen = []

    def discover(actual, **_kwargs):
        assert requested
        assert actual is session
        seen.append(actual)
        return report

    monkeypatch.setattr(clickhouse, "run_discovery", discover)
    # Isolate the carrier; this test does not manufacture a completed SQL read.
    monkeypatch.setattr(clickhouse, "_run_clickhouse_actions_on_session", lambda *_a, **_k: {})
    prior = AuditRecord.from_mapping(
        {"host": "db", "port": 9000, "status": "valid_credentials", "is_clickhouse": True}, module="clickhouse"
    )
    try:
        result = clickhouse.collect_clickhouse_data(ctx, prior, _options(discover=requested))
    finally:
        ctx.lifecycle_state.close()
    output = json.loads(json.dumps(AuditRecord.from_mapping(result, module="clickhouse").to_dict()))
    if requested:
        _assert_accounting(output["discover_report"]["sources"])
        assert output["discover_report"]["status"] == "partial"
        assert seen == [session]
    else:
        assert output.get("discover_report") is None
        assert seen == []


@pytest.mark.parametrize("requested", [False, True])
def test_minio_source_alias_keeps_event_counts_separate_from_object_count(monkeypatch, requested):
    source = _accounting_fixture()
    discovered = minio_discover.DiscoverResult(source_manifest=source, coverage_complete=False)
    owned_client = object()
    seen = []

    def discover(client, objects, **_kwargs):
        assert requested and client is owned_client
        assert list(objects) == []
        seen.append(client)
        return discovered

    monkeypatch.setattr(minio, "_client_for", lambda *_args: owned_client)
    monkeypatch.setattr(minio_enumerate, "iter_objects_multi", lambda *_a, **_k: iter(()))
    monkeypatch.setattr(minio_discover, "discover_secrets", discover)
    ctx = SimpleNamespace(
        args=SimpleNamespace(
            show_buckets=False,
            show_objects=False,
            discover=requested,
            probe_write=False,
            object=None,
            dump=False,
            download=None,
            bucket="qa-bucket",
            prefix="",
            timeout=1,
            session_token=None,
            output_format="json",
            max_object_size=None,
            max_objects=None,
            discover_time=15,
        ),
        host="127.0.0.1",
        port=9000,
        lifecycle_state=None,
        credential=SimpleNamespace(username="qa", password="qa"),
    )
    # Seventy-three is existing carrier context, not a remotely verified count.
    result = minio.data_record(ctx, {"detection_status": "confirmed", "objects_count": 73})
    output = json.loads(json.dumps(AuditRecord.from_mapping(result, module="minio").to_dict()))
    assert output["objects_count"] == 73
    if requested:
        _assert_accounting(output["discover_sources"])
        bucket = next(row for row in output["discover_sources"] if row["id"] == "minio.bucket_catalog")
        assert bucket["requested"] == bucket["read"] == 0 and bucket["complete"] is False
        assert seen == [owned_client]
    else:
        assert "discover_sources" not in output and seen == []


@pytest.mark.parametrize("mode", ["excluded", "zero_work", "resume"])
def test_column_progress_and_metadata_are_not_a_fresh_read_grant(mode, tmp_path):
    config = DiscoverConfig(redact=True)
    session = _session([({},)]) if mode == "excluded" else _session([])
    inventory = _inventory_query
    if mode == "excluded":
        config = DiscoverConfig(redact=True, exclusions=("app.events.payload",))
    elif mode == "zero_work":

        def inventory(query):
            rows, error = _inventory_query(query)
            rows = [list(row) for row in rows]
            if "FROM system.tables" in query and "total_rows,total_bytes" in query:
                # The new configuration reader projects four different
                # columns from the same view; only inventory carries totals.
                assert len(rows) == 1 and len(rows[0]) == 8
                rows[0][6] = 0
            if "FROM system.parts" in query and "FROM system.parts_columns" not in query:
                rows[0][3] = 0
            return rows, error

    else:
        checkpoint = tmp_path / "checkpoint"
        run_discovery(
            _session([("neutral value", {})]),
            host="qa",
            port=9000,
            config=DiscoverConfig(checkpoint=checkpoint, redact=True),
            query_rows=inventory,
        )
        config = DiscoverConfig(checkpoint=checkpoint, resume=True, redact=True)
    report = run_discovery(session, host="qa", port=9000, config=config, query_rows=inventory)
    assert report["coverage"]["app.events.id"]["status"] == "unsupported_type"
    assert report["coverage"]["app.events.payload"]["status"] == ("excluded" if mode == "excluded" else "complete")
    assert report["redacted"] is False  # output policy; not the config request or an ACL verdict
    assert report["resumed"] is (mode == "resume")
    assert not {"auth_required", "can_read_tables", "database_count"} & report.keys()
    if mode != "excluded":
        assert session.client.queries == []
        chunks = next(row for row in report["sources"] if row["id"] == "clickhouse.table_chunks")
        assert chunks["requested"] == chunks["read"] == 0 and chunks["complete"] is False
    else:
        assert session.client.queries and all("`payload`" not in query for query in session.client.queries)


@pytest.mark.parametrize(
    "module,completed,total,derived",
    [
        ("clickhouse", 2, 2, True),
        ("clickhouse", True, 1, False),
        ("minio", 2, 2, False),
    ],
)
def test_chunks_complete_is_qa_normalizer_data_not_a_runtime_state(module, completed, total, derived):
    raw = {
        "module": module,
        "discover_report": {
            "coverage": {
                "qa.table.column": {"completed_chunks": completed, "total_chunks": total, "status": "complete"},
            }
        },
    }
    normalized = _normalize_for_golden(raw, module=module)
    assert "chunks_complete" not in raw["discover_report"]["coverage"]["qa.table.column"]
    row = normalized["discover_report"]["coverage"]["qa.table.column"]
    if derived:
        assert row["chunks_complete"] is True
    else:
        assert "chunks_complete" not in row


@pytest.mark.parametrize("prefix", [False, True])
@pytest.mark.parametrize(
    "message,kind",
    [
        ("Not enough privileges. Required grant SELECT", "permission_denied"),
        ("network reset after first row", "query_error"),
    ],
)
def test_column_error_state_retains_complete_prefix_and_separate_reason(prefix, message, kind):
    class InterruptedClient:
        def execute_iter(self, _query):
            if prefix:
                yield ("neutral value", {})
            raise RuntimeError(message)

    report = run_discovery(
        SimpleNamespace(protocol="native", client=InterruptedClient()),
        host="qa",
        port=9000,
        config=DiscoverConfig(chunk_rows=2),
        query_rows=_inventory_query,
    )
    assert report["status"] == "partial" and report["coverage_percent"] < 100.0
    assert report["scan_errors"][0]["kind"] == kind
    assert message in report["scan_errors"][0]["error"]
    for column in ("payload", "labels"):
        progress = report["coverage"][f"app.events.{column}"]
        assert progress["status"] == ("partial" if prefix else kind)
        assert progress["rows_scanned"] == int(prefix)
        assert progress["completed_chunks"] == 0
