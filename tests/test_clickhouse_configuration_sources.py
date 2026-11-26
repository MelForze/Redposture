"""Returned configuration regressions using actual ClickHouse-local readers.

The initial five RED cases are preserved. Source cases plus both normal runner
controls passed28 after the two ownership fixes and independent parent replay.
The actual SIGINT regressions subsequently passed with the local checkpoint
frontier and shared acknowledged-output hook; historical RED receipts remain.
Synthetic responses do not prove native visibility or positional ENGINE recall.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from redposture_core.modules.clickhouse.discover.engine import DiscoverConfig, run_discovery

URI = "http://qa:owned-config-73@127.0.0.1:1/qa"
DDL = "CREATE TABLE app.kept (id UInt64) ENGINE = URL('" + URI + "', 'CSV')"
EXPECTED_COVERAGE = {
    "app.kept.id": {
        "bytes_scanned": 0,
        "rows_scanned": 0,
        "status": "unsupported_type",
        "type": "UInt64",
    }
}
# Read returned text only: no CREATE, URL fetch or live engine is performed.


class _ReturnedCatalog:
    def __init__(self, *, malformed_tail=False, dictionary=False, engine_only=False):
        self.calls = []
        self.malformed_tail = malformed_tail
        self.dictionary = dictionary
        self.engine_only = engine_only

    def __call__(self, sql):
        self.calls.append(sql)
        if "FROM system.tables" in sql and ("create_table_query" in sql or "engine_full" in sql):
            assert "IN" in sql or "WHERE" in sql  # Do not scan every configuration before applying exclusions.
            rows = [
                [
                    "app",
                    "kept",
                    "" if self.engine_only else DDL,
                    "SETTINGS kafka_sasl_password = 'qa-named-pass-73'" if self.engine_only else "MergeTree()",
                ]
            ]
            return rows, "qa catalogue reset after completed row" if self.malformed_tail else None
        if "FROM system.tables" in sql:
            return [
                ["app", "kept", "MergeTree", "", "", "", 0, 0],
                ["app", "excluded", "MergeTree", "", "", "", 0, 0],
                ["system", "tables", "SystemTables", "", "", "", 0, 0],
                ["system", "dictionaries", "SystemDictionaries", "", "", "", 0, 0],
            ], None
        if "FROM system.columns" in sql:
            return [
                ["app", "kept", "id", "UInt64", 1, 0, 0],
                ["app", "excluded", "id", "UInt64", 1, 0, 0],
                *[
                    ["system", "tables", name, "String", pos, 0, 0]
                    for pos, name in enumerate(("database", "name", "create_table_query", "engine_full"), 1)
                ],
                *[
                    ["system", "dictionaries", name, "String", pos, 0, 0]
                    for pos, name in enumerate(("database", "name", "source"), 1)
                ],
            ], None
        if "FROM system.parts" in sql:
            return [], None
        if "FROM system.dictionaries" in sql:
            if "source" in sql:
                assert "WHERE" in sql
                return [["app", "qa-dictionary", "returned source description URI=" + URI]], None
            return ([["app", "qa-dictionary"]] if self.dictionary else []), None
        raise AssertionError("unapproved query (no engine execution, SHOW-per-table or data read): " + sql)


def _run(query):
    return run_discovery(
        SimpleNamespace(),
        host="qa.invalid",
        port=9000,
        config=DiscoverConfig(exclusions=("app.excluded",), max_seconds=30),
        query_rows=query,
    )


@pytest.mark.parametrize("engine_only", [False, True])
def test_returned_table_configuration_reaches_existing_detector_without_engine_execution(engine_only):
    query = _ReturnedCatalog(engine_only=engine_only)
    report = _run(query)
    value = "qa-named-pass-73" if engine_only else URI
    assert any(f["value"] == value for f in report["findings"])
    source = next(s for s in report["sources"] if s["id"] == "clickhouse.table_configuration")
    assert source["read"] == 1 and source["complete"] is True
    config_queries = [q for q in query.calls if "FROM system.tables" in q and "create_table_query" in q]
    assert len(config_queries) == 1
    assert all(not q.lstrip().upper().startswith(("SHOW CREATE", "SET ", "CREATE ", "ALTER ")) for q in query.calls)


def test_excluded_table_does_not_reach_secret_bearing_configuration_projection():
    query = _ReturnedCatalog()
    _run(query)
    config_queries = [q for q in query.calls if "FROM system.tables" in q and "create_table_query" in q]
    assert config_queries  # No vacuous scope PASS when the feature is not invoked.
    assert all("'excluded'" not in q and "'kept'" in q for q in config_queries)


def test_configuration_bad_tail_retains_completed_value_with_source_local_partial():
    query = _ReturnedCatalog(malformed_tail=True)
    report = _run(query)
    assert any(f["value"] == URI for f in report["findings"])
    source = next(s for s in report["sources"] if s["id"] == "clickhouse.table_configuration")
    assert source["read"] == 0 and source["complete"] is False
    assert report["status"] == "partial"
    # Existing numeric table-data geometry remains unchanged by configuration.
    assert report["coverage"] == EXPECTED_COVERAGE


def test_dictionary_source_is_only_returned_description_not_assumed_full_definition():
    query = _ReturnedCatalog(dictionary=True)
    report = _run(query)
    finding = next(f for f in report["findings"] if f["value"] == URI)
    assert any(p.get("source_kind") == "dictionary_source" for p in finding["locations"])
    source = next(s for s in report["sources"] if s["id"] == "clickhouse.dictionary_sources")
    assert source["read"] == 1 and source["complete"] is True
    assert all("SHOW CREATE DICTIONARY" not in q.upper() for q in query.calls)


@pytest.mark.parametrize("case", ["foreign", "duplicate", "missing", "short", "null-value", "bool-id"])
def test_configuration_batch_requires_each_exact_requested_identity_once(case):
    class Query(_ReturnedCatalog):
        def __call__(self, sql):
            if "FROM system.tables" in sql and "create_table_query" in sql:
                self.calls.append(sql)
                valid = ["app", "kept", DDL, "MergeTree()"]
                rows = {
                    "foreign": [["foreign", "kept", DDL, "MergeTree()"]],
                    "duplicate": [valid, valid],
                    "missing": [],
                    "short": [["app", "kept", DDL]],
                    "null-value": [["app", "kept", DDL, None]],
                    "bool-id": [[True, "kept", DDL, "MergeTree()"]],
                }
                return rows[case], None
            return super().__call__(sql)

    report = _run(Query())
    source = next(s for s in report["sources"] if s["id"] == "clickhouse.table_configuration")
    assert source["requested"] == 1 and source["read"] == 0 and not source["complete"]
    assert report["status"] == "partial"
    assert sum(f["value"] == URI for f in report["findings"]) == int(case == "duplicate")
    if case == "duplicate":
        finding = next(f for f in report["findings"] if f["value"] == URI)
        assert finding["location_count"] == finding["occurrences"] == 1


@pytest.mark.parametrize("denied", [False, True])
def test_unknown_or_denied_schema_is_not_reported_as_proven_unsupported(denied):
    class Query(_ReturnedCatalog):
        def __call__(self, sql):
            if sql.startswith("SELECT name,type FROM system.columns"):
                self.calls.append(sql)
                return (
                    (None, "Code: 497. DB::Exception: Not enough privileges (ACCESS_DENIED)") if denied else ([], None)
                )
            rows, error = super().__call__(sql)
            if "FROM system.columns" in sql:
                rows = [row for row in rows if row[0] != "system"]
            return rows, error

    query = Query()
    report = _run(query)
    source = next(s for s in report["sources"] if s["id"] == "clickhouse.table_configuration")
    assert source["read"] == source["requested"] == 0 and not source["complete"]
    assert source["unsupported"] is False
    schema = next(s for s in report["sources"] if s["id"] == "clickhouse.configuration_schema")
    assert schema["denied"] == int(denied)
    assert not any(sql.startswith("SELECT database,name,create_table_query") for sql in query.calls)
    assert report["status"] == "partial"


def test_partial_supported_projection_reads_available_field_and_reports_missing_field():
    class Query(_ReturnedCatalog):
        def __call__(self, sql):
            if "FROM system.tables" in sql and "create_table_query" in sql:
                self.calls.append(sql)
                assert "engine_full" not in sql
                return [["app", "kept", DDL]], None
            rows, error = super().__call__(sql)
            if "FROM system.columns" in sql:
                rows = [row for row in rows if not (row[:3] == ["system", "tables", "engine_full"])]
            return rows, error

    report = _run(Query())
    assert any(f["value"] == URI for f in report["findings"])
    source = next(s for s in report["sources"] if s["id"] == "clickhouse.table_configuration")
    assert source["read"] == source["requested"] == 1
    assert source["unsupported"] is True and source["complete"] is False
    assert report["status"] == "partial" and report["coverage"] == EXPECTED_COVERAGE


def test_dictionary_only_database_follows_its_own_returned_catalogue():
    class Query(_ReturnedCatalog):
        def __call__(self, sql):
            if "FROM system.dictionaries" in sql:
                self.calls.append(sql)
                if "source" in sql:
                    assert "'dictionary_only'" in sql
                    return [["dictionary_only", "connection", "returned URI=" + URI]], None
                return [["dictionary_only", "connection"]], None
            return super().__call__(sql)

    report = _run(Query())
    finding = next(f for f in report["findings"] if f["value"] == URI)
    assert any(
        p.get("source_kind") == "dictionary_source" and p["database"] == "dictionary_only" for p in finding["locations"]
    )


def test_configuration_prefix_survives_iterator_cancellation_without_later_queries():
    from redposture_core.scheduler import NestedSchedulerCancelled

    class Query(_ReturnedCatalog):
        def __call__(self, sql):
            if "FROM system.tables" in sql and "create_table_query" in sql:
                self.calls.append(sql)

                def rows():
                    yield ["app", "kept", DDL, "MergeTree()"]
                    raise NestedSchedulerCancelled("controlled stop after completed config row")

                return rows(), None
            return super().__call__(sql)

    query = Query()
    report = _run(query)
    assert any(f["value"] == URI for f in report["findings"])
    assert report["status"] == "partial" and "cancelled" in report["partial_reasons"]
    assert not any("FROM system.dictionaries" in sql for sql in query.calls)
    assert report["coverage"] == EXPECTED_COVERAGE


def test_resume_rereads_configuration_and_removes_stale_owned_value(tmp_path):
    checkpoint = tmp_path / "configuration-checkpoint.json"

    def run(query, resume):
        return run_discovery(
            SimpleNamespace(),
            host="qa.invalid",
            port=9000,
            config=DiscoverConfig(checkpoint=checkpoint, resume=resume, exclusions=("app.excluded",), max_seconds=30),
            query_rows=query,
        )

    first = run(_ReturnedCatalog(), False)
    assert any(f["value"] == URI for f in first["findings"])

    class Query(_ReturnedCatalog):
        def __call__(self, sql):
            if "FROM system.tables" in sql and "create_table_query" in sql:
                self.calls.append(sql)
                return [
                    ["app", "kept", "CREATE TABLE app.kept (id UInt64) ENGINE=MergeTree ORDER BY id", "MergeTree()"]
                ], None
            return super().__call__(sql)

    current = Query()
    second = run(current, True)
    assert second["resumed"] is True
    assert not any(f["value"] == URI for f in second["findings"])
    assert any("create_table_query" in sql for sql in current.calls)
    assert first["coverage"] == second["coverage"] == EXPECTED_COVERAGE


def test_resume_filter_keeps_ordinary_shared_value_locations_and_uncertainty():
    from redposture_core.modules.clickhouse.discover.configuration import content_checkpoint_finding
    from redposture_core.modules.clickhouse.discover.findings import FindingStore

    old = {
        "type": "connection_string",
        "confidence": "high",
        "value": URI,
        "source_kind": "table_configuration",
        "configuration_field": "create_table_query",
        "database": "stale",
        "table": "old",
        "range": {"offset": 999, "limit": 1},
        "fingerprint": "own-fixture",
        "locations_complete": False,
        "locations": [
            {"source_kind": "table_configuration", "database": "stale", "table": "old"},
            {"database": "app", "table": "kept", "column": "payload", "object_path": "$", "row_offset": 0},
        ],
        "occurrences": 3,
        "location_count": 3,
    }
    current = content_checkpoint_finding(old)
    assert current is not None
    assert list(current["locations"]) == [old["locations"][1]]
    assert current["database"] == "app" and current["column"] == "payload"
    assert "source_kind" not in current and "range" not in current
    assert current["type"] == "connection_string" and current["confidence"] == "high"
    assert current["occurrences"] == 2 and current["locations_complete"] is False
    store = FindingStore()
    store.import_finding("shared-value", current)
    assert store.has_incomplete_locations()


@pytest.mark.parametrize("count", [257, 10_000])
def test_configuration_key_queries_are_bounded_batches_not_per_table(count):
    import math
    import re
    import time

    from redposture_core.discovery_sources import SourceManifest
    from redposture_core.modules.clickhouse.discover.configuration import collect_configuration
    from redposture_core.modules.clickhouse.discover.findings import FindingStore
    from redposture_core.modules.clickhouse.discover.models import ColumnInventory, TableInventory
    from redposture_core.secret_detection import detector_names

    class Inventory:
        def __iter__(self):
            for index in range(count):
                yield TableInventory("app", f"t{index:05d}")

        def get(self, key):
            assert key == ("system", "tables")
            return SimpleNamespace(
                columns=[
                    ColumnInventory("system", "tables", field, "String", i)
                    for i, field in enumerate(("database", "name", "create_table_query", "engine_full"))
                ],
                inventory_errors=[],
            )

    sizes = []
    dictionary_reads = 0

    def query(sql):
        nonlocal dictionary_reads
        if "FROM system.tables" in sql:
            names = re.findall(r"\('app','(t[0-9]+)'\)", sql)
            assert len(names) == len(set(names))
            sizes.append(len(names))
            return (["app", name, "", ""] for name in names), None
        assert sql == "SELECT database,name FROM system.dictionaries ORDER BY database,name"
        dictionary_reads += 1
        return [], None

    manifest = SourceManifest()
    outcome = collect_configuration(
        Inventory(),
        [],
        query_rows=query,
        findings=FindingStore(),
        manifest=manifest,
        enabled=detector_names(),
        excluded=lambda *_a: False,
        deadline=time.monotonic() + 900,
        cancelled=lambda: False,
    )
    assert not outcome.partial
    assert max(sizes) <= 256 and sum(sizes) == count
    assert len(sizes) == math.ceil(count / 256) and dictionary_reads == 1
    source = next(s for s in manifest.result() if s["id"] == "clickhouse.table_configuration")
    assert source["requested"] == source["read"] == len(sizes) and source["complete"]


def test_resume_reconciliation_keeps_10k_ordinary_locations_on_disk_with_bounded_heap():
    import tracemalloc

    from redposture_core.discovery_spool import SpoolingRecords
    from redposture_core.modules.clickhouse.discover.configuration import content_checkpoint_finding

    locations = SpoolingRecords()
    locations.append({"source_kind": "table_configuration", "database": "app", "table": "stale"})
    for index in range(10_000):
        locations.append({"database": "app", "table": "kept", "column": "payload", "row_offset": index})
    locations.finish()
    old = {
        "value": URI,
        "type": "connection_string",
        "source_kind": "table_configuration",
        "locations": locations,
        "occurrences": 10_001,
        "location_count": 10_001,
    }
    tracemalloc.start()
    try:
        current = content_checkpoint_finding(old)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert current is not None
    assert isinstance(current["locations"], SpoolingRecords)
    assert len(current["locations"]) == current["occurrences"] == 10_000
    assert current["locations"][-1]["row_offset"] == 9999
    assert peak < 4_000_000, f"configuration reconciliation retained {peak} bytes"


def test_untagged_legacy_checkpoint_is_not_reclassified_or_filtered():
    from redposture_core.modules.clickhouse.discover.configuration import content_checkpoint_finding

    old = {
        "value": URI,
        "locations": [{"database": "app", "table": "kept", "column": "payload"}],
        "occurrences": 5,
        "locations_complete": False,
    }
    assert content_checkpoint_finding(old) is old


def test_configuration_place_is_distinct_from_user_column_and_plain_saved_text():
    from redposture_core.modules.clickhouse.actions import _clickhouse_discovery_place, _format_discover_finding_line

    finding = {
        "type": "connection_string",
        "confidence": "high",
        "value": URI,
        "locations": [
            {
                "source_kind": "table_configuration",
                "database": "app",
                "table": "kept",
                "configuration_field": "create_table_query",
                "object_path": "$",
            }
        ],
    }
    assert _clickhouse_discovery_place(finding) == "table_configuration:app.kept/create_table_query$"
    line = _format_discover_finding_line({"host": "qa.invalid", "port": 9000}, finding)
    assert URI in line and 'Place="table_configuration:app.kept/create_table_query$"' in line
    assert "\x1b" not in line and "DiskBackedText" not in line


def test_refresh_keeps_unrelated_source_completeness_and_partial_reasons():
    from copy import deepcopy

    from redposture_core.modules.clickhouse.discover.configuration import refresh_checkpoint_report
    from redposture_core.modules.clickhouse.discover.findings import FindingStore

    content = {
        "id": "clickhouse.table_chunks",
        "implemented": True,
        "requested": 3,
        "read": 2,
        "denied": 1,
        "unsupported": False,
        "complete": False,
    }
    config = {
        "id": "clickhouse.table_configuration",
        "implemented": True,
        "requested": 1,
        "read": 1,
        "denied": 0,
        "unsupported": False,
        "complete": True,
    }
    other_reasons = [
        "partition_catalog:permission_denied",
        "legacy_locations_incomplete",
        "operator:own historical failure",
    ]
    raw = {
        "sources": [content, config],
        "partial_reasons": other_reasons + ["configuration_incomplete"],
        "status": "partial",
        "findings": [],
        "finding_count": 0,
        "occurrence_count": 0,
    }
    before = deepcopy(raw)
    refreshed = refresh_checkpoint_report(raw, FindingStore())
    assert refreshed is not None
    assert refreshed["sources"][0] == content
    assert all(reason in refreshed["partial_reasons"] for reason in other_reasons)
    assert "configuration_refresh_required" in refreshed["partial_reasons"]
    assert refreshed["sources"][1]["requested"] == refreshed["sources"][1]["read"] == 0
    assert refreshed["sources"][1]["complete"] is False
    assert raw == before, "checkpoint ownership reconciliation cannot mutate the historical report input"


def test_removed_tagged_primary_is_replaced_even_without_a_top_level_kind():
    from redposture_core.modules.clickhouse.discover.configuration import content_checkpoint_finding

    removed = {
        "source_kind": "table_configuration",
        "database": "old",
        "table": "cfg",
        "configuration_field": "engine_full",
        "object_path": "$",
    }
    kept = {"database": "app", "table": "ordinary", "column": "payload", "object_path": "$.password", "row_offset": 7}
    raw = {
        "type": "connection_string",
        "confidence": "high",
        "value": URI,
        "database": "old",
        "table": "cfg",
        "configuration_field": "engine_full",
        "object_path": "$",
        "range": {"offset": 0, "limit": 1},
        "locations": [removed, kept],
        "occurrences": 2,
        "location_count": 2,
    }
    current = content_checkpoint_finding(raw)
    assert current is not None and list(current["locations"]) == [kept]
    assert (current["database"], current["table"], current["column"], current["object_path"]) == (
        "app",
        "ordinary",
        "payload",
        "$.password",
    )
    assert "configuration_field" not in current and "range" not in current
    assert current["type"] == "connection_string" and current["confidence"] == "high"


def test_reconciliation_preserves_declared_legacy_uncertainty_without_adding_real_locations():
    from redposture_core.modules.clickhouse.discover.configuration import content_checkpoint_finding
    from redposture_core.modules.clickhouse.discover.findings import FindingStore

    raw = {
        "type": "connection_string",
        "value": URI,
        "source_kind": "table_configuration",
        "locations": [
            {"source_kind": "table_configuration", "database": "old", "table": "cfg"},
            {"database": "app", "table": "ordinary", "column": "payload", "object_path": "$"},
        ],
        "occurrences": 5,
        "location_count": 5,
        "locations_complete": False,
    }
    current = content_checkpoint_finding(raw)
    assert current is not None
    store = FindingStore()
    store.import_finding("uncertain-shared-value", current)
    restored = store["uncertain-shared-value"]
    assert restored["occurrences"] == restored["location_count"] == 1
    assert len(restored["locations"]) == 1 and restored["locations"][0]["database"] == "app"
    assert store.has_incomplete_locations()
    missing = store._db.execute("SELECT legacy_missing FROM findings").fetchone()[0]
    assert missing == 3, "the old missing count remains uncertainty, not fabricated physical occurrences"


def test_config_partial_cause_is_acknowledged_before_next_configuration_rpc():
    from redposture_core.modules.clickhouse.completed_discovery import DiscoveryCheckpoint

    checkpoint = DiscoveryCheckpoint({}, cancelled=lambda: False)
    base = _ReturnedCatalog(malformed_tail=True)
    observed = []

    def query(sql):
        if "FROM system.dictionaries" in sql:
            diagnostics = checkpoint._metadata.get("configuration_diagnostics") or []
            assert "table_configuration:query_error" in diagnostics
            observed.append(True)
        return base(sql)

    try:
        report = run_discovery(
            SimpleNamespace(),
            host="qa.invalid",
            port=9000,
            config=DiscoverConfig(exclusions=("app.excluded",), max_seconds=30),
            query_rows=query,
            completed_checkpoint=checkpoint,
        )
        assert observed and report["status"] == "partial"
    finally:
        checkpoint.close()
