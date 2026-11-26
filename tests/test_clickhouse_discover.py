from __future__ import annotations

import json
import re
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from redposture_core.cli import parse_args
from redposture_core.modules.clickhouse import actions, policy, stage
from redposture_core.modules.clickhouse.discover import DiscoverConfig, run_discovery
from redposture_core.modules.clickhouse.discover.checkpoint import CheckpointStore
from redposture_core.modules.clickhouse.discover.engine import _scan_rows
from redposture_core.modules.clickhouse.discover.inventory import (
    collect_inventory,
    is_content_type,
    quote_identifier,
    quote_literal,
)
from redposture_core.modules.clickhouse.discover.models import ScanChunk
from redposture_core.modules.clickhouse.discover.reader import build_chunk_query, read_chunk
from redposture_core.scheduler import SharedNestedScheduler
from redposture_core.secret_detection import detector_names, fingerprint, scan_value
from tests.clickhouse_configuration_helpers import returned_configuration_response


class _NativeClient:
    def __init__(self, rows: list[tuple[Any, ...]]) -> None:
        self.rows = rows
        self.queries: list[str] = []

    def execute_iter(self, query: str):
        self.queries.append(query)
        yield from self.rows


def _session(rows: list[tuple[Any, ...]]) -> Any:
    return SimpleNamespace(protocol="native", client=_NativeClient(rows))


def _inventory_query(query: str) -> tuple[list[list[Any]] | None, str | None]:
    configuration = returned_configuration_response(query)
    if configuration is not None:
        return configuration
    if "FROM system.tables" in query:
        return [["app", "events", "MergeTree", "toYYYYMM(ts)", "ts", "ts", 2, 1024]], None
    if "FROM system.columns" in query:
        return [
            ["app", "events", "id", "UInt64", 1, 8, 8],
            ["app", "events", "payload", "String", 2, 128, 256],
            ["app", "events", "labels", "Map(String, String)", 3, 64, 128],
        ], None
    if "FROM system.parts_columns" in query:
        return [
            ["app", "events", "payload", 128, 256],
            ["app", "events", "labels", 64, 128],
        ], None
    if "FROM system.parts" in query:
        return [["app", "events", "202609", 2, 1024, 1, 1]], None
    raise AssertionError(query)


@pytest.mark.parametrize("protocol", ["native", "http"])
def test_clickhouse_discovery_catalog_query_receives_remaining_server_time(protocol: str) -> None:
    observed: list[dict[str, Any]] = []

    class Client:
        def execute(self, _query: str, **kwargs: Any) -> list[tuple[int]]:
            observed.append(kwargs)
            return [(1,)]

        def query(self, _query: str, **kwargs: Any) -> Any:
            observed.append(kwargs)
            return SimpleNamespace(result_rows=[(1,)])

    rows, error = actions._query_rows(
        SimpleNamespace(protocol=protocol, client=Client()), "SELECT 1", max_execution_time=0.25
    )
    assert (rows, error) == ([[1]], None)
    assert observed == [{"settings": {"max_execution_time": 0.25, "timeout_before_checking_execution_speed": 0}}]


def test_clickhouse_chunk_query_uses_remaining_target_deadline() -> None:
    session = _session([("qa_token=abcdefghijklmnopqrst",)])
    report = run_discovery(
        session,
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(max_seconds=0.5, max_query_time=10.0),
        query_rows=_inventory_query,
        started_at=time.monotonic(),
    )
    assert report["status"] == "complete"
    chunk_queries = [query for query in session.client.queries if "max_execution_time=" in query]
    assert chunk_queries
    assert all(float(re.search(r"max_execution_time=([0-9.]+)", query).group(1)) <= 0.5 for query in chunk_queries)
    assert all("timeout_before_checking_execution_speed=0" in query for query in chunk_queries)


def test_detector_engine_handles_nested_json_neutral_column_and_dedup_material() -> None:
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJxYSJ9.c2lnbmF0dXJl"
    value = json.dumps(
        {
            "neutral": {"client_secret": "super-secret-value-123"},
            "headers": {"Authorization": "Bearer " + token},
        }
    )
    matches = scan_value(value)
    assert {match.detector for match in matches} >= {"client_secret", "jwt"}
    jwt = next(match for match in matches if match.detector == "jwt")
    assert jwt.value == token
    assert {"jwt_structure", "bearer_auth"} <= set(jwt.rule_ids)
    assert "bearer_token" in jwt.detector_aliases
    assert any(match.object_path == "$.neutral.client_secret" for match in matches)
    assert fingerprint("same") == fingerprint("same")
    assert any(match.value == "super-secret-value-123" for match in matches)


@pytest.mark.parametrize("legacy_redact_setting", [False, True])
def test_clickhouse_row_scanner_finds_camelcase_secret_key(legacy_redact_setting: bool):
    chunk = ScanChunk("app", "events", ("payload",), "202609", 0, 1)
    coverage = {"app.events.payload": {"rows_scanned": 0, "bytes_scanned": 0}}
    findings: dict[str, dict[str, Any]] = {}
    _scan_rows(
        [['{"service":{"userPassword":"S3cretValue123"}}']],
        chunk,
        findings,
        coverage,
        enabled=detector_names(),
        redact=legacy_redact_setting,
    )
    finding = next(iter(findings.values()))
    assert finding["type"] == "password"
    assert finding["value"] == "S3cretValue123"
    assert "masked_value" not in finding
    assert finding["object_path"] == "$.service.userPassword"


@pytest.mark.parametrize(
    ("type_name", "expected"),
    [
        ("String", True),
        ("Nullable(LowCardinality(String))", True),
        ("Array(FixedString(32))", True),
        ("Map(String, Array(Nullable(String)))", True),
        ("JSON", True),
        ("UInt64", False),
        ("Array(UInt32)", False),
    ],
)
def test_content_type_selection_is_schema_aware(type_name: str, expected: bool) -> None:
    assert is_content_type(type_name) is expected


def test_chunk_query_has_partition_and_resource_settings() -> None:
    query = build_chunk_query(
        ScanChunk("app", "events", ("payload", "labels"), "202609", 10, 5),
        max_query_time=3.0,
        max_query_rows=100,
        max_query_bytes=2048,
        max_memory=4096,
        max_threads=1,
    )
    assert "_partition_id='202609'" in query
    assert "LIMIT 5 OFFSET 10" in query
    assert "max_execution_time=3.0" in query
    assert "max_bytes_to_read=2048" in query
    assert "max_memory_usage=4096" in query
    assert "max_threads=1" in query


def test_native_reader_streams_without_execute_materialization() -> None:
    session = _session([("a",), ("b",)])
    result = read_chunk(session, "SELECT payload")
    assert result.error is None
    assert result.rows == [["a"], ["b"]]
    assert session.client.queries == ["SELECT payload"]


def test_native_reader_stops_at_byte_budget_and_keeps_prefix() -> None:
    class Client:
        consumed = 0
        disconnected = False

        def execute_iter(self, _query: str):
            for value in ("safe", "client_secret=abcdefghijklmnopqrst", "unread"):
                self.consumed += 1
                yield (value,)

        def disconnect(self) -> None:
            self.disconnected = True

    client = Client()
    result = read_chunk(SimpleNamespace(protocol="native", client=client), "SELECT payload", max_bytes=8)
    assert result.rows == [["safe"]]
    assert result.bytes_read == 4
    assert result.error == "discover_max_bytes"
    assert client.consumed == 2
    assert client.disconnected is True


def test_native_reader_checks_target_deadline_between_rows(monkeypatch: pytest.MonkeyPatch) -> None:
    from redposture_core.modules.clickhouse.discover import reader

    clock = [0.0]

    estimate_bytes = reader._estimate_bytes

    def slow_estimate(row):
        size = estimate_bytes(row)
        clock[0] = 2.0
        return size

    class Client:
        consumed = 0

        def execute_iter(self, _query: str):
            self.consumed += 1
            yield ("first",)
            self.consumed += 1
            yield ("unread",)

    monkeypatch.setattr(reader, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    monkeypatch.setattr(reader, "_estimate_bytes", slow_estimate)
    client = Client()
    result = read_chunk(SimpleNamespace(protocol="native", client=client), "SELECT payload", deadline=1.0)
    assert result.rows == [["first"]]
    assert result.error == "discover_time"
    assert client.consumed == 1


def test_native_reader_interrupts_blocked_response_at_target_deadline() -> None:
    interrupted = threading.Event()

    class Socket:
        def shutdown(self, _how: int) -> None:
            interrupted.set()

    class Client:
        connection = SimpleNamespace(socket=Socket())

        def execute_iter(self, _query: str):
            yield ("password=earlysecret",)
            if not interrupted.wait(0.6):
                raise TimeoutError("driver timeout exceeded target deadline")
            raise OSError("response interrupted")

    started = time.monotonic()
    result = read_chunk(SimpleNamespace(protocol="native", client=Client()), "SELECT payload", deadline=started + 0.03)
    assert interrupted.is_set()
    assert time.monotonic() - started < 0.4
    assert result.rows == [["password=earlysecret"]]
    assert result.error == "discover_time"


def test_native_reader_disarms_deadline_after_success() -> None:
    interrupted = threading.Event()
    session = _session([("safe",)])
    session.client.connection = SimpleNamespace(socket=SimpleNamespace(shutdown=lambda _how: interrupted.set()))
    result = read_chunk(session, "SELECT payload", deadline=time.monotonic() + 0.03)
    assert result.error is None
    assert result.rows == [["safe"]]
    assert not interrupted.wait(0.06)


def test_native_catalog_query_interrupts_blocked_response_at_deadline() -> None:
    interrupted = threading.Event()

    class Client:
        connection = SimpleNamespace(socket=SimpleNamespace(shutdown=lambda _how: interrupted.set()))

        def execute(self, _query: str, **_kwargs: Any):
            interrupted.wait(0.6)
            raise OSError("response interrupted")

    started = time.monotonic()
    rows, error = actions._query_rows(
        SimpleNamespace(protocol="native", client=Client()), "SELECT catalog", max_execution_time=0.03
    )
    assert interrupted.is_set()
    assert time.monotonic() - started < 0.4
    assert rows is None
    assert error == "discover_time"


def test_inventory_catalog_sizes_partitions_and_fallbacks() -> None:
    tables, errors = collect_inventory(_inventory_query)
    assert errors == []
    assert tables[0].full_name == "app.events"
    assert tables[0].partitions[0]["partition_id"] == "202609"
    assert tables[0].columns[1].uncompressed_bytes == 256
    assert quote_identifier("odd`name") == "`odd``name`"
    assert quote_literal("a'b") == "'a\\'b'"

    def fallback(query: str):
        if "system.tables" in query:
            return None, "denied"
        if query == "SHOW DATABASES":
            return [["app"]], None
        if query == "SHOW TABLES FROM `app`":
            return [["events"]], None
        if query == "DESCRIBE TABLE `app`.`events`":
            return [["payload", "Nullable(String)"], ["id", "UInt64"]], None
        raise AssertionError(query)

    fallback_tables, fallback_errors = collect_inventory(fallback)
    assert fallback_tables[0].columns[0].type_name == "Nullable(String)"
    assert fallback_errors == ["system.tables: denied"]


def test_inventory_permission_errors_are_preserved_per_catalog() -> None:
    def denied(query: str):
        if "system.tables" in query:
            return [["app", "events", "Memory", "", "", "", None, None]], None
        if "system.columns" in query:
            return None, "columns denied"
        if query.startswith("DESCRIBE"):
            return None, "describe denied"
        if "system.parts_columns" in query:
            return None, "parts columns denied"
        if "system.parts" in query:
            return None, "parts denied"
        raise AssertionError(query)

    tables, errors = collect_inventory(denied)
    assert tables[0].inventory_errors == ["describe denied"]
    assert any("system.columns" in error for error in errors)
    assert any("system.parts_columns" in error for error in errors)
    assert any("system.parts:" in error for error in errors)


def test_reader_http_stream_fallbacks_and_errors() -> None:
    class Stream:
        def __enter__(self):
            return iter([("one",), ("two",)])

        def __exit__(self, *_args):
            return None

    http_stream = SimpleNamespace(protocol="http", client=SimpleNamespace(query_rows_stream=lambda _query: Stream()))
    assert read_chunk(http_stream, "SELECT x").rows == [["one"], ["two"]]

    http_fallback = SimpleNamespace(
        protocol="http",
        client=SimpleNamespace(query=lambda _query: SimpleNamespace(result_rows=[("fallback",)])),
    )
    assert read_chunk(http_fallback, "SELECT x").rows == [["fallback"]]

    native_fallback = SimpleNamespace(
        protocol="native",
        client=SimpleNamespace(execute=lambda _query: [("native",)]),
    )
    assert read_chunk(native_fallback, "SELECT x").rows == [["native"]]

    failing = SimpleNamespace(
        protocol="native",
        client=SimpleNamespace(execute=lambda _query: (_ for _ in ()).throw(RuntimeError("broken"))),
    )
    assert read_chunk(failing, "SELECT x").error == "broken"


def test_discovery_inventory_scan_checkpoint_and_resume(tmp_path: Path) -> None:
    checkpoint = tmp_path / "discover.json"
    secret = "sk_live_1234567890abcdefghijkl"
    session = _session(
        [
            (json.dumps({"client_secret": secret}), {"cookie": "session-id-123456789"}),
            (f"duplicate {secret}", {"neutral": "plain"}),
        ]
    )
    config = DiscoverConfig(checkpoint=checkpoint, chunk_rows=2, detectors=("stripe_key", "generic_secret"))
    report = run_discovery(
        session,
        host="127.0.0.1",
        port=9000,
        config=config,
        query_rows=_inventory_query,
    )
    assert report["status"] == "complete"
    assert report["coverage_percent"] == 100.0
    assert report["tables_scanned"] == 1
    stripe = next(item for item in report["findings"] if item["type"] == "stripe_key")
    assert stripe["occurrences"] == 2
    assert stripe["value"] == secret
    assert "masked_value" not in stripe
    assert checkpoint.exists()
    assert "SELECT `payload`,`labels`" in session.client.queries[0]

    resumed_session = _session([])
    resumed = run_discovery(
        resumed_session,
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(
            checkpoint=checkpoint,
            resume=True,
            chunk_rows=2,
            detectors=("stripe_key", "generic_secret"),
        ),
        query_rows=_inventory_query,
    )
    assert resumed["finding_count"] == report["finding_count"]
    assert resumed_session.client.queries == []


def test_discovery_emits_new_findings_after_each_completed_chunk() -> None:
    values = [("password=first-secret-value",), ("password=second-secret-value",)]

    class OffsetClient:
        def __init__(self) -> None:
            self.queries: list[str] = []

        def execute_iter(self, query: str):
            self.queries.append(query)
            offset = int(re.search(r"OFFSET (\d+)", query).group(1))
            yield values[offset]

    client = OffsetClient()
    emitted: list[tuple[int, int, str]] = []

    def on_chunk(chunk: ScanChunk, findings: list[dict[str, Any]]) -> None:
        emitted.extend((chunk.offset, len(client.queries), str(item["value"])) for item in findings)

    report = run_discovery(
        SimpleNamespace(protocol="native", client=client),
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(chunk_rows=1, redact=False),
        query_rows=_inventory_query,
        on_chunk_findings=on_chunk,
    )
    assert report["status"] == "complete"
    assert emitted == [(0, 1, "first-secret-value"), (1, 2, "second-secret-value")]


def test_portion_budget_continues_current_chunk_without_resume(tmp_path: Path) -> None:
    checkpoint = tmp_path / "budget.json"
    values = [("password=firstsecret",), ("password=secondsecret",)]

    class OffsetClient:
        def execute_iter(self, query: str):
            limit = int(re.search(r"LIMIT (\d+)", query).group(1))
            offset = int(re.search(r"OFFSET (\d+)", query).group(1))
            yield from values[offset : offset + limit]

    session = SimpleNamespace(protocol="native", client=OffsetClient())
    cap = len(values[0][0].encode()) + 3
    first = run_discovery(
        session,
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(checkpoint=checkpoint, chunk_rows=2, max_total_bytes=cap, redact=False),
        query_rows=_inventory_query,
    )
    assert first["status"] == "complete", first
    assert first["bytes_scanned"] > cap
    assert first["partial_reasons"] == []
    assert any(finding["value"] == "firstsecret" for finding in first["findings"])
    assert any(finding["value"] == "secondsecret" for finding in first["findings"])
    state = CheckpointStore(checkpoint, "127.0.0.1:9000", resume=True).target_state()
    assert any(chunk.get("status") == "complete" for chunk in state["chunks"].values())

    second = run_discovery(
        session,
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(checkpoint=checkpoint, resume=True, chunk_rows=2, redact=False),
        query_rows=_inventory_query,
    )
    assert second["status"] == "complete"
    assert any(finding["value"] == "firstsecret" for finding in second["findings"])
    assert any(finding["value"] == "secondsecret" for finding in second["findings"])
    assert second["coverage_percent"] == 100.0


def test_global_time_budget_stops_clickhouse_before_reading_rows() -> None:
    session = _session([("password=secret123",)])
    report = run_discovery(
        session,
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(max_seconds=1e-9),
        query_rows=_inventory_query,
    )
    assert report["status"] == "partial"
    assert report["partial_reasons"] == ["discover_time"]
    assert session.client.queries == []


def test_global_time_budget_includes_target_detection_and_skips_inventory() -> None:
    queries: list[str] = []

    def query_inventory(query: str) -> tuple[list[list[Any]] | None, str | None]:
        queries.append(query)
        return _inventory_query(query)

    report = run_discovery(
        _session([]),
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(max_seconds=0.01),
        query_rows=query_inventory,
        started_at=time.monotonic() - 1,
    )
    assert queries == []
    assert report["status"] == "partial"
    assert report["partial_reasons"] == ["discover_time"]


def test_clickhouse_default_discover_time_includes_target_detection() -> None:
    options = stage._build_clickhouse_host_stage_options(SimpleNamespace(discover=True, discover_time=None))
    calls: list[str] = []

    def query_inventory(query: str) -> tuple[list[list[Any]] | None, str | None]:
        calls.append(query)
        return _inventory_query(query)

    report = run_discovery(
        _session([]),
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(max_seconds=options["discover_max_seconds"]),
        query_rows=query_inventory,
        started_at=time.monotonic() - 901,
    )
    assert calls == []
    assert report["status"] == "partial"
    assert report["partial_reasons"] == ["discover_time"]


def test_global_time_budget_stops_inventory_after_slow_query() -> None:
    queries: list[str] = []

    def query_inventory(query: str) -> tuple[list[list[Any]] | None, str | None]:
        queries.append(query)
        time.sleep(0.02)
        return _inventory_query(query)

    report = run_discovery(
        _session([]),
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(max_seconds=0.01),
        query_rows=query_inventory,
    )
    assert len(queries) == 1
    assert report["status"] == "partial"
    assert report["partial_reasons"] == ["discover_time"]


def test_discovery_uses_four_independent_table_sessions() -> None:
    active = 0
    peak = 0
    lock = threading.Lock()

    class ParallelClient:
        def execute_iter(self, _query: str):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.02)
            with lock:
                active -= 1
            yield ("password=ParallelSecret123",)

    def inventory_query(query: str):
        configuration = returned_configuration_response(query)
        if configuration is not None:
            return configuration
        if "FROM system.tables" in query:
            return [["app", f"table_{index}", "MergeTree", "", "", "", 1, 128] for index in range(8)], None
        if "FROM system.columns" in query:
            return [["app", f"table_{index}", "payload", "String", 1, 128, 128] for index in range(8)], None
        if "FROM system.parts_columns" in query:
            return [["app", f"table_{index}", "payload", 128, 128] for index in range(8)], None
        if "FROM system.parts" in query:
            return [["app", f"table_{index}", "all", 1, 128, 1, 1] for index in range(8)], None
        raise AssertionError(query)

    sessions = tuple(SimpleNamespace(protocol="native", client=ParallelClient()) for _index in range(4))
    scheduler = SharedNestedScheduler(max_workers=8)
    try:
        report = run_discovery(
            sessions[0],
            host="127.0.0.1",
            port=9000,
            config=DiscoverConfig(chunk_rows=1, detectors=("password",)),
            query_rows=inventory_query,
            sessions=sessions,
            nested_scheduler=scheduler,
            scheduler_key=("clickhouse", "target"),
        )
    finally:
        scheduler.close()

    assert report["tables_scanned"] == 8
    assert peak == 4


def test_discovery_parallelizes_independent_chunks_of_one_large_table(monkeypatch: pytest.MonkeyPatch) -> None:
    from redposture_core.modules.clickhouse.discover import engine

    original_build_chunk_query = engine.build_chunk_query

    def assert_detached_columns(chunk: ScanChunk, **kwargs: Any) -> str:
        # Workers must not read the coordinator's live SQLite catalog while
        # it records completed chunks on the same connection.
        assert type(chunk.columns) is tuple
        return original_build_chunk_query(chunk, **kwargs)

    monkeypatch.setattr(engine, "build_chunk_query", assert_detached_columns)
    active = 0
    peak = 0
    lock = threading.Lock()

    class ParallelClient:
        def execute_iter(self, _query: str):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.02)
            with lock:
                active -= 1
            yield ("plain value",)

    def inventory_query(query: str):
        configuration = returned_configuration_response(query)
        if configuration is not None:
            return configuration
        if "FROM system.tables" in query:
            return [["app", "large_table", "MergeTree", "", "", "", 8, 1024]], None
        if "FROM system.columns" in query:
            return [["app", "large_table", "payload", "String", 1, 1024, 1024]], None
        if "FROM system.parts_columns" in query:
            return [["app", "large_table", "payload", 1024, 1024]], None
        if "FROM system.parts" in query:
            return [["app", "large_table", "all", 8, 1024, 1, 1]], None
        raise AssertionError(query)

    sessions = tuple(SimpleNamespace(protocol="native", client=ParallelClient()) for _index in range(4))
    scheduler = SharedNestedScheduler(max_workers=8)
    try:
        report = run_discovery(
            sessions[0],
            host="127.0.0.1",
            port=9000,
            config=DiscoverConfig(chunk_rows=1),
            query_rows=inventory_query,
            sessions=sessions,
            nested_scheduler=scheduler,
            scheduler_key=("clickhouse", "target"),
        )
    finally:
        scheduler.close()

    assert report["tables_scanned"] == 1
    assert report["coverage"]["app.large_table.payload"]["completed_chunks"] == 8
    assert peak == 4


def test_checkpoint_is_target_aware_and_atomic(tmp_path: Path) -> None:
    path = tmp_path / "checkpoint.json"
    first = CheckpointStore(path, "a:1", resume=False)
    first.update(chunk_id="chunk", chunk={"status": "complete"})
    second = CheckpointStore(path, "b:2", resume=False)
    second.update(status="partial")
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert set(payload["targets"]) == {"a:1", "b:2"}
    assert first.is_complete("chunk") is True


@pytest.mark.parametrize(
    "state",
    ["corrupt", ["a", "b"], {"chunks": ["x"]}, {"chunks": "nope"}, {"findings": []}, {"coverage": "bad"}],
)
def test_resume_rejects_structurally_corrupt_checkpoint_without_rewriting(tmp_path: Path, state: object) -> None:
    path = tmp_path / "checkpoint.json"
    content = json.dumps({"schema_version": 1, "targets": {"target:9000": state}})
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match="invalid checkpoint"):
        CheckpointStore(path, "target:9000", resume=True)
    assert path.read_text(encoding="utf-8") == content


def test_resume_can_replace_legacy_null_target_when_updating(tmp_path: Path) -> None:
    path = tmp_path / "checkpoint.json"
    path.write_text(json.dumps({"schema_version": 1, "targets": {"target:9000": None}}), encoding="utf-8")
    store = CheckpointStore(path, "target:9000", resume=True)
    assert store.is_complete("chunk") is False
    store.update(chunk_id="chunk", chunk={"status": "complete"})
    assert store.is_complete("chunk") is True


def test_resource_failure_splits_chunk_without_sampling_or_losing_coverage(tmp_path: Path) -> None:
    class SplitClient:
        def __init__(self) -> None:
            self.queries: list[str] = []

        def execute_iter(self, query: str):
            self.queries.append(query)
            limit = int(re.search(r"LIMIT (\d+)", query).group(1))
            if limit > 1:
                raise RuntimeError("max_execution_time timeout")
            yield ("password=split-secret", {"plain": "value"})

    client = SplitClient()
    report = run_discovery(
        SimpleNamespace(protocol="native", client=client),
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(checkpoint=tmp_path / "split.json", chunk_rows=2, detectors=("password",)),
        query_rows=_inventory_query,
    )
    assert report["status"] == "complete"
    assert report["coverage_percent"] == 100.0
    assert len(client.queries) == 3
    assert all("SAMPLE" not in query.upper() for query in client.queries)


def test_permission_error_is_partial_and_never_reports_full_coverage(tmp_path: Path) -> None:
    class DeniedClient:
        def execute_iter(self, _query: str):
            raise RuntimeError("Not enough privileges. Required grant SELECT")
            yield  # pragma: no cover

    report = run_discovery(
        SimpleNamespace(protocol="native", client=DeniedClient()),
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(checkpoint=tmp_path / "denied.json", chunk_rows=2),
        query_rows=_inventory_query,
    )
    assert report["status"] == "partial"
    assert report["coverage_percent"] < 100.0
    assert report["scan_errors"][0]["kind"] == "permission_denied"


def test_mid_chunk_read_failure_preserves_received_secret_and_partial_checkpoint(tmp_path: Path) -> None:
    class InterruptedClient:
        def execute_iter(self, _query: str):
            yield ("password=EarlierSecret2026", {"plain": "value"})
            raise RuntimeError("network reset after first row")

    report = run_discovery(
        SimpleNamespace(protocol="native", client=InterruptedClient()),
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(checkpoint=tmp_path / "interrupted.json", chunk_rows=2, detectors=("password",)),
        query_rows=_inventory_query,
    )
    assert report["status"] == "partial"
    assert report["findings"]
    assert report["scan_errors"][0]["kind"] == "query_error"


def test_mid_chunk_failure_resume_starts_after_saved_row(tmp_path: Path) -> None:
    queries: list[str] = []

    class InterruptedClient:
        def execute_iter(self, query: str):
            queries.append(query)
            if "OFFSET 0" in query:
                yield ("password=EarlierSecret2026", {"plain": "value"})
                raise RuntimeError("network reset after first row")
            assert "LIMIT 1 OFFSET 1" in query
            yield ("password=LaterSecret2026", {"plain": "value"})

    session = SimpleNamespace(protocol="native", client=InterruptedClient())
    checkpoint = tmp_path / "interrupted-resume.json"
    first = run_discovery(
        session,
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(checkpoint=checkpoint, chunk_rows=2, detectors=("password",)),
        query_rows=_inventory_query,
    )
    assert first["status"] == "partial"
    resumed = run_discovery(
        session,
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(checkpoint=checkpoint, resume=True, chunk_rows=2, detectors=("password",)),
        query_rows=_inventory_query,
    )
    assert resumed["status"] == "complete"
    assert len(resumed["findings"]) == 2
    assert len(queries) == 2


def test_discover_cli_contract_and_validation(tmp_path: Path) -> None:
    checkpoint = tmp_path / "state.json"
    args = parse_args(
        [
            "clickhouse",
            "-t",
            "127.0.0.1",
            "--discover",
            "--resume",
            "--checkpoint",
            str(checkpoint),
            "--discover-exclude",
            "system.*,logs.noisy",
            "--detectors",
            "jwt,private_key",
        ]
    )

    class Console:
        def __init__(self) -> None:
            self.errors: list[str] = []

        def error(self, message: str) -> None:
            self.errors.append(message)

    console = Console()
    assert policy.validate_args(args, console) is None
    assert args.discover_redact is False
    assert set(args.detectors.split(",")) <= set(detector_names())

    invalid = parse_args(["clickhouse", "-t", "127.0.0.1", "--resume"])
    assert policy.validate_args(invalid, console) == 2
    assert "--resume requires --discover" in console.errors[-1]


def test_discover_txt_renderer_does_not_clip_or_use_legacy_mask() -> None:
    long_value = "abcd" + ("x" * 120) + "wxyz"
    record = {
        "host": "127.0.0.1",
        "port": 9000,
        "discover_requested": True,
        "discover_report": {
            "status": "complete",
            "coverage_percent": 100.0,
            "tables_scanned": 1,
            "finding_count": 1,
            "occurrence_count": 2,
            "checkpoint": "state.json",
            "scan_errors": [],
            "findings": [
                {
                    "type": "api_key",
                    "confidence": "high",
                    "masked_value": "abcd...wxyz",
                    "value": long_value,
                    "occurrences": 2,
                    "location_count": 1,
                    "locations": [
                        {"database": "app", "table": "events", "column": "payload", "object_path": "$.token"}
                    ],
                }
            ],
        },
    }
    lines = actions._format_discover_detail_records(record, "txt")
    assert "coverage:100.00%" in lines[-2]
    finding_line = next(line for line in lines if " [!] ApiKey " in line)
    assert lines.index(finding_line) < lines.index(next(line for line in lines if "Discover Secrets (status:" in line))
    assert f'Value="{long_value}"' in finding_line
    assert 'Place="app.events.payload$.token"' in finding_line
    assert "confidence" not in finding_line
    assert "occurrences" not in finding_line
    assert "locations" not in finding_line
    assert actions._format_discover_detail_records(record, "json") == []


def test_discover_txt_renderer_json_escapes_full_value_and_place() -> None:
    record = {
        "host": "127.0.0.1",
        "port": 9000,
        "discover_requested": True,
        "discover_report": {
            "status": "complete",
            "findings": [
                {
                    "type": "password",
                    "value": "full value\nwith\ttabs",
                    "locations": [
                        {
                            "database": "app",
                            "table": "events",
                            "column": "payload",
                            "object_path": "$.secret value",
                        }
                    ],
                }
            ],
        },
    }

    finding_line = next(line for line in actions._format_discover_detail_records(record, "txt") if " [!] Pass " in line)
    assert 'Value="full value\\nwith\\ttabs"' in finding_line
    assert 'Place="app.events.payload$.secret value"' in finding_line
    assert "\n" not in finding_line


def test_clickhouse_discover_finding_payload_is_colored_orange() -> None:
    class _Console:
        def __init__(self) -> None:
            self.lines: list[str] = []

        def _paint(self, text: str, color: str, _stream: object) -> str:
            return f"<{color}>{text}</{color}>"

        def plain(self, line: str) -> None:
            self.lines.append(line)

    console = _Console()
    line = 'CLICKHOUSE\t127.0.0.1\t9000\t [!] ApiKey Value="complete" Place="app.events.token$"'

    assert actions._render_colored_clickhouse_line(console, line) is True
    assert '<orange>ApiKey Value="complete" Place="app.events.token$"</orange>' in console.lines[0]


def _discover_summary_line(*, status: str, coverage: float, findings: int) -> str:
    record = {
        "host": "127.0.0.1",
        "port": 9000,
        "discover_requested": True,
        "discover_report": {
            "status": status,
            "coverage_percent": coverage,
            "tables_scanned": 7,
            "finding_count": findings,
            "occurrence_count": findings * 3,
            "checkpoint": "state.json",
            "findings": [],
            "scan_errors": [],
        },
    }
    return actions._format_discover_detail_records(record, "txt")[0]


def test_discover_summary_places_tables_last() -> None:
    line = _discover_summary_line(status="complete", coverage=100.0, findings=21)
    assert "(status:complete) (coverage:100.00%) (findings:21) (occurrences:63) (tables:7)" in line
    # tables is the final token, occurrences precedes it
    assert line.index("(occurrences:") < line.index("(tables:")


class _ColorConsole:
    def __init__(self) -> None:
        self.lines: list[str] = []

    def _paint(self, text: str, color: str, _stream: object) -> str:
        return f"<{color}>{text}</{color}>"

    def plain(self, line: str) -> None:
        self.lines.append(line)


def test_discover_summary_health_colors_complete_clean() -> None:
    console = _ColorConsole()
    line = _discover_summary_line(status="complete", coverage=100.0, findings=0)
    assert actions._render_colored_clickhouse_line(console, line) is True
    rendered = console.lines[0]
    assert "<white>Discover Secrets (</white>" in rendered
    assert "<bright_green>status:complete</bright_green>" in rendered
    assert "<bright_green>findings:0</bright_green>" in rendered


def test_discover_summary_health_colors_partial_and_findings() -> None:
    console = _ColorConsole()
    line = _discover_summary_line(status="partial", coverage=42.0, findings=21)
    assert actions._render_colored_clickhouse_line(console, line) is True
    rendered = console.lines[0]
    assert "<white>Discover Secrets (</white>" in rendered
    assert "<orange>status:partial</orange>" in rendered
    assert "<true_red>findings:21</true_red>" in rendered


def test_discover_summary_coverage_yellow_band() -> None:
    console = _ColorConsole()
    line = _discover_summary_line(status="partial", coverage=63.5, findings=0)
    assert actions._render_colored_clickhouse_line(console, line) is True
    rendered = console.lines[0]
    assert "<white>Discover Secrets (</white>" in rendered
    assert "<orange>status:partial</orange>" in rendered
    assert "<bright_green>findings:0</bright_green>" in rendered


def test_discovery_without_checkpoint_is_in_memory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    session = _session([("sk_live_1234567890abcdefghijkl",)])
    report = run_discovery(
        session,
        host="127.0.0.1",
        port=9000,
        config=DiscoverConfig(chunk_rows=2, detectors=("stripe_key",)),
        query_rows=_inventory_query,
    )
    assert report["status"] == "complete"
    assert report["checkpoint"] is None
    # No --checkpoint path -> nothing is persisted anywhere.
    assert list(tmp_path.iterdir()) == []


def test_discover_summary_omits_checkpoint_line_when_absent() -> None:
    record = {
        "host": "127.0.0.1",
        "port": 9000,
        "discover_requested": True,
        "discover_report": {
            "status": "complete",
            "coverage_percent": 100.0,
            "tables_scanned": 1,
            "finding_count": 0,
            "occurrence_count": 0,
            "checkpoint": None,
            "findings": [],
            "scan_errors": [],
        },
    }
    lines = actions._format_discover_detail_records(record, "txt")
    assert not any("Checkpoint" in line for line in lines)


def test_discover_summary_shows_checkpoint_line_when_present() -> None:
    record = {
        "host": "127.0.0.1",
        "port": 9000,
        "discover_requested": True,
        "discover_report": {
            "status": "complete",
            "coverage_percent": 100.0,
            "tables_scanned": 1,
            "finding_count": 0,
            "occurrence_count": 0,
            "checkpoint": "state.json",
            "findings": [],
            "scan_errors": [],
        },
    }
    lines = actions._format_discover_detail_records(record, "txt")
    assert any(line.endswith("[*] Checkpoint state.json") for line in lines)


def test_resume_requires_checkpoint() -> None:
    args = parse_args(["clickhouse", "-t", "127.0.0.1", "--discover", "--resume"])

    class _Console:
        def __init__(self) -> None:
            self.errors: list[str] = []

        def error(self, message: str) -> None:
            self.errors.append(message)

    console = _Console()
    assert policy.validate_args(args, console) == 2
    assert "--resume requires --checkpoint" in console.errors[-1]
