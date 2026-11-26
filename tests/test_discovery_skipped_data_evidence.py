"""A skipped backend read cannot turn default empty buffers into completion."""

from __future__ import annotations

import copy
import json

import pytest

from redposture_core.data_discovery import inspect_record, render_discovery

# Real captured-content fields used by each generic fallback consumer.
EMPTY_SOURCES = {
    "docker": {"docker_metadata": {}},
    "rabbitmq": {"rabbitmq_metadata": {}},
    "grafana": {"grafana_metadata": {}},
    "keycloak": {"keycloak_metadata": {}},
    "kafka": {"dump_results": {}},
    "redis": {"key_value_entries": []},
    "etcd": {"key_value_entries": []},
    "consul": {"kv_dump_items": {}},
    "mongodb": {"documents": []},
    "postgres": {"table_dumps": []},
    "zookeeper": {"znode_values": []},
    "keeper": {"znode_values": []},
    "qdrant": {"payload_discovery_items": []},
    "oracle": {"rows": [], "query_rows": []},
    "kubeapi": {"secrets": [], "configmaps": []},
    "jenkins": {"build_logs": [], "job_configs": [], "build_envs": []},
    "vault": {"kv_dump_items": {}},
    "nomad": {"job_specs": []},
    "jupyter": {"notebook_contents": []},
    "spark": {"spark_metadata": {}},
    "yarn": {"app_specs": []},
    "portainer": {"portainer_metadata": {}},
}


def record(module, result, *, detail="deep checks disabled", **extra):
    return {
        "module": module,
        "status": "auth_required",
        "credential_verification_status": "unavailable",
        **copy.deepcopy(EMPTY_SOURCES[module]),
        "stages": [{"stage_name": "data", "result": result, "error": detail}],
        **extra,
    }


@pytest.mark.parametrize("module", EMPTY_SOURCES)
@pytest.mark.parametrize("result", ["skip", "skipped", "error", "partial"])
def test_empty_default_buffers_after_blocked_data_stage_are_unavailable(module, result):
    payload = record(module, result)
    before = copy.deepcopy(payload)
    report = inspect_record(module, payload)
    assert report["status"] == "unavailable"
    assert report["source"] == "access_unverified"
    assert report["bytes_inspected"] == 0
    assert report["findings"] == []
    assert "no_readable_source" in report["partial_reasons"]
    assert any("data_stage_" in reason and "deep checks disabled" in reason for reason in report["partial_reasons"])
    assert payload == before


@pytest.mark.parametrize("module", EMPTY_SOURCES)
def test_successful_empty_backend_read_is_still_complete(module):
    report = inspect_record(module, record(module, "ok", status="valid_credentials", detail=None))
    assert report["status"] == "complete"
    assert report["source"] == "authenticated"
    assert report["findings"] == [] and report["partial_reasons"] == []


@pytest.mark.parametrize("result", ["skip", "error"])
def test_completed_oracle_rows_survive_failed_later_data_stage_with_full_reason(result):
    detail = "owned reader fault: " + "detail " * 400 + "UNTRUNCATED-END"
    value = "owned-prefix-secret!42"
    payload = record(
        "oracle",
        result,
        detail=detail,
        status="valid_credentials",
        rows=[{"schema": "QA", "table": "KNOWN", "row": {"password": value}}],
    )
    report = inspect_record("oracle", payload)
    assert report["status"] == "partial"
    assert report["source"] == "authenticated"
    assert any(reason.endswith(detail) for reason in report["partial_reasons"])
    findings = list(report["findings"])
    assert len(findings) == 1 and findings[0]["value"] == value
    assert findings[0]["object_path"] == "$.table.QA.KNOWN.password"
    raw = json.dumps(report)
    assert "UNTRUNCATED-END" in raw and "\\u001b" not in raw and "object at 0x" not in raw


def test_latest_successful_data_attempt_resolves_an_earlier_failure():
    payload = record("oracle", "error", detail="old failure", status="valid_credentials")
    payload["stages"].append({"stage_name": "data", "result": "ok", "error": None})
    report = inspect_record("oracle", payload)
    assert report["status"] == "complete" and report["partial_reasons"] == []


def test_capability_stage_skip_does_not_invalidate_a_completed_data_read():
    payload = record("oracle", "ok", detail=None, status="valid_credentials")
    payload["stages"].append({"stage_name": "access_capabilities", "result": "skip", "error": "not requested"})
    report = inspect_record("oracle", payload)
    assert report["status"] == "complete" and report["partial_reasons"] == []


def test_cancellation_without_captured_rows_is_partial_and_never_complete():
    report = inspect_record("oracle", record("oracle", "error", detail="cancelled", cancelled=True))
    assert report["status"] == "partial"
    assert report["findings"] == [] and report["bytes_inspected"] == 0
    assert any("cancelled" in reason for reason in report["partial_reasons"])


@pytest.mark.parametrize("result", [None, {}, [], True])
def test_malformed_later_trace_does_not_erase_the_last_explicit_data_failure(result):
    payload = record("oracle", "skip", detail="SDK unavailable")
    payload["stages"].append({"stage_name": "data", "result": result})
    report = inspect_record("oracle", payload)
    assert report["status"] == "unavailable"
    assert any(reason.endswith("SDK unavailable") for reason in report["partial_reasons"])


@pytest.mark.parametrize("output_format", ["json", "txt"])
def test_real_oracle_pipeline_reports_missing_sdk_as_unavailable_without_data_rpc(monkeypatch, tmp_path, output_format):
    from redposture_core.clients import oracle as driver
    from redposture_core.data_discovery import prepare_discovery_request
    from redposture_core.modules.oracle import actions
    from redposture_core.modules.oracle.stage import run_oracle_stage
    from tests.test_stage_oracle import _args

    loads = []

    def missing():
        loads.append("missing SDK")
        raise driver.OracleDependencyError("python-oracledb is required for oracle module; controlled missing SDK")

    monkeypatch.setattr(driver, "_load_oracledb", missing)
    monkeypatch.setattr(
        actions,
        "tns_listener_command",
        lambda *_a, **_k: {"ok": True, "text": "(DESCRIPTION=(ERR=1189))", "error": None},
    )
    monkeypatch.setattr(actions, "_try_probe_target", lambda *_a, **_k: (None, "authentication required"))
    monkeypatch.setattr(actions, "_collect_oracle_data", lambda *_a, **_k: pytest.fail("backend data without SDK"))
    output = tmp_path / ("missing-sdk." + output_format)
    args = _args(
        username="qa",
        password="owned-password",
        protocol="tcp",
        discover=True,
        output=str(output),
        output_format=output_format,
        no_color=True,
    )
    prepare_discovery_request(args)
    run_oracle_stage(args, object())
    raw = output.read_bytes()
    assert loads and b"\x1b" not in raw and b"object at 0x" not in raw
    if output_format == "txt":
        assert b"(status:unavailable)" in raw and b"(findings:0)" in raw
        return
    records = [json.loads(line) for line in output.read_text().splitlines()]
    payload = next(row for row in records if row.get("is_oracle") is True)
    assert loads
    assert payload["credential_verification_status"] == "unavailable"
    assert payload["content_discovery"]["status"] == "unavailable"
    assert payload["content_discovery"]["bytes_inspected"] == 0
    assert payload["content_discovery"]["findings"] == []
    assert any(row["stage_name"] == "data" and row["result"] == "skip" for row in payload["stages"])
    assert b"controlled missing SDK" in raw and b"\x1b" not in raw and b"object at 0x" not in raw


def test_blocked_stage_keeps_full_detail_in_json_and_compact_txt_summary():
    detail = "known read failure " + "detail " * 400 + "FULL-DETAIL-END"
    report = inspect_record("oracle", record("oracle", "error", detail=detail))
    payload = {"host": "qa", "port": 1521, "content_discovery": report}
    lines = render_discovery("oracle", payload)
    assert "FULL-DETAIL-END" in json.dumps(report)
    assert any("data_stage_error" in line for line in lines)
    assert "FULL-DETAIL-END" not in "\n".join(lines)
    assert all(len(line) < 300 and "\x1b" not in line for line in lines)


@pytest.mark.parametrize("result,status", [("skip", "unavailable"), ("error", "unavailable")])
def test_unavailable_summary_uses_airflow_unknown_palette(result, status):
    from redposture_core.modules.oracle.render import _render_colored_oracle_line
    from redposture_core.stage_runtime import _build_colored_emit

    class Console:
        def __init__(self):
            self.calls = []
            self.lines = []

        def _paint(self, value, color, _stream):
            self.calls.append((value, color))
            return value

        def plain(self, value):
            self.lines.append(value)

    report = inspect_record("oracle", record("oracle", result))
    console = Console()
    emit = _build_colored_emit(console, _render_colored_oracle_line)
    for line in render_discovery("oracle", {"host": "qa", "port": 1521, "content_discovery": report}):
        emit(line)
    assert any("status:" + status in value and color == "orange" for value, color in console.calls)
    assert any("findings:0" in value and color == "bright_green" for value, color in console.calls)
    assert "\x1b" not in "\n".join(console.lines)
