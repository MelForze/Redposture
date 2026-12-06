"""Transport availability is separate from product identity, without lost probes."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest

from redposture_core import stage_scan as scan
from redposture_core.audit_models import AuditRecord
from redposture_core.clients.async_http_detect import AsyncDetectionHttp
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.http_session import HttpSessionPool
from redposture_core.console import Console
from redposture_core.detect_diagnostics import HttpDetectionDiagnostics
from redposture_core.detection_steps import run_async_requests, run_requests
from redposture_core.stage_spray import _module_runtime_args
from redposture_core.targeting import ScanTargetSpec
from tests.test_scan import _Terminal, args


def tree():
    yield ("http://target.invalid:8080", "/api/version")
    yield ("https://target.invalid:8080", "/api/version")
    return {"status": "transport_failure", "is_jenkins": False}


@pytest.mark.parametrize("native", (False, True))
def test_detection_retains_each_failed_attempt_with_sync_async_parity(native):
    calls = []

    def send(base, path):
        calls.append(base + path)
        return HttpResponse(0, b"", {}, error="[Errno 61] Connection refused")

    async def send_async(base, path):
        return send(base, path)

    result = asyncio.run(run_async_requests(tree(), send_async)) if native else run_requests(tree(), send)
    evidence = result["detection_diagnostics"]
    assert len(calls) == evidence["attempts"] == 2
    assert evidence["all_unavailable"] is True
    assert [row["endpoint"] for row in evidence["last_attempts"]] == calls
    assert all(row["error"] == "[Errno 61] Connection refused" for row in evidence["last_attempts"])


def test_scan_projection_recovers_airflow_transport_details():
    record = AuditRecord.from_mapping(
        {
            "status": "fail",
            "operational_failure": True,
            "detection": {
                "v1_transport_error": "[Errno 61] Connection refused",
                "v2_transport_error": "[Errno 61] Connection refused",
            },
        },
        module="airflow",
        service="airflow",
    )
    runner = SimpleNamespace(_is_detected=lambda _: False)
    outcome = SimpleNamespace(record=record, lifecycle_state=None)
    row = scan._stage_probe_result("airflow", "target.invalid", 8080, None, runner, outcome)
    row = scan._normalize_probe_row(row)
    assert row["status"] == "unavailable"
    assert row["reason_kind"] == "connection_refused"
    assert "Connection refused" in row["error"]
    assert len(row["diagnostics"]["last_attempts"]) == 2


@pytest.mark.parametrize("error", ("[Errno 61] Connection refused", "connection timed out", "unexpected EOF"))
def test_unavailable_is_never_a_negative_identity_verdict(error):
    row = scan._normalize_probe_row({"status": "unverified", "error": error})
    assert row["status"] == "unavailable"
    assert row["product"] is row["version"] is row["auth_required"] is None


@pytest.mark.parametrize("error", ("http_status_401", "http_status_403", "phase failed", "transport_failure"))
def test_ambiguous_evidence_is_never_invented_as_unavailability(error):
    row = scan._normalize_probe_row({"status": "unverified", "error": error})
    assert row["status"] == "unverified"


def test_a_successful_attempt_prevents_unavailable_even_if_last_attempt_failed():
    replies = iter((HttpResponse(401, b"", {}), HttpResponse(0, b"", {}, error="timed out")))
    result = run_requests(tree(), lambda *_: next(replies))
    row = scan._normalize_probe_row({"status": "unverified", "diagnostics": result["detection_diagnostics"]})
    assert row["status"] == "unverified"
    assert row["diagnostics"]["all_unavailable"] is False


def test_diagnostics_are_bounded_and_do_not_lose_an_earlier_completed_attempt():
    evidence = HttpDetectionDiagnostics()
    evidence.observe("http://user:pass@target.invalid/api?token=secret", HttpResponse(401, b"sensitive body", {}))
    for _ in range(50):
        evidence.observe("https://target.invalid/api", HttpResponse(0, b"", {}, error="timed out"))
    payload = evidence.payload()
    assert payload["attempts"] == 51 and payload["dropped_attempts"] == 43
    assert len(payload["last_attempts"]) == 8 and payload["all_unavailable"] is False
    assert "sensitive body" not in repr(payload)
    assert "user:pass" not in repr(payload) and "token=secret" not in repr(payload)


@pytest.mark.parametrize("native", (False, True))
def test_cancellation_closes_the_original_decision_tree(native):
    closed = []

    def steps():
        try:
            yield ("http://target.invalid", "/api")
        finally:
            closed.append(True)

    def send(*_):
        raise KeyboardInterrupt

    async def send_async(*_):
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError if native else KeyboardInterrupt):
        if native:
            asyncio.run(run_async_requests(steps(), send_async))
        else:
            run_requests(steps(), send)
    assert closed == [True]


@pytest.mark.parametrize("module", ("jenkins", "keycloak", "nomad", "portainer", "spark", "yarn", "jupyter", "vault"))
@pytest.mark.parametrize("native", (False, True))
def test_legacy_http_detectors_keep_original_failure_in_both_paths(monkeypatch, module, native):
    calls = []

    def respond(method, url, **_):
        calls.append((method, url))
        return HttpResponse(0, b"", {}, error="[Errno 61] Connection refused", request_url=url, final_url=url)

    monkeypatch.setattr(HttpSessionPool, "request", lambda _, *a, **k: respond(*a, **k))
    monkeypatch.setattr(HttpSessionPool, "request_once", lambda _, *a, **k: respond(*a, **k))

    async def get(_, url, **kwargs):
        return respond("GET", url, **kwargs)

    monkeypatch.setattr(AsyncDetectionHttp, "get", get)
    ns = _module_runtime_args(module, args("--module", module), {})
    target = ScanTargetSpec("service.test", explicit_port=18080)
    job = (module, ns, "service.test", 18080, target)
    row = asyncio.run(scan._async_stage_probe(job, None)) if native else scan._stage_probe(*job, None)
    assert row is not None, module
    row = scan._normalize_probe_row(row)
    assert row["status"] == "unavailable", row
    assert row["reason_kind"] == "connection_refused", row
    evidence = row["diagnostics"]
    assert evidence["attempts"] == len(calls) > 0
    assert evidence["all_unavailable"] is True
    assert all(item["error"] == "[Errno 61] Connection refused" for item in evidence["last_attempts"])


def test_native_clickhouse_keeps_errno_in_driver_error():
    from redposture_core.clients.async_clickhouse_detect import NativeClickHouseIO
    from redposture_core.modules.clickhouse import actions

    connection = SimpleNamespace(_format_connection_error=lambda exc, host, port: f"{exc.strerror} ({host}:{port})")
    error = OSError(61, "Connect call failed ('127.0.0.1', 9000)")
    wrapped = NativeClickHouseIO._connect_error(error, connection, "127.0.0.1", 9000)
    assert "[Errno 61]" in str(wrapped)
    assert actions._classify_clickhouse_exception(wrapped, "native").retryable is True
    row = scan._normalize_probe_row({"status": "unverified", "error": str(wrapped)})
    assert row["status"] == "unavailable" and row["reason_kind"] == "connection_refused"


def test_unavailable_output_uses_airflow_unknown_palette(monkeypatch):
    monkeypatch.setattr("redposture_core.console.is_console_no_color", lambda: False)
    row = {
        "module": "redis",
        "host": "target.invalid",
        "port": 6379,
        "status": "unavailable",
        "error": "Connection refused",
    }
    terminal = _Terminal()
    console = Console(debug=True, no_color=False)
    line = scan._text(row, console, terminal)
    assert console._paint("REDIS", "blue", terminal) in line
    assert console._paint("status:unavailable", "orange", terminal) in line
    assert console._paint("reason:Connection refused", "orange", terminal) in line
    plain = scan._text(row, Console(debug=True, no_color=True), terminal)
    assert "\x1b" not in plain and "(status:unavailable)" in plain


@pytest.mark.parametrize("fmt", ("json", "txt"))
def test_saved_unavailable_results_have_exact_separate_counts_without_ansi(monkeypatch, tmp_path, fmt):
    path = tmp_path / ("scan." + fmt)

    def probe(job, _):
        return {
            "module": job[0],
            "host": job[2],
            "port": job[3],
            "target": job[2],
            "status": "unavailable",
            "reason_kind": "connection_refused",
            "error": "Connection refused",
        }

    monkeypatch.setattr(scan, "_probe", probe)
    assert scan.run_scan_stage(args("--debug", "-f", fmt, "-o", str(path)), None) == 0
    saved = path.read_text()
    assert "\x1b" not in saved
    if fmt == "json":
        report = json.loads(saved)
        assert report["checks"] == report["unavailable"] == 1
        assert report["identified"] == report["unverified"] == 0
        assert report["results"][0]["reason_kind"] == "connection_refused"
    else:
        assert "(unverified:0) (unavailable:1)" in saved
        assert "(status:unavailable)" in saved


@pytest.mark.parametrize("unavailable", (False, True))
def test_summary_colors_unavailable_zero_and_nonzero_as_unknown_not_denial(monkeypatch, unavailable):
    terminal = _Terminal()
    monkeypatch.setattr(scan.sys, "stdout", terminal)
    monkeypatch.setattr("redposture_core.console.is_console_no_color", lambda: False)

    def probe(job, _):
        return {
            "module": job[0],
            "host": job[2],
            "port": job[3],
            "target": job[2],
            "status": "unavailable" if unavailable else "identified",
            "product": "redis",
        }

    monkeypatch.setattr(scan, "_probe", probe)
    namespace = args()
    namespace.no_color = False
    assert scan.run_scan_stage(namespace, None) == 0
    console = Console(no_color=False)
    text = terminal.getvalue()
    expected = console._paint(f"unavailable:{int(unavailable)}", "orange" if unavailable else "bright_green", terminal)
    assert expected in text
    assert console._paint("SCAN", "blue", terminal) in text


@pytest.mark.parametrize(
    "status,error,category", [(0, "[Errno 61] Connection refused", "connection_refused"), (403, None, "access_denied")]
)
def test_debug_exposes_each_concrete_api_diagnostic_without_response_bodies(status, error, category):
    row = {
        "module": "awx",
        "host": "target.invalid",
        "port": 443,
        "status": "unverified",
        "error": "transport_failure",
        "diagnostics": {
            "last_attempts": [
                {
                    "endpoint": "https://target.invalid/api/",
                    "http_status": status,
                    "error": error,
                    "category": category,
                    "body": "must-not-be-rendered",
                }
            ]
        },
    }
    line = scan._text(row, Console(debug=True, no_color=True), _Terminal())
    assert "https://target.invalid/api/" in line
    assert f"HTTP:{status}" in line
    assert (error or category) in line
    assert "must-not-be-rendered" not in line and "\x1b" not in line
    quiet = scan._text(row, Console(debug=False, no_color=True), _Terminal())
    assert "https://target.invalid/api/" not in quiet
