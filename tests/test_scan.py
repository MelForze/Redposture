"""Discovery CLI, coverage, lifecycle, deduplication and output regressions."""

from __future__ import annotations

import json
from io import StringIO
from types import SimpleNamespace

import pytest

from redposture_core import stage_scan as scan
from redposture_core.audit_models import AuditRecord
from redposture_core.cli_args import parse_args
from redposture_core.module_registry import AUDIT_MODULE_NAMES, COMMAND_SPECS_BY_NAME
from redposture_core.stage_runtime import ModuleAuditSpec
from redposture_core.targeting import ScanTargetSpec


def args(*extra):
    value = parse_args(["scan", "-t", "localhost:16379", "--module", "redis", "--no-color", *extra])
    value._proxy_config = None
    return value


def test_registry_and_selection():
    assert set(scan.SCAN_MODULES) == set(AUDIT_MODULE_NAMES) | set(scan.PRODUCT_LABELS) | {"vmware", "wazuh"}
    assert all(name in COMMAND_SPECS_BY_NAME for name in scan.selected_modules("all"))
    assert scan.selected_modules("redis,postgres,REDIS") == ("redis", "postgres")
    with pytest.raises(ValueError):
        scan.selected_modules("redis,no-such-module")
    assert args("--modules", "redis,postgres").modules == "redis,postgres"


def test_clickhouse_logging_is_configured_once_before_any_probe(monkeypatch, capsys):
    from redposture_core.modules.clickhouse import actions

    events = []
    monkeypatch.setattr(actions, "_configure_clickhouse_loggers", lambda: events.append("logging"))

    def probe(job, logger):
        assert events and events[0] == "logging"
        events.append(job[0])
        return _successful_probe(job, logger)

    monkeypatch.setattr(scan, "_probe", probe)
    assert scan.run_scan_stage(args("--module", "clickhouse,redis", "-f", "json"), None) == 0
    assert events == ["logging", "clickhouse", "redis"]
    assert json.loads(capsys.readouterr().out)["checks"] == 2


def test_expected_clickhouse_connection_warning_does_not_leak_traceback(monkeypatch, capsys, caplog):
    import logging

    driver_logger = logging.getLogger("clickhouse_driver.connection")
    monkeypatch.setattr(driver_logger, "handlers", [])
    monkeypatch.setattr(driver_logger, "propagate", True)
    monkeypatch.setattr(driver_logger, "level", logging.WARNING)

    def probe(job, logger):
        try:
            raise ConnectionRefusedError(61, "Connection refused")
        except ConnectionRefusedError:
            driver_logger.warning("Failed to connect", exc_info=True)
        return {**_successful_probe(job, logger), "status": "unverified", "product": None}

    monkeypatch.setattr(scan, "_probe", probe)
    assert scan.run_scan_stage(args("--module", "clickhouse", "-f", "json"), None) == 0
    output = capsys.readouterr()
    assert "Traceback" not in output.out + output.err
    assert not any(record.name == "clickhouse_driver.connection" for record in caplog.records)
    assert json.loads(output.out)["unverified"] == 1


class _Terminal(StringIO):
    def isatty(self):
        return True


def _successful_probe(job, logger):
    module, _, host, port, _ = job
    return {"module": module, "host": host, "port": port, "target": host, "status": "identified", "product": module}


def test_tty_progress_counts_each_probe_even_when_confirmed_alias_is_deduplicated(monkeypatch, tmp_path):
    terminal = _Terminal()
    monkeypatch.setattr(scan.sys, "stdout", terminal)
    monkeypatch.setattr("redposture_core.console.is_console_no_color", lambda: True)
    monkeypatch.delenv("REDPOSTURE_NO_PROGRESS", raising=False)
    targets = tmp_path / "targets"
    targets.write_text("localhost:16379\n127.0.0.1:16379\nlocalhost:16379\n")

    def probe(job, logger):
        return {**_successful_probe(job, logger), "_identity": (job[0], "same-backend")}

    monkeypatch.setattr(scan, "_probe", probe)
    assert scan.run_scan_stage(args("-t", str(targets), "--module", "redis,zabbix"), None) == 0
    text = terminal.getvalue()
    assert "Running redposture against 4 checks" in text
    assert "100%" in text and "(checks:4) (identified:2)" in text
    assert "\x1b" not in text
    assert all("Running redposture" not in line for line in text.splitlines() if "(status:identified)" in line)


def test_interrupted_tty_progress_keeps_actual_percentage_and_stops_refresh(monkeypatch, tmp_path):
    import threading

    terminal = _Terminal()
    monkeypatch.setattr(scan.sys, "stdout", terminal)
    monkeypatch.setattr("redposture_core.console.is_console_no_color", lambda: True)
    monkeypatch.delenv("REDPOSTURE_NO_PROGRESS", raising=False)
    targets = tmp_path / "targets"
    targets.write_text("localhost:16379\n127.0.0.1:16379\n")

    def completed(jobs, worker, children):
        yield None, _successful_probe(next(iter(jobs)), None)
        raise KeyboardInterrupt

    monkeypatch.setattr(scan.BoundedScheduler, "iter_expanding", staticmethod(completed))
    assert scan.run_scan_stage(args("-t", str(targets)), None) == 130
    text = terminal.getvalue()
    assert "50%" in text and "100%" not in text
    assert "Interrupted" in text and "(checks:1)" in text
    assert not any(thread.name == "redposture-scan-progress" for thread in threading.enumerate())


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_tty_progress_stays_out_of_saved_reports(monkeypatch, tmp_path, fmt):
    terminal = _Terminal()
    monkeypatch.setattr(scan.sys, "stdout", terminal)
    monkeypatch.delenv("REDPOSTURE_NO_PROGRESS", raising=False)
    monkeypatch.setattr(scan, "_probe", _successful_probe)
    path = tmp_path / "report"
    assert scan.run_scan_stage(args("-f", fmt, "-o", str(path)), None) == 0
    saved = path.read_text()
    assert "Running redposture" not in saved and "\x1b" not in saved
    assert ("Running redposture" in terminal.getvalue()) == (fmt == "txt")
    if fmt == "json":
        assert json.loads(saved)["checks"] == 1


@pytest.mark.parametrize("module", AUDIT_MODULE_NAMES)
def test_every_stage_builds_plan_and_detect_only(monkeypatch, capsys, module):
    calls = []
    import importlib

    stage = importlib.import_module(f"redposture_core.modules.{module.replace('-', '_')}.stage")

    def forbidden(*_):
        pytest.fail("discovery invoked auth, data, capabilities or RCE")

    def detect(ctx):
        calls.append(ctx)
        assert ctx.run_deep_checks is False
        assert ctx.credential.source == "anonymous"
        return AuditRecord(
            host=ctx.host, port=ctx.port, module=module, service=module, status="confirmed", extra={"version": "1.2.3"}
        )

    spec = ModuleAuditSpec(
        module=module,
        label=module.upper(),
        default_port=16379,
        detect=detect,
        auth=forbidden,
        data=forbidden,
        capabilities=forbidden,
        is_detected=lambda record: record.status == "confirmed",
    )
    monkeypatch.setattr(stage, f"build_{module.replace('-', '_')}_spec", lambda _: spec)
    # This unit isolates one detection phase. Actual complementary UI/backend
    # phases are exercised by the wire-level cohost regressions.
    monkeypatch.setattr(scan.AuditCommandRunner, "_additional_surface_target", lambda *_: None)
    if module == "keeper":
        monkeypatch.setattr(scan, "_readonly_keeper_detection", lambda ctx, _: detect(ctx))
    value = args("--module", module, "-f", "json")
    assert scan.run_scan_stage(value, None) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] is True
    assert report["identified"] == 1
    assert report["results"][0]["version"] == "1.2.3"
    assert len(calls) == 1


def test_duplicates_and_distinct_modules(monkeypatch, tmp_path, capsys):
    targets = tmp_path / "targets"
    targets.write_text("localhost:16379\nlocalhost:16379\n127.0.0.1:16379\n")
    calls = []

    def probe(job, logger):
        module, _, host, port, _ = job
        calls.append((module, host, port))
        return {
            "module": module,
            "host": host,
            "port": port,
            "target": host,
            "status": "identified",
            "product": module,
            "version": "1.2.3",
            "_identity": (module, "proven-shared-backend"),
        }

    monkeypatch.setattr(scan, "_probe", probe)
    value = args("-t", str(targets), "--module", "redis,postgres", "-f", "json")
    assert scan.run_scan_stage(value, None) == 0
    report = json.loads(capsys.readouterr().out)
    assert len(calls) == len(set(calls)) == 4
    assert report["identified"] == len(report["results"]) == 2
    assert {row["module"] for row in report["results"]} == {"redis", "postgres"}
    assert all("_identity" not in row for row in report["results"])


def test_protocol_error_keeps_other_results(monkeypatch, capsys):
    def fail(*_):
        raise OSError("private exception contents")

    monkeypatch.setattr(scan, "_stage_probe", fail)
    assert scan.run_scan_stage(args("-f", "json"), None) == 0
    row = json.loads(capsys.readouterr().out)["results"][0]
    assert row["status"] == "unverified"
    assert row["error"] == "OSError"
    assert "private" not in str(row)


def test_cancel_writes_valid_partial_json(monkeypatch, capsys):
    def completed(*_, **__):
        yield (
            None,
            {
                "module": "redis",
                "host": "localhost",
                "port": 16379,
                "target": "localhost",
                "status": "identified",
                "product": "redis",
                "version": None,
            },
        )
        raise KeyboardInterrupt

    monkeypatch.setattr(scan.BoundedScheduler, "iter_expanding", completed)
    assert scan.run_scan_stage(args("-f", "json"), None) == 130
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] is False
    assert report["identified"] == 1


@pytest.mark.parametrize("fmt", ["txt", "json"])
def test_private_output_no_ansi_no_overwrite(monkeypatch, tmp_path, fmt):
    monkeypatch.setattr(
        scan,
        "_stage_probe",
        lambda *_: {"status": "identified", "product": "Redis", "version": "7.0", "auth_required": False},
    )
    path = tmp_path / "output"
    value = args("-o", str(path), "-f", fmt)
    assert scan.run_scan_stage(value, None) == 0
    assert path.stat().st_mode & 0o777 == 0o600
    payload = path.read_text()
    assert "\x1b" not in payload
    assert "Redis" in payload
    assert scan.run_scan_stage(value, None) == 2
    assert path.read_text() == payload


def test_stage_lifecycle_closed_on_failure(monkeypatch):
    from redposture_core.modules.redis import stage

    closed = []
    spec = ModuleAuditSpec(
        module="redis",
        label="REDIS",
        default_port=16379,
        lifecycle_state_factory=lambda ctx: SimpleNamespace(),
        lifecycle_state_close=lambda state: closed.append(state),
        detect=lambda ctx: (_ for _ in ()).throw(ValueError("bad frame")),
    )
    monkeypatch.setattr(stage, "build_redis_spec", lambda _: spec)
    row = scan._stage_probe("redis", args(), "localhost", 16379, ScanTargetSpec("localhost"), None)
    assert row["status"] != "identified"
    assert len(closed) == 1


@pytest.mark.parametrize("module", tuple(scan.PRODUCT_LABELS))
def test_api_adapters_use_anonymous_context_only(monkeypatch, capsys, module):
    import importlib

    adapter = importlib.import_module(f"redposture_core.inventory_adapters.{module}")
    seen = []

    def inspect(base, pool, *, token):
        seen.append((base, token))
        return {"status": "identified", "product": module, "product_version": "1.2.3"}

    monkeypatch.setattr(adapter, "inspect", inspect)
    assert scan.run_scan_stage(args("--module", module, "-f", "json"), None) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["identified"] == 1
    assert seen == [("http://localhost:16379", None)]


@pytest.mark.parametrize("module", AUDIT_MODULE_NAMES)
def test_scan_preserves_module_default_port_plan(module):
    from redposture_core.stage_spray import _job_targets, _module_runtime_args

    value = args("-t", "127.0.0.1", "--module", module)
    normal = _module_runtime_args(module, value, {})
    discovery = _module_runtime_args(module, value, {})
    discovery.defcreds = False
    assert {(h, p) for h, p, _ in _job_targets(module, normal)} == {
        (h, p) for h, p, _ in _job_targets(module, discovery)
    }


def test_real_http_scan_identifies_grafana_and_rejects_generic_json(capsys):
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    calls = []

    class Handler(BaseHTTPRequestHandler):
        generic = False

        def do_GET(self):
            calls.append((self.command, self.path, self.headers.get("Authorization")))
            status, body = 401, b"{}"
            if self.path == "/api/health":
                status = 200
                body = (
                    b'{"version":"11.2.3","commit":"qa","database":"ok"}'
                    if not self.generic
                    else b'{"version":"11.2.3"}'
                )
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        value = args(
            "-t", f"http://127.0.0.1:{server.server_port}", "--module", "grafana", "-f", "json", "--timeout", "0.5"
        )
        assert scan.run_scan_stage(value, None) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["identified"] == 1
        assert report["results"][0]["version"] == "11.2.3"
        Handler.generic = True
        assert scan.run_scan_stage(value, None) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["identified"] == 0
        assert all(method == "GET" and token is None for method, _, token in calls)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.parametrize("option,value", [("--workers", "0"), ("--retries", "-1"), ("--module", "bad-module")])
def test_invalid_scan_configuration_does_not_probe(monkeypatch, option, value):
    monkeypatch.setattr(scan, "_probe", lambda *_: pytest.fail("invalid configuration reached detector"))
    assert scan.run_scan_stage(args(option, value), None) == 2


def test_text_neutralizes_server_controls_and_unknown_color():
    from io import StringIO

    from redposture_core.console import Console

    row = {
        "module": "redis",
        "host": "localhost",
        "port": 1,
        "status": "unverified",
        "product": "bad\x1b[2J\nname",
        "version": None,
    }
    line = scan._text(row, Console(no_color=True), StringIO())
    assert "\x1b" not in line
    assert line.count("\n") == 1
    assert "status:unverified" in line
    assert "version:" not in line and "auth required:" not in line


@pytest.mark.parametrize("module", ["redis", "postgres"])
def test_native_protocol_scan_without_credentials(module, capsys):
    import socketserver
    import struct
    import threading

    commands = []

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.connection.settimeout(1)
            if module == "postgres":
                while True:
                    header = self.rfile.read(4)
                    if len(header) != 4:
                        return
                    size = struct.unpack("!I", header)[0]
                    if size < 8 or size > 65536:
                        return
                    body = self.rfile.read(size - 4)
                    if body[:4] == struct.pack("!I", 80877103):
                        self.wfile.write(b"N")
                    else:
                        commands.append("startup")
                        self.wfile.write(b"R" + struct.pack("!II", 8, 3))
                        return
            else:
                while True:
                    header = self.rfile.readline()
                    if not header.startswith(b"*"):
                        return
                    count = int(header[1:])
                    parts = []
                    for _ in range(count):
                        size = int(self.rfile.readline()[1:])
                        parts.append(self.rfile.read(size))
                        self.rfile.read(2)
                    command = parts[0].upper()
                    commands.append(command.decode())
                    if command == b"PING":
                        self.wfile.write(b"+PONG\r\n")
                    elif command == b"INFO":
                        info = b"# Server\r\nredis_version:7.2.0\r\narch_bits:64\r\nredis_mode:standalone\r\n"
                        self.wfile.write(b"$" + str(len(info)).encode() + b"\r\n" + info + b"\r\n")
                    elif command == b"DBSIZE":
                        self.wfile.write(b":4\r\n")
                    else:
                        self.wfile.write(b"-ERR unknown command\r\n")

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        value = args(
            "-t", f"127.0.0.1:{server.server_address[1]}", "--module", module, "-f", "json", "--timeout", "0.5"
        )
        assert scan.run_scan_stage(value, None) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["identified"] == 1
        assert report["results"][0]["module"] == module
        assert commands
        assert "AUTH" not in commands
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_vmware_scan_uses_only_service_content_and_closes_pool(monkeypatch, capsys):
    from redposture_core.clients.http_session import HttpResponse

    calls, closed = [], []
    about = "<name>VMware vCenter Server</name><fullName>VMware vCenter Server 8.0.3 build-24022515</fullName><vendor>VMware, Inc.</vendor><version>8.0.3</version><build>24022515</build><apiType>VirtualCenter</apiType><apiVersion>8.0.3.0</apiVersion><productLineId>vpx</productLineId>"
    body = f'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><RetrieveServiceContentResponse xmlns="urn:vim25"><returnval><about>{about}</about></returnval></RetrieveServiceContentResponse></s:Body></s:Envelope>'.encode()

    class Pool:
        def __init__(self, **kwargs):
            pass

        def request_once(self, method, url, **kwargs):
            calls.append((method, url, kwargs["body"]))
            return HttpResponse(200, body, {})

        def close(self):
            closed.append(True)

    monkeypatch.setattr(scan, "HttpSessionPool", Pool)
    assert scan.run_scan_stage(args("--module", "vmware", "-f", "json"), None) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["identified"] == 1
    assert report["results"][0]["product"] == "vmware.vcenter_server"
    assert report["results"][0]["version"] == "8.0.3"
    assert len(calls) == len(closed) == 1
    assert b"RetrieveServiceContent" in calls[0][2]
    assert b"Login" not in calls[0][2]


def test_wazuh_scan_uses_anonymous_identity_only(monkeypatch, capsys):
    from redposture_core import wazuh_live

    def manager(base, pool, username, password):
        assert username is password is None
        return {"status": "identified", "product": "wazuh.manager", "product_version": "4.14.11"}

    monkeypatch.setattr(wazuh_live, "_manager", manager)
    assert scan.run_scan_stage(args("--module", "wazuh", "-f", "json"), None) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["identified"] == 1
    assert report["results"][0]["product"] == "wazuh.manager"


def test_airflow_palette_for_confirmed_and_unknown_states():
    from io import StringIO

    from redposture_core.console import Console

    class Terminal(StringIO):
        def isatty(self):
            return True

    row = {
        "module": "redis",
        "host": "localhost",
        "port": 1,
        "status": "identified",
        "product": "Redis",
        "version": "7.2.0",
        "auth_required": False,
    }
    console, terminal = Console(no_color=False), Terminal()
    line = scan._text(row, console, terminal)
    for value, shade in [
        ("[*]", "cyan"),
        ("Redis", "white"),
        ("auth required:False", "true_red"),
        ("version:7.2.0", "orange"),
    ]:
        assert console._paint(value, shade, terminal) in line
    assert "status:identified" not in line
    console.debug_enabled = True
    assert console._paint("status:identified", "true_red", terminal) in scan._text(row, console, terminal)
    row.update(status="unverified", auth_required=None)
    line = scan._text(row, console, terminal)
    assert console._paint("status:unverified", "orange", terminal) in line
    assert "auth required:" not in line and "version:" not in line


def test_concurrent_detectors_get_independent_runtime_args(monkeypatch):
    value = args()
    seen = []

    def detector(module, ns, host, port, target, logger):
        seen.append(ns.timeout)
        ns.timeout = 99
        return {"status": "unverified", "product": module, "version": None}

    monkeypatch.setattr(scan, "_stage_probe", detector)
    job = ("redis", value, "localhost", 16379, ScanTargetSpec("localhost"))
    scan._probe(job, None)
    scan._probe(job, None)
    assert seen == [3.0, 3.0]
    assert value.timeout == 3.0


@pytest.mark.parametrize("fmt,debug", [("txt", False), ("txt", True), ("json", False)])
def test_unverified_probe_never_masquerades_as_a_found_service(monkeypatch, capsys, fmt, debug):
    monkeypatch.setattr(
        scan,
        "_stage_probe",
        lambda *_: {
            "status": "unverified",
            "product": "redis",
            "version": "8.4.0",
            "auth_required": True,
            "error": "connection_timeout",
        },
    )
    value = args("-f", fmt)
    value.debug = debug
    assert scan.run_scan_stage(value, None) == 0
    output = capsys.readouterr().out
    if fmt == "json":
        report = json.loads(output)
        row = report["results"][0]
        assert row["product"] is row["version"] is row["auth_required"] is None
        assert row["status"] == "unverified"
        assert row["error"] == "connection_timeout"
        assert report["identified"] == 0 and report["unverified"] == 1
    else:
        assert "auth required" not in output and "version:" not in output
        assert "(identified:0) (unverified:1)" in output
        assert ("Probe result" in output) is debug
        assert ("connection_timeout" in output) is debug


def _scan_jobs(count):
    class Plan:
        def __init__(self):
            self.target_count = count

        def iter_target_specs(self):
            for index in range(self.target_count):
                target = ScanTargetSpec(host="127.0.0.1", scheme="http", explicit_port=16379, path=f"/target/{index}")
                yield index, target.host, target.explicit_port, target

    plan = Plan()
    ns = SimpleNamespace(_spray_target_plan=plan, debug=False, _proxy_config=None)
    return ns, plan


def _job_db():
    import sqlite3

    database = sqlite3.connect(":memory:", check_same_thread=False)
    database.execute("CREATE TABLE jobs (key TEXT PRIMARY KEY)")
    return database


@pytest.mark.parametrize("status", ["confirmed", "not_detected", "unverified"])
def test_scan_sync_and_native_stage_projection_parity_includes_port_and_lifecycle(monkeypatch, status):
    import asyncio

    from redposture_core.audit_models import AuditRecord
    from redposture_core.modules.redis import stage as redis_stage

    def sync_hook(_ctx):
        return None

    async def async_hook(_ctx, _http):
        return None

    spec = ModuleAuditSpec(
        module="redis",
        label="Redis",
        default_port=16379,
        detect=sync_hook,
        detect_async=async_hook,
        async_detect_sync_hook=sync_hook,
        is_detected=lambda record: record.status == "confirmed",
    )
    monkeypatch.setattr(redis_stage, "build_redis_spec", lambda _ns: spec)
    record = AuditRecord(
        host="127.0.0.1",
        port=16379,
        module="redis",
        service="redis",
        status=status,
        auth_required=False,
        extra={"version": "7.2.0"},
    )
    outcome = SimpleNamespace(record=record, lifecycle_state=None)
    sync_calls = []

    def sync_detect(self, host, port, target, _debug_emit):
        sync_calls.append((host, port, target.explicit_port))
        return outcome

    async def native_detect(self, host, port, target, _debug_emit):
        sync_calls.append((host, port, target.explicit_port))
        return outcome

    monkeypatch.setattr(scan.AuditCommandRunner, "_run_detect_with_state", sync_detect)
    monkeypatch.setattr(scan.AuditCommandRunner, "_run_async_detect_with_state", native_detect)
    ns, _plan = _scan_jobs(1)
    target = next(ns._spray_target_plan.iter_target_specs())[3]
    job = ("redis", ns, target.host, target.explicit_port, target)
    sync = scan._stage_probe("redis", ns, target.host, target.explicit_port, target, None)
    native = asyncio.run(scan._async_stage_probe(job, None))

    assert sync == native
    assert sync["status"] == (
        "identified" if status == "confirmed" else "unverified" if status == "unverified" else "not_detected"
    )
    assert sync["_identity"]
    assert sync_calls == [("127.0.0.1", 16379, 16379), ("127.0.0.1", 16379, 16379)]


def test_scan_native_guard_preserves_threshold_proxy_and_hook_identity(monkeypatch):
    from dataclasses import replace

    from redposture_core.modules.redis import stage as redis_stage

    def sync_hook(_ctx):
        return None

    async def async_hook(_ctx, _http):
        return None

    valid = ModuleAuditSpec(
        module="redis",
        label="Redis",
        default_port=16379,
        detect=sync_hook,
        detect_async=async_hook,
        async_detect_sync_hook=sync_hook,
    )
    ns, _plan = _scan_jobs(32)
    monkeypatch.setattr(redis_stage, "build_redis_spec", lambda _ns: valid)
    monkeypatch.setattr("redposture_core.async_detection.async_detection_allowed", lambda _ns: True)
    assert scan._native_detection_eligibility("redis", ns, 31) == (False, "below_existing_minimum_target_count")
    assert scan._native_detection_eligibility("redis", ns, 32) == (True, "eligible")

    monkeypatch.setattr("redposture_core.async_detection.async_detection_allowed", lambda _ns: False)
    assert scan._native_detection_eligibility("redis", ns, 32) == (False, "runtime_guard")
    monkeypatch.setattr("redposture_core.async_detection.async_detection_allowed", lambda _ns: True)
    mismatched = replace(
        valid,
        async_detect_sync_hook=lambda ctx: AuditRecord(
            host=ctx.host, port=ctx.port, module="redis", service="redis", status="confirmed"
        ),
    )
    monkeypatch.setattr(redis_stage, "build_redis_spec", lambda _ns: mismatched)
    assert scan._native_detection_eligibility("redis", ns, 32) == (False, "sync_hook_identity_mismatch")


@pytest.mark.parametrize("module", AUDIT_MODULE_NAMES)
def test_scan_real_stage_native_eligibility_matches_its_original_hook(monkeypatch, module):
    import copy

    ns = scan._module_runtime_args(module, args(), {})
    ns.defcreds = False
    ns._spray_capabilities = False
    spec = scan._stage_spec(module, copy.copy(ns))
    monkeypatch.setattr("redposture_core.async_detection.async_detection_allowed", lambda _ns: True)
    eligible, reason = scan._native_detection_eligibility(module, ns, 32)
    expected = spec.detect_async is not None and spec.detect is spec.async_detect_sync_hook
    assert eligible is expected
    assert reason == (
        "eligible" if expected else "no_native_detector" if spec.detect_async is None else "sync_hook_identity_mismatch"
    )


def test_scan_keeper_native_binding_is_readonly_and_matches_sync(monkeypatch):
    import asyncio

    from redposture_core.clients import async_retained_socket
    from redposture_core.modules.keeper import actions as keeper_actions
    from redposture_core.modules.zookeeper import engine

    ns = scan._module_runtime_args("keeper", args(), {})
    ns.defcreds = False
    ns._spray_capabilities = False
    ctx = SimpleNamespace(host="127.0.0.1", port=9181)
    payload = {
        "host": ctx.host,
        "port": ctx.port,
        "status": "confirmed",
        "is_zookeeper": True,
        "is_keeper": True,
        "version": "26.4.1",
    }
    original_detect = engine.detect_zookeeper_implementation
    original_bind = async_retained_socket.with_native_detection
    captured = {}

    def bind(spec, factory, registry):
        captured.update(registry)
        return original_bind(spec, factory, registry)

    monkeypatch.setattr(async_retained_socket, "with_native_detection", bind)
    spec = scan._stage_spec("keeper", ns)
    assert spec.detect is spec.async_detect_sync_hook
    assert original_detect in captured
    assert keeper_actions.probe_ddl_access not in captured
    assert not any("modules.keeper.actions" in function.__module__ for function in captured)

    def no_ddl(*_args, **_kwargs):
        pytest.fail("scan must never probe Keeper DDL")

    monkeypatch.setattr(keeper_actions, "probe_ddl_access", no_ddl)
    monkeypatch.setattr(engine, "detect_zookeeper_implementation", lambda *_: dict(payload))

    async def fingerprint_only(steps, _http, registry):
        assert registry == captured
        call = next(steps)
        assert call.function is engine.detect_zookeeper_implementation
        assert call.args[0] is ctx
        result = call.function(*call.args, **call.kwargs)
        with pytest.raises(StopIteration) as finished:
            steps.send(result)
        return finished.value.value

    monkeypatch.setattr(async_retained_socket, "detect_native", fingerprint_only)
    assert spec.detect is not None and spec.detect_async is not None
    sync = spec.detect(ctx)
    native = asyncio.run(spec.detect_async(ctx, None))
    assert sync == native
    assert sync.module == "keeper" and sync.status == "confirmed"
    assert scan._record_version(sync) == "26.4.1"


def test_scan_native_positive_finishes_inline_while_all_sync_fallback_workers_wait(monkeypatch):
    import asyncio
    import threading
    import time

    ns, plan = _scan_jobs(65)
    monkeypatch.setattr(scan, "_native_detection_eligibility", lambda *_: (True, "eligible"))
    monkeypatch.setattr(
        "redposture_core.async_detection.automatic_detect_concurrency",
        lambda count, **_kwargs: count,
    )
    native_finished = threading.Event()
    fallbacks_started = threading.Event()
    started_fallbacks = 0
    lock = threading.Lock()

    async def detect(job, _logger):
        if job[4].path.endswith("/target/64"):
            deadline = time.monotonic() + 3
            while not fallbacks_started.is_set() and time.monotonic() < deadline:
                await asyncio.sleep(0.005)
            if not fallbacks_started.is_set():
                return {"status": "unverified", "error": "fallback_not_started"}
            return {"status": "identified", "product": "redis", "auth_required": False}
        return None

    def sync_fallback(job, _logger):
        nonlocal started_fallbacks
        with lock:
            started_fallbacks += 1
            if started_fallbacks == 64:
                fallbacks_started.set()
        assert native_finished.wait(5)
        return {"status": "unverified", "product": None}

    original_finish = scan._finish_native_probe

    def finish(job, value, logger):
        if value is not None:
            native_finished.set()
        return original_finish(job, value, logger)

    monkeypatch.setattr(scan, "_async_stage_probe", detect)
    monkeypatch.setattr(scan, "_probe", sync_fallback)
    monkeypatch.setattr(scan, "_finish_native_probe", finish)
    database = _job_db()
    rows = list(scan._module_results("redis", ns, plan, database, None, 64, scan.Console(no_color=True)))
    database.close()

    assert len(rows) == 65
    assert started_fallbacks == 64
    assert fallbacks_started.is_set() and native_finished.is_set()
    assert sum(row[1]["status"] == "identified" for row in rows) == 1


def test_scan_native_none_uses_only_original_sync_hook_and_generator_close_cancels(monkeypatch):
    import asyncio
    import threading

    ns, plan = _scan_jobs(32)
    ns._spray_target_plan.target_count = 2
    monkeypatch.setattr(scan, "_native_detection_eligibility", lambda *_: (True, "eligible"))
    native_calls = []
    sync_calls = []

    async def fallback(_job, _logger):
        native_calls.append("none")
        return None

    monkeypatch.setattr(scan, "_async_stage_probe", fallback)
    monkeypatch.setattr(scan, "_probe", lambda _job, _logger: sync_calls.append("sync") or {"status": "unverified"})
    database = _job_db()
    rows = list(scan._module_results("redis", ns, plan, database, None, 2, scan.Console(no_color=True)))
    database.close()
    assert len(rows) == 2 and native_calls == ["none", "none"] and sync_calls == ["sync", "sync"]

    ns, plan = _scan_jobs(2)
    native_started = threading.Event()
    slow_cancelled = threading.Event()

    async def cancel_detector(job, _logger):
        if job[4].path.endswith("/target/0"):
            while not native_started.is_set():
                await asyncio.sleep(0)
            return {"status": "identified", "product": "redis"}
        native_started.set()
        try:
            await asyncio.sleep(30)
        finally:
            slow_cancelled.set()

    monkeypatch.setattr(scan, "_async_stage_probe", cancel_detector)
    monkeypatch.setattr(scan, "_finish_native_probe", lambda job, value, _logger: value)
    database = _job_db()
    iterator = scan._module_results("redis", ns, plan, database, None, 2, scan.Console(no_color=True))
    assert next(iterator)[1]["status"] == "identified"
    iterator.close()
    assert slow_cancelled.wait(2)
    database.close()


def test_scan_async_exception_becomes_operational_row_and_guard_reason_stays_out_of_json(monkeypatch):
    import asyncio

    from redposture_core.modules.redis import stage as redis_stage

    ns, plan = _scan_jobs(1)
    ns.debug = True
    monkeypatch.setattr(scan, "_native_detection_eligibility", lambda *_: (False, "runtime_guard"))
    monkeypatch.setattr(scan, "_probe", lambda _job, _logger: {"status": "unverified", "product": None})
    debug_lines = []
    console = SimpleNamespace(debug=debug_lines.append)
    database = _job_db()
    rows = list(scan._module_results("redis", ns, plan, database, None, 1, console))
    database.close()
    assert any("reason=runtime_guard" in line for line in debug_lines)
    assert "native_detection_reason" not in rows[0][1]

    def sync_hook(_ctx):
        return None

    async def async_hook(_ctx, _http):
        return None

    spec = ModuleAuditSpec(
        module="redis",
        label="Redis",
        default_port=16379,
        detect=sync_hook,
        detect_async=async_hook,
        async_detect_sync_hook=sync_hook,
    )
    monkeypatch.setattr(redis_stage, "build_redis_spec", lambda _ns: spec)

    async def broken(self, *_args):
        raise OSError("private transport text")

    monkeypatch.setattr(scan.AuditCommandRunner, "_run_async_detect_with_state", broken)
    target = ScanTargetSpec("127.0.0.1", explicit_port=16379)
    row = asyncio.run(scan._async_stage_probe(("redis", ns, "127.0.0.1", 16379, target), None))
    assert row is not None and row["status"] == "unverified" and row["error"] == "OSError"
    assert "private transport text" not in repr(row)


@pytest.mark.parametrize("result", ("ok", "skip", "error"))
def test_scan_does_not_report_skipped_deep_checks_as_detection_errors(result):
    from redposture_core.audit_models import StageTrace

    record = AuditRecord(
        host="localhost",
        port=6379,
        module="redis",
        service="redis",
        status="auth_required",
        auth_required=True,
        stages=[StageTrace(stage_name="capabilities", result=result, error="deep checks disabled")],
    )
    row = scan._stage_probe_result(
        "redis",
        "localhost",
        6379,
        ScanTargetSpec("localhost", explicit_port=6379),
        SimpleNamespace(_is_detected=lambda _: True),
        SimpleNamespace(record=record, lifecycle_state=None),
    )
    assert row["status"] == "identified"
    assert row.get("error") == ("deep checks disabled" if result == "error" else None)


@pytest.mark.parametrize("confirmed", (False, True))
def test_scan_broken_pipe_is_inconclusive_without_service_proof(confirmed):
    record = AuditRecord(
        host="localhost",
        port=6379,
        module="redis",
        service="redis",
        status="fail",
        extra={"error": "[Errno 32] Broken pipe"},
    )
    row = scan._stage_probe_result(
        "redis",
        "localhost",
        6379,
        ScanTargetSpec("localhost", explicit_port=6379),
        SimpleNamespace(_is_detected=lambda _: confirmed),
        SimpleNamespace(record=record, lifecycle_state=None),
    )
    assert row["status"] == ("identified" if confirmed else "unverified")
