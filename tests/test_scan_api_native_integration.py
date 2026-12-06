"""Scan wiring: original API outcomes, exact TLS policy and owned handoffs."""

from __future__ import annotations

import asyncio
import http.client
import io
import json
import threading
from contextlib import closing
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest

from redposture_core import stage_scan as scan
from redposture_core.clients.http_api import HttpResponse
from redposture_core.clients.scan_api_async import API_MODULES, ApiSyncContinuation, NativeApiHttp, inspect_native_api
from redposture_core.http_headers import custom_http_headers
from redposture_core.scan_trace import ScanTraceCollector
from redposture_core.targeting import ScanTargetSpec
from tests.scan_corpus import api_document
from tests.test_scan import args as scan_args
from tests.test_scan_api_native import Native, Sync, response_for
from tests.test_scan_api_native_wire import read_request


def namespace(**options):
    values = dict(timeout=1, retries=2, _proxy_config=None, _scan_continuations=scan._ScanContinuations())
    values.update(options)
    return SimpleNamespace(**values)


class ConfigPool(Sync):
    def __init__(self, respond):
        super().__init__(respond)
        self.closed = False

    def close(self):
        self.closed = True


@pytest.mark.parametrize("module", sorted(API_MODULES))
@pytest.mark.parametrize("scheme", ["http", "https"])
def test_scan_api_native_integration_keeps_original_sweep_and_mounted_request_trace(monkeypatch, module, scheme):
    host, port = "service.test", 8080
    target = ScanTargetSpec(host, path="/mounted")
    ns = namespace()
    context = object()

    def respond(request):
        if urlsplit(request.url).scheme != scheme:
            return HttpResponse(404, b"{}", {})
        return response_for(module, f"{scheme}://{host}:{port}/mounted")(request)

    original = ConfigPool(respond)
    original._target_context = lambda: context
    pools = []

    def config(_ns):
        pool = ConfigPool(respond)
        pool._target_context = lambda: context
        pools.append(pool)
        return pool

    seen = []

    def native_factory(**kwargs):
        seen.append(kwargs)
        client = Native(respond)
        seen.append(client)
        return client

    monkeypatch.setattr(scan, "_api_pool", lambda _ns: original)
    expected = scan._api_probe(module, ns, host, port, target)
    monkeypatch.setattr(scan, "_api_pool", config)
    monkeypatch.setattr(scan, "NativeApiHttp", native_factory)
    actual = asyncio.run(scan._async_api_probe(module, ns, host, port, target))
    assert actual == expected and actual["status"] == "identified"
    assert seen[0] == {"args": ns, "timeout": ns.timeout, "ssl_context": context}
    assert seen[1].sent == original.sent and seen[1].closed == 1
    assert all(pool.closed for pool in pools)
    assert not ns._scan_continuations._pending


@pytest.mark.parametrize("aliases", [False, True])
def test_native_scan_uses_actual_ca_secure_and_client_certificate_context(monkeypatch, aliases, mtls_material):
    ns = namespace(secure=True)
    for primary, alias, filename in (
        ("tls_ca", "ca_file", "ca_cert"),
        ("tls_cert", "cert_file", "client_cert"),
        ("tls_key", "key_file", "client_key"),
    ):
        setattr(ns, alias if aliases else primary, str(mtls_material[filename]))
    with closing(scan._api_pool(ns)) as original:
        expected = original._target_context()
    captured = []

    def native_factory(**kwargs):
        captured.append(kwargs)
        return Native(response_for("ksc", "https://service.test:13299/mounted"))

    monkeypatch.setattr(scan, "NativeApiHttp", native_factory)
    target = ScanTargetSpec("service.test", scheme="https", path="/mounted")
    result = asyncio.run(scan._async_api_probe("ksc", ns, "service.test", 13299, target))
    assert result["status"] == "identified"
    assert captured[0]["ssl_context"] is expected and expected.check_hostname


@pytest.mark.parametrize("module", sorted(API_MODULES))
def test_native_api_keeps_runtime_guards_and_existing_minimum_target_count(module):
    ns = namespace()
    assert scan._native_detection_eligibility(module, ns, 31) == (False, "below_existing_minimum_target_count")
    assert scan._native_detection_eligibility(module, ns, 32) == (True, "eligible")
    ns._proxy_config = object()
    assert scan._native_detection_eligibility(module, ns, 32) == (False, "runtime_guard")


def test_custom_authorization_cannot_be_projected_as_anonymous_in_native_scan(monkeypatch):
    ns = namespace()
    target = ScanTargetSpec("service.test", scheme="http")
    monkeypatch.setattr(scan, "NativeApiHttp", lambda **_: Native(response_for("netbox", "http://service.test:8080")))
    with custom_http_headers([("Authorization", "Bearer fixed-context")]):
        result = asyncio.run(scan._async_api_probe("netbox", ns, "service.test", 8080, target))
    assert result["status"] == "identified" and result["auth_required"] is None
    assert result["auth_source"] == "custom_headers"


def test_queued_scan_continuation_is_disposed_before_any_suffix_or_prefix_network(monkeypatch):
    ns = namespace()
    target = ScanTargetSpec("service.test", scheme="http")
    native = Native(
        response_for("zabbix", "http://service.test:8080"),
        fallback=lambda request: json.loads(request.body or b"{}").get("method") == "host.get",
    )
    monkeypatch.setattr(scan, "NativeApiHttp", lambda **_: native)
    continuation = asyncio.run(scan._async_api_probe("zabbix", ns, "service.test", 8080, target))
    assert isinstance(continuation, ApiSyncContinuation)
    assert continuation in ns._scan_continuations._pending and len(native.sent) == 1
    ns._scan_continuations.close()
    sync = ConfigPool(lambda _: pytest.fail("cancelled continuation sent a request"))
    monkeypatch.setattr(scan, "_api_pool", lambda _: sync)
    row = scan._finish_native_probe(("zabbix", ns, "service.test", 8080, target), continuation, None)
    assert row["status"] == "unverified" and not sync.sent and sync.closed
    assert not continuation.transcript.entries and not ns._scan_continuations._pending


def test_registry_cancel_during_active_finish_never_destroys_or_replays_completed_post():
    paused = threading.Event()
    entered = threading.Event()
    proceed = threading.Event()
    large = b"x" * 200_000
    native = Native(lambda _: HttpResponse(200, large, {}), fallback=lambda request: request.method == "GET")

    def inspect(pool):
        if paused.is_set():
            entered.set()
            assert proceed.wait(2)
        first = pool.request_once(
            "POST",
            "http://service.test/api_jsonrpc.php",
            body=b'{"jsonrpc":"2.0","method":"apiinfo.version","params":[],"id":1}',
            response_size_cap=262144,
        )
        return first.body, pool.request_once("GET", "http://service.test/remaining").body

    continuation = asyncio.run(inspect_native_api("zabbix", "http://service.test", inspect, native))
    assert isinstance(continuation, ApiSyncContinuation)
    archive_path = continuation.transcript._path
    assert archive_path is not None and archive_path.exists()
    registry = scan._ScanContinuations()
    registry.add(continuation)
    sync = ConfigPool(lambda _: HttpResponse(200, b"must-not-send", {}))
    errors = []

    def finish():
        try:
            continuation.finish(sync)
        except Exception as error:
            errors.append(error)

    paused.set()
    worker = threading.Thread(target=finish)
    worker.start()
    try:
        assert entered.wait(2)
        registry.close()
        assert sync.closed and len(continuation.transcript.entries) == 1
    finally:
        proceed.set()
        worker.join(timeout=3)
    assert not worker.is_alive() and errors and "cancelled" in str(errors[0])
    assert not sync.sent and len(native.sent) == 1
    assert not archive_path.exists() and not continuation.transcript.entries


def test_external_command_cancel_is_checked_before_each_unsent_continuation_request():
    event = threading.Event()
    native = Native(
        lambda _: HttpResponse(200, b"complete-prefix", {}), fallback=lambda request: request.method == "GET"
    )

    def inspect(pool):
        first = pool.request_once(
            "POST",
            "http://service.test/api_jsonrpc.php",
            body=b'{"jsonrpc":"2.0","method":"apiinfo.version","params":[],"id":1}',
        )
        second = pool.request_once("GET", "http://service.test/first-suffix")
        return first.body, second.body, pool.request_once("GET", "http://service.test/second-suffix").body

    continuation = asyncio.run(inspect_native_api("zabbix", "http://service.test", inspect, native))
    assert isinstance(continuation, ApiSyncContinuation)

    def respond(_request):
        event.set()
        return HttpResponse(200, b"one-suffix-only", {})

    sync = ConfigPool(respond)
    with pytest.raises(RuntimeError, match="cancelled"):
        continuation.finish(sync, cancel_event=event)
    assert len(native.sent) == len(sync.sent) == 1
    assert sync.sent[0].url.endswith("/first-suffix")
    assert not continuation.transcript.entries


def test_cpu_plan_trace_treats_the_next_request_pause_as_normal_parsing():
    native = Native(lambda _: HttpResponse(200, b"complete", {}))
    collector = ScanTraceCollector()

    def inspect(pool):
        return pool.request_once("GET", "http://service.test/one").body

    with collector.job("netbox"):
        assert asyncio.run(inspect_native_api("netbox", "http://service.test", inspect, native)) == b"complete"
    parsing = collector.snapshot()["modules"]["netbox"]["inspector_parse"]
    assert parsing["count"] == 3 and parsing["outcomes"] == {"ok": 3}


@pytest.mark.parametrize("fallback", [False, True])
def test_native_trace_records_one_actual_exchange_including_same_socket_fallback(fallback):
    async def run():
        seen = []

        async def serve(reader, writer):
            try:
                seen.append(await read_request(reader))
                large = b"X-One: " + b"a" * 40000 + b"\r\nX-Two: " + b"b" * 40000 + b"\r\n" if fallback else b""
                writer.write(b"HTTP/1.1 200 OK\r\n" + large + b"Content-Length: 2\r\nConnection: close\r\n\r\nok")
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/api_jsonrpc.php"
        collector = ScanTraceCollector()
        with collector.job("zabbix"):
            async with server, NativeApiHttp(args=namespace(), timeout=1) as native:
                response = await native.request_once("POST", url, body=b"{}")
                assert response.status == 200 and len(seen) == 1
                assert native.stdlib_fallbacks == int(fallback)
        exchange = collector.snapshot()["modules"]["zabbix"]["http_exchange"]
        assert exchange["count"] == 1 and exchange["outcomes"] == {"ok": 1}

    asyncio.run(run())


def test_scan_integration_same_socket_large_header_post_matches_original_sync_reader():
    async def run():
        seen = []
        handlers = set()

        async def serve(reader, writer):
            task = asyncio.current_task()
            handlers.add(task)
            try:
                raw, body = await read_request(reader)
                method, path, _ = raw.split(b"\r\n", 1)[0].decode().split(" ", 2)
                seen.append((method, path, body))
                status, doc, _ = api_document("zabbix", method, path.removeprefix("/mounted"), body, "", True)
                payload = json.dumps(doc).encode()
                writer.write(
                    f"HTTP/1.1 {status} OK\r\nX-One: ".encode()
                    + b"a" * 40000
                    + b"\r\nX-Two: "
                    + b"b" * 40000
                    + b"\r\nContent-Length: "
                    + str(len(payload)).encode()
                    + b"\r\nConnection: close\r\n\r\n"
                    + payload
                )
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()
                handlers.discard(task)

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        ns = namespace(retries=0)
        target = ScanTargetSpec("127.0.0.1", scheme="http", path="/mounted")
        async with server:
            actual = await scan._async_api_probe("zabbix", ns, "127.0.0.1", port, target)
            native_trace = list(seen)
            seen.clear()
            expected = await asyncio.to_thread(scan._api_probe, "zabbix", ns, "127.0.0.1", port, target)
            assert actual == expected and actual["status"] == "identified"
            assert native_trace == seen and len(seen) == 4
            if handlers:
                await asyncio.gather(*handlers)

    asyncio.run(run())


def test_module_only_api_serializes_40_mounts_of_one_endpoint_and_preserves_every_capture(
    monkeypatch, tmp_path, capsys
):
    targets = tmp_path / "targets.txt"
    expected = {f"http://same.invalid:8080/scope{index:02d}" for index in range(40)}
    targets.write_text("\n".join(sorted(expected)) + "\n" + "\n".join(sorted(expected)[:2]) + "\n")
    active = peak = 0
    seen = []

    async def native(job, _logger):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        try:
            seen.append(job[4].normalized_key)
            await asyncio.sleep(0.001)
            return {"status": "identified", "product": "zabbix", "version": "7.0.32", "auth_required": True}
        finally:
            active -= 1

    monkeypatch.setattr(scan, "_async_stage_probe", native)
    monkeypatch.setattr(
        scan, "_module_results", lambda *_: pytest.fail("eligible API bypassed common origin admission")
    )
    command = scan_args("--module", "zabbix", "-t", str(targets), "-w", "8", "-f", "json")
    assert scan.run_scan_stage(command, None) == 0
    report = json.loads(capsys.readouterr().out)
    assert active == 0 and peak == 1
    assert report["complete"] and report["checks"] == report["identified"] == 40
    assert len(seen) == len(set(seen)) == 40 and set(seen) == expected
    assert len(report["results"]) == 40
    assert {row["target"] for row in report["results"]} == expected
    assert all(row["host"] and row["port"] == 8080 and row["product"] == "zabbix" for row in report["results"])


def test_module_only_api_cancels_active_origin_owner_and_queued_mounts_without_empty_rows(monkeypatch):
    command = namespace(_scan_target_count=40)
    jobs = []
    for index in range(40):
        url = f"http://same.invalid:8080/scope{index:02d}"
        target = ScanTargetSpec(
            "same.invalid", scheme="http", explicit_port=8080, path=f"/scope{index:02d}", normalized_key=url
        )
        jobs.append(("zabbix", command, target.host, 8080, target))
    active = peak = 0
    seen = []
    second_entered = threading.Event()
    cleaned = threading.Event()

    async def native(job, _logger):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        seen.append(job[4].normalized_key)
        try:
            if len(seen) == 1:
                await asyncio.sleep(0)
                return {"status": "identified", "product": "zabbix"}
            second_entered.set()
            await asyncio.Event().wait()
            pytest.fail("cancelled owner unexpectedly resumed")
        finally:
            active -= 1
            if len(seen) > 1:
                cleaned.set()

    monkeypatch.setattr(scan, "_mixed_jobs", lambda *_: iter(jobs))
    monkeypatch.setattr(scan, "_async_stage_probe", native)
    monkeypatch.setattr(
        scan, "_module_results", lambda *_: pytest.fail("eligible API bypassed common origin admission")
    )
    monkeypatch.setattr("redposture_core.async_detection.automatic_detect_concurrency", lambda *_a, **_k: 16)
    stream = scan._scan_results(
        ("zabbix",), {"zabbix": command}, None, None, None, 4, SimpleNamespace(debug=lambda _: None)
    )
    try:
        _, first = next(stream)
        assert first["status"] == "identified" and first["target"] in {job[4].normalized_key for job in jobs}
        assert second_entered.wait(2)
    finally:
        stream.close()
    assert cleaned.wait(2) and active == 0 and peak == 1
    assert len(seen) == len(set(seen)) == 2
    assert not getattr(command, "_scan_http_reuse", None), "single-module checks should not create a cross-module cache"


def test_module_only_api_cannot_reenable_ungated_native_after_ineligible_precheck(monkeypatch, tmp_path, capsys):
    targets = tmp_path / "targets.txt"
    targets.write_text("".join(f"http://same.invalid:8080/scope{index:02d}\n" for index in range(40)))
    eligibility_calls = []
    seen = []

    def eligibility(*_):
        eligibility_calls.append(True)
        # A changing programmatic runtime guard/hook must never promote this
        # selected legacy branch into the old ungated single-module native path.
        return len(eligibility_calls) > 1, "changing-guard-fixture"

    def sync_probe(job, _logger):
        module, _ns, host, port, target = job
        seen.append(target.normalized_key)
        return {
            "module": module,
            "host": host,
            "port": port,
            "target": target.normalized_key,
            "status": "identified",
            "product": module,
        }

    async def no_native(*_):
        pytest.fail("a repeated eligibility check enabled ungated API detection")

    monkeypatch.setattr(scan, "_native_detection_eligibility", eligibility)
    monkeypatch.setattr(scan, "_probe", sync_probe)
    monkeypatch.setattr(scan, "_async_stage_probe", no_native)
    command = scan_args("--module", "zabbix", "-t", str(targets), "-w", "4", "-f", "json")
    assert scan.run_scan_stage(command, None) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["complete"] and report["checks"] == 40
    assert len(seen) == len(set(seen)) == 40 and eligibility_calls


@pytest.mark.parametrize("setting", ["tls_ca", "ca_file", "tls_cert", "cert_file"])
@pytest.mark.parametrize("fault", ["missing", "invalid_pem"])
@pytest.mark.parametrize("scheme", [None, "https"])
def test_unused_broken_tls_config_keeps_http_decision_and_required_https_diagnostics(
    monkeypatch, tmp_path, setting, fault, scheme
):
    bad_file = tmp_path / "not-a-certificate.pem"
    if fault == "invalid_pem":
        bad_file.write_text("This is deliberately not a certificate.\n")
    ns = namespace(**{setting: str(bad_file)})
    host, port = "service.test", 8080
    target = ScanTargetSpec(
        host,
        scheme=scheme,
        explicit_port=port,
        path="/mounted",
        normalized_key=f"{scheme or 'http'}://{host}:{port}/mounted",
    )
    requests = []

    class ResponseSocket:
        def __init__(self, value):
            self.value = value

        def makefile(self, *_):
            return io.BytesIO(self.value)

    class Connection:
        sock = None

        def __init__(self, timeout):
            self.timeout = timeout
            self.payload = b""

        def request(self, method, path, *, body=None, headers=None):
            requests.append((method, path, body, headers))
            status, doc, _ = api_document(
                "ksc", method, urlsplit(path).path.removeprefix("/mounted"), body or b"", "", True
            )
            payload = json.dumps(doc).encode()
            self.payload = (
                f"HTTP/1.1 {status} Result\r\nContent-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
                + payload
            )

        def getresponse(self):
            result = http.client.HTTPResponse(ResponseSocket(self.payload))
            result.begin()
            return result

        def close(self):
            pass

    def new_connection(pool, origin, timeout):
        if origin[0] == "https":
            # Keep the original lazy TLS configuration error, before any
            # network operation; no socket or real endpoint is used here.
            pool._target_context()
            pytest.fail("deliberately broken TLS configuration was accepted")
        return Connection(timeout)

    monkeypatch.setattr(scan.HttpSessionPool, "_new_connection", new_connection)
    monkeypatch.setattr(
        scan, "NativeApiHttp", lambda **_: pytest.fail("native transport constructed before configuration fallback")
    )
    job = ("ksc", ns, host, port, target)
    expected = scan._probe(job, None)
    baseline_requests = list(requests)
    requests.clear()
    native = asyncio.run(scan._async_api_probe("ksc", ns, host, port, target))
    assert native is None and not requests
    actual = scan._finish_native_probe(job, native, None)
    assert actual == expected and requests == baseline_requests
    if scheme is None:
        assert actual["status"] == "identified" and len(requests) == 1
        assert actual["version"] == "17.0.0.3992"
    else:
        assert actual["status"] in {"unverified", "unavailable"} and not requests
        assert actual["diagnostics"]["attempts"] >= 1
        assert actual["error"] and actual["diagnostics"]["last_attempts"][0]["error"]


@pytest.mark.parametrize("guard", [{"_proxy_config": object()}, {"_disable_async_detection": True}])
def test_per_job_guard_is_rechecked_before_shared_reuse_or_configuration(monkeypatch, guard):
    ns = namespace(**guard, _scan_http_reuse=SimpleNamespace(acquire=lambda *_: pytest.fail("reused a guarded client")))
    monkeypatch.setattr(scan, "_api_pool", lambda *_: pytest.fail("guarded native path reached pool setup"))
    target = ScanTargetSpec("127.0.0.1", scheme="http")
    assert asyncio.run(scan._async_api_probe("netbox", ns, "127.0.0.1", 8080, target)) is None
