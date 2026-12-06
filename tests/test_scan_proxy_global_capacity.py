"""A globally limited tunnel is a different contract from one target at a time.

The measurement runner is opt-in. It compares 32 logical checks, not 32 physical
hosts: eight origins × four detectors. It reports exact losses rather than
silently compensating with retries, a dynamic regulator or global serialization.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from tests.scan_corpus import corpus_peer
from tests.test_proxy_end_to_end import _running, _TunnelProxy
from tests.test_scan_accuracy import ROOT, _scan_command

PRODUCTS = ("redis", "grafana", "qdrant", "proxmox")


class GlobalCapacityProxy(_TunnelProxy):
    """One shared semaphore across every upstream origin, not one per target."""

    daemon_threads = False
    block_on_close = True
    request_queue_size = 128

    def __init__(self, *, capacity: int, admission_timeout: float = 0.01):
        if capacity < 1 or admission_timeout < 0:
            raise ValueError("invalid fixture proxy capacity")
        super().__init__("socks5h")
        self.admission = threading.Semaphore(capacity)
        self.admission_timeout = admission_timeout
        self.active = self.peak = self.rejected = self.accepted = 0

    def process_request_thread(self, request, client_address):
        if not self.admission.acquire(timeout=self.admission_timeout):
            with self.lock:
                self.rejected += 1
            self.shutdown_request(request)
            return
        with self.lock:
            self.accepted += 1
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self.lock:
                self.active -= 1
            self.admission.release()

    def snapshot(self):
        with self.lock:
            return {
                "accepted": self.accepted,
                "rejected": self.rejected,
                "peak_active": self.peak,
                "active": self.active,
                "requested_hosts": list(self.requested_hosts),
            }


def _rows(report: Any) -> list[dict[str, Any]]:
    if isinstance(report, list):
        return [row for row in report if isinstance(row, dict)]
    if isinstance(report, dict):
        for field in ("results", "records"):
            if isinstance(report.get(field), list):
                return _rows(report[field])
        return [report]
    return []


def _found(report: Any, module: str | None) -> list[tuple[str, str, int]]:
    found = []
    for row in _rows(report):
        if row.get("check_kind") == "complementary":
            continue
        product = module or row.get("module")
        extra = row.get("extra") if isinstance(row.get("extra"), dict) else {}
        identity = row.get("is_" + str(product), extra.get("is_" + str(product)))
        if not (
            identity is True
            or (product == "netbox" and row.get("status") == "identified")
            or (module is None and row.get("status") == "identified")
        ):
            continue
        found.append((str(product), str(row.get("host")), int(row["port"])))
    return found


def _delta(expected, observed):
    counter = Counter(observed)
    actual = set(counter)
    return {
        "found": sorted(actual),
        "missing": sorted(set(expected) - actual),
        "extra": sorted(actual - set(expected)),
        "duplicates": sorted((key, count) for key, count in counter.items() if count > 1),
    }


def _command(command, destination):
    started = time.monotonic()
    process = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=180)
    destination.with_suffix(".stdout").write_text(process.stdout)
    destination.with_suffix(".stderr").write_text(process.stderr)
    if process.returncode not in {0, 1}:
        raise AssertionError((process.returncode, process.stderr[-1500:], process.stdout[-1500:]))
    assert "Traceback (most recent call last)" not in process.stderr + process.stdout
    try:
        report = json.loads(process.stdout)
    except json.JSONDecodeError:
        # Audit modules stream one JSON record per line and can exit 1 when
        # every target is operationally inconclusive. Keep that failure as
        # measurement data; it is not a successful identity quality result.
        report = [json.loads(line) for line in process.stdout.splitlines() if line.strip()]
    if process.returncode == 1:
        assert any(
            row.get("type") == "summary"
            and row.get("status") in {"inconclusive", "partial"}
            and row.get("processed_targets") == row.get("requested_targets")
            for row in _rows(report)
        )
    destination.with_suffix(".exit.json").write_text(json.dumps({"exit": process.returncode}))
    destination.with_suffix(".json").write_text(json.dumps(report, indent=2))
    return report, time.monotonic() - started


def _peer_targets(peers):
    # These names are resolved only by the fixture SOCKS gateway. A direct
    # connection cannot reach a positive by resolving the local target list.
    names = {peer.port: f"origin-{index}.scan.invalid" for index, peer in enumerate(peers)}
    return (
        [peer.target.replace("127.0.0.1", names[peer.port]) for peer in peers],
        {(peer.module, names[peer.port], peer.port) for peer in peers},
        {(names[peer.port], peer.port) for peer in peers},
    )


def run_capacity_model(
    output: Path, *, capacity: int, response_delay: float = 0.04, workers: int = 4
) -> dict[str, Any]:
    if workers < 1:
        raise ValueError("workers must be positive")
    output.mkdir(parents=True, exist_ok=True)
    with ExitStack() as stack:
        peers = [
            stack.enter_context(corpus_peer(product, realistic_foreign=True, response_delay=response_delay))
            for product in PRODUCTS
            for _ in range(2)
        ]
        targets, expected, allowed_routes = _peer_targets(peers)
        source = output / "targets.txt"
        source.write_text("\n".join(targets) + "\n")
        result: dict[str, Any] = {
            "kind": "wire_mocks_not_real_products",
            "logical_checks": len(peers) * len(PRODUCTS),
            "origins": len(peers),
            "proxy_capacity": capacity,
            "response_delay": response_delay,
            "workers": workers,
            "expected": sorted(expected),
            "modes": {},
        }
        for mode in ("legacy_modules", "scan"):
            for peer in peers:
                peer.requests.clear()
            proxy = GlobalCapacityProxy(capacity=capacity)
            with _running(proxy):
                endpoint = f"socks5h://127.0.0.1:{proxy.server_address[1]}"
                extra = ["--proxy", endpoint]
                observed = []
                wall = 0.0
                if mode == "scan":
                    command = _scan_command(str(source), ",".join(PRODUCTS), extra)
                    command[command.index("--workers") + 1] = str(workers)
                    report, wall = _command(command, output / "scan")
                    assert report["checks"] == 32 and report["complete"] is True
                    observed = _found(report, None)
                else:
                    for product in PRODUCTS:
                        command = [
                            sys.executable,
                            "redposture.py",
                            product,
                            "-t",
                            str(source),
                            "--timeout",
                            "0.5",
                            "--workers",
                            str(workers),
                            "--retries",
                            "0",
                            "-f",
                            "json",
                            "--no-color",
                            *extra,
                        ]
                        report, elapsed = _command(command, output / ("legacy-" + product))
                        wall += elapsed
                        observed.extend(_found(report, product))
            network = proxy.snapshot()
            seen_routes = {tuple(route) for route in network["requested_hosts"]}
            assert seen_routes <= allowed_routes, "proxy cannot contact an undeclared origin"
            assert network["active"] == 0 and network["peak_active"] <= capacity
            methods = Counter(method for peer in peers for method, _, _, _ in peer.requests)
            request_paths = Counter(
                (peer.module, method, path) for peer in peers for method, path, _, _ in peer.requests
            )
            result["modes"][mode] = {
                **_delta(expected, observed),
                "wall_seconds": wall,
                "network": network,
                "method_counts": dict(methods),
                "route_counts": [[*route, count] for route, count in sorted(request_paths.items())],
                "origins_without_proxy_route": sorted(allowed_routes - seen_routes),
            }
        legacy, scan = (result["modes"][mode] for mode in ("legacy_modules", "scan"))
        result["scan_missing_relative_to_legacy"] = sorted(
            set(map(tuple, legacy["found"])) - set(map(tuple, scan["found"]))
        )
        result["complete_quality"] = all(
            not result["modes"][mode][field]
            for mode in result["modes"]
            for field in ("missing", "extra", "duplicates", "origins_without_proxy_route")
        )
        (output / "result.json").write_text(json.dumps(result, indent=2))
        return result


def test_exact_expected_labels_do_not_depend_on_the_classifier():
    expected = {("redis", "127.0.0.1", 1), ("netbox", "127.0.0.1", 2)}
    result = _delta(expected, [("redis", "127.0.0.1", 1), ("redis", "127.0.0.1", 1), ("grafana", "127.0.0.1", 9)])
    assert result["missing"] == [("netbox", "127.0.0.1", 2)]
    assert result["extra"] == [("grafana", "127.0.0.1", 9)]
    assert result["duplicates"] == [(("redis", "127.0.0.1", 1), 2)]


def test_legacy_and_scan_identity_projection_preserves_host_module_and_port():
    assert _found([{"is_redis": True, "host": "127.0.0.1", "port": 1}], "redis") == [("redis", "127.0.0.1", 1)]
    assert _found(
        {
            "results": [
                {"status": "identified", "module": "redis", "host": "127.0.0.1", "port": 1},
                {"status": "unverified", "module": "netbox", "host": "127.0.0.1", "port": 2},
            ]
        },
        None,
    ) == [("redis", "127.0.0.1", 1)]


def test_model_target_names_cannot_fall_back_to_direct_loopback():
    from tests.scan_corpus import Peer

    peers = [Peer("redis", 12345, [], "http", ""), Peer("grafana", 12346, [], "http", "")]
    targets, expected, routes = _peer_targets(peers)
    assert targets == ["origin-0.scan.invalid:12345", "http://origin-1.scan.invalid:12346"]
    assert routes == {("origin-0.scan.invalid", 12345), ("origin-1.scan.invalid", 12346)}
    assert expected == {("redis", "origin-0.scan.invalid", 12345), ("grafana", "origin-1.scan.invalid", 12346)}


def test_measurement_parser_preserves_partial_ndjson_and_exit_without_claiming_quality(monkeypatch, tmp_path):
    row = {"module": "redis", "host": "origin.scan.invalid", "port": 6379, "is_redis": False, "status": "fail"}
    summary = {"type": "summary", "status": "partial", "processed_targets": 1, "requested_targets": 1}
    stdout = json.dumps(row) + "\n" + json.dumps(summary) + "\n"
    monkeypatch.setattr(subprocess, "run", lambda *_a, **_kw: subprocess.CompletedProcess([], 1, stdout, ""))
    report, _ = _command(["QA-only-fake"], tmp_path / "measurement")
    assert report == [row, summary] and _found(report, "redis") == []
    assert json.loads((tmp_path / "measurement.exit.json").read_text()) == {"exit": 1}
