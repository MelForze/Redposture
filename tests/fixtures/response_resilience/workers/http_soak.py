"""Owned loopback HTTP metadata series; executed only by its opt-in supervisor."""

from __future__ import annotations

import gc
import gzip
import json
import os
import resource
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[4]))

from redposture_core.clients.http_session import HttpSessionPool  # noqa: E402

_WARMUP = 32
_MIB = 1024 * 1024


def _fd_count() -> int:
    for directory in ("/proc/self/fd", "/dev/fd"):
        if Path(directory).is_dir():
            return len(os.listdir(directory))
    raise RuntimeError("HTTP soak needs a local FD inventory")


def _current_rss() -> int:
    status = Path("/proc/self/status")
    if status.exists():
        for line in status.read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
        raise RuntimeError("own process has no VmRSS counter")
    if sys.platform == "darwin":
        completed = subprocess.run(
            ["ps", "-o", "rss=", "-p", str(os.getpid())],
            capture_output=True,
            text=True,
            check=True,
            timeout=2,
        )
        return int(completed.stdout.strip()) * 1024
    raise RuntimeError("HTTP soak needs own-process current RSS")


def _rss_highwater() -> int:
    value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(value) * (1 if sys.platform == "darwin" else 1024)


def _fd_identities() -> dict[str, Any]:
    directory = Path("/proc/self/fd") if Path("/proc/self/fd").is_dir() else Path("/dev/fd")
    identities: dict[str, Any] = {}
    for name in sorted(os.listdir(directory), key=int):
        try:
            info = os.fstat(int(name))
        except OSError:
            # Directory enumeration can list its own already-closed descriptor.
            continue
        try:
            target = os.readlink(directory / name)
        except OSError as exc:
            target = f"readlink-unavailable-errno:{exc.errno}"
        identities[name] = {
            "mode": info.st_mode,
            "device": info.st_dev,
            "inode": info.st_ino,
            "rdev": info.st_rdev,
            "target": target,
        }
    return identities


def _snapshot() -> dict[str, Any]:
    return {
        "fd": _fd_count(),
        "fd_identities": _fd_identities(),
        "rss": _current_rss(),
        "rss_highwater": _rss_highwater(),
    }


class _Server(ThreadingHTTPServer):
    # server_close joins owned handler threads, rather than abandoning them.
    daemon_threads = False
    block_on_close = True

    def __init__(self) -> None:
        self.guard = threading.Lock()
        self.handlers_started = 0
        self.handlers_finished = 0
        self.requests_seen = 0
        self.handlers_done = threading.Event()
        super().__init__(("127.0.0.1", 0), _Handler)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        with self.guard:
            self.handlers_started += 1
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self.guard:
                self.handlers_finished += 1
                if self.handlers_started == self.handlers_finished:
                    self.handlers_done.set()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        super().setup()

    def do_GET(self) -> None:
        assert self.path.startswith("/metadata/")
        sequence = int(self.path.removeprefix("/metadata/"))
        expected = {"sequence": sequence, "name": "metadata-π", "count": sequence % 5}
        plain = json.dumps(expected, ensure_ascii=False, separators=(",", ":")).encode()
        compressed = sequence % 2 == 1
        payload = gzip.compress(plain, mtime=0) if compressed else plain
        headers = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\n"
            + f"Content-Length: {len(payload)}\r\n".encode()
            + (b"Content-Encoding: gzip\r\n" if compressed else b"")
            + b"\r\n"
        )
        # One send avoids header/body packet separation and delayed ACK stalls.
        self.connection.sendall(headers + payload)
        with self.server.guard:
            self.server.requests_seen += 1

    def log_message(self, *_args: Any) -> None:
        pass


def _lifecycle(operations: int) -> dict[str, Any]:
    assert __debug__, "HTTP soak requires enabled assertions"
    assert 1024 <= operations <= 16_384
    gc.collect()
    initial = _snapshot()
    initial_threads = len(threading.enumerate())
    server = _Server()
    thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), name="owned-http-soak")
    pool = HttpSessionPool(timeout=2, retries=0, max_idle_per_origin=1)
    thread.start()
    started = time.monotonic()
    base = f"http://127.0.0.1:{server.server_port}"
    samples: list[dict[str, Any]] = []
    warm: dict[str, Any] = {}
    completed = 0
    try:
        for sequence in range(_WARMUP + operations):
            response = pool.request_once(
                "GET", f"{base}/metadata/{sequence}", headers={"Accept-Encoding": "gzip, identity"}
            )
            expected = {"sequence": sequence, "name": "metadata-π", "count": sequence % 5}
            assert (response.status, response.error, response.truncated) == (200, None, False)
            assert response.body == json.dumps(expected, ensure_ascii=False, separators=(",", ":")).encode()
            assert response.json() == expected
            assert not pool._active_sockets
            completed += 1
            if completed == _WARMUP:
                gc.collect()
                warm = _snapshot()
            elif completed > _WARMUP and (completed - _WARMUP) % 128 == 0:
                samples.append(_snapshot())
        stats = pool.stats()
    finally:
        pool.close()
        server.shutdown()
        server.server_close()
        thread.join(2)
    gc.collect()
    final = _snapshot()
    assert completed == _WARMUP + operations
    assert warm and samples
    assert stats == {"connections": 1, "reused": completed - 1, "requests": completed, "retries": 0}
    assert server.requests_seen == completed
    assert server.handlers_started == server.handlers_finished == 1
    assert server.handlers_done.is_set() and not thread.is_alive()
    assert server.socket.fileno() == -1
    assert not pool._connections and not pool._active_sockets and not pool._idle and not pool._retained_claims
    assert len(threading.enumerate()) <= initial_threads
    peak = {key: max(sample[key] for sample in [warm, *samples, final]) for key in ("fd", "rss", "rss_highwater")}
    assert peak["rss"] - warm["rss"] <= 24 * _MIB
    assert final["rss"] - warm["rss"] <= 16 * _MIB
    assert final["rss_highwater"] - warm["rss_highwater"] <= 24 * _MIB
    assert list(Path.cwd().iterdir()) == []
    return {
        "operations": operations,
        "warmup": _WARMUP,
        "completed": completed,
        "stats": stats,
        "initial": initial,
        "warm": warm,
        "sampled_peak": peak,
        "final": final,
        "samples": len(samples),
        "handlers_started": server.handlers_started,
        "handlers_finished": server.handlers_finished,
        "threads_initial": initial_threads,
        "threads_final": len(threading.enumerate()),
        "socket_closed": server.socket.fileno() == -1,
        "owned_pool_empty": not pool._connections and not pool._active_sockets and not pool._idle,
        "temporary_entries": [],
        "elapsed_seconds": time.monotonic() - started,
        "rss_source": "/proc/self/status" if Path("/proc/self/status").exists() else "own-pid ps rss",
        "fd_source": "/proc/self/fd" if Path("/proc/self/fd").is_dir() else "/dev/fd",
    }


def work(operations: int) -> dict[str, Any]:
    # Parent reproduced a stable Darwin resolver socket without HTTP/pool IO.
    # Prime that process-global initialization before either measured lifecycle;
    # retain cold identity evidence and require zero growth from the warm baseline.
    resolver_before = _snapshot()
    resolved_name = socket.getfqdn("127.0.0.1")
    resolver_after = _snapshot()
    first = _lifecycle(operations)
    second = _lifecycle(operations)
    return {
        "resolver_probe": {
            "before": resolver_before,
            "after": resolver_after,
            "result_nonempty": bool(resolved_name),
        },
        "operations_per_lifecycle": operations,
        "lifecycle_count": 2,
        "total_completed": first["completed"] + second["completed"],
        "lifecycles": [first, second],
    }


def _validate_fd_evidence(report: dict[str, Any]) -> None:
    _first, second = report["lifecycles"]
    baseline = report["resolver_probe"]["after"]
    assert second["final"]["fd"] <= baseline["fd"], json.dumps(report, sort_keys=True)
    assert second["final"]["fd_identities"] == baseline["fd_identities"], json.dumps(report)
    for lifecycle in report["lifecycles"]:
        assert lifecycle["final"]["fd"] <= lifecycle["initial"]["fd"], json.dumps(report, sort_keys=True)
        assert lifecycle["final"]["fd_identities"] == lifecycle["initial"]["fd_identities"], json.dumps(report)
        assert lifecycle["sampled_peak"]["fd"] <= lifecycle["warm"]["fd"] + 2, json.dumps(report)


if __name__ == "__main__":
    proof = work(int(sys.argv[1]))
    # Emit both complete lifecycles before strict FD checks, so a RED run still
    # supplies identity evidence to the supervisor.
    print(json.dumps(proof), flush=True)
    _validate_fd_evidence(proof)
