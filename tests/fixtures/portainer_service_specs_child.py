"""Actual Portainer runner size/SIGINT model; raw HTTP scheduling is controlled."""

from __future__ import annotations

import gc
import hashlib
import json
import os
import resource
import subprocess
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

ROOT = next(path for path in Path(__file__).resolve().parents if (path / "redposture.py").is_file())
sys.path.insert(0, str(ROOT))

from redposture_core import web_panels  # noqa: E402
from redposture_core.cli_args import parse_args  # noqa: E402
from redposture_core.clients import http_session  # noqa: E402
from redposture_core.clients.http_api import HttpResponse  # noqa: E402
from redposture_core.console import set_console_no_color  # noqa: E402
from redposture_core.discovery_occurrences import OccurrenceRegistry  # noqa: E402
from redposture_core.discovery_values import DiskBackedText  # noqa: E402
from redposture_core.modules.portainer import completed_discovery, execution, service_specs, stage  # noqa: E402
from redposture_core.stage_runtime import AuditCommandRunner  # noqa: E402

os.umask(0o077)
OUT = Path(sys.argv[1])
MODE, FORMAT, SHAPE = sys.argv[2:5]
SIZE = int(sys.argv[5]) * 1_000_000
assert MODE in {"normal", "sigint"} and FORMAT in {"txt", "json"} and SHAPE in {"value", "catalogue"}
assert SIZE in {10_000_000, 100_000_000}
OUT.mkdir(parents=True, exist_ok=True)
SECRET = "qa-model-service-only!42"
PLACE = (
    "$.portainer/environment/2/services[0].Spec.Labels.dsn"
    if SHAPE == "value"
    else "$.portainer/environment/2/services[0].Spec.TaskTemplate.ContainerSpec.Env[0]"
)
LOCK = threading.Lock()
DONE = threading.Event()
POOLS = []
WIRE_BYTES = 0
STARTED = time.perf_counter()
FIRST_COMMIT = None
FIRST_ACK = None


def current_rss():
    # ps reports this process's resident set in KiB on macOS and Linux.
    result = subprocess.run(["ps", "-o", "rss=", "-p", str(os.getpid())], capture_output=True, text=True, check=True)
    return int(result.stdout.strip()) * 1024


def descriptor_count():
    location = "/proc/self/fd" if Path("/proc/self/fd").is_dir() else "/dev/fd"
    return len(os.listdir(location))


def temporary_paths():
    import tempfile

    return {str(path) for path in Path(tempfile.gettempdir()).glob("redposture-*")}


BASELINE = {"rss_bytes": current_rss(), "fd_count": descriptor_count(), "temporary_paths": sorted(temporary_paths())}
SOURCE_HASHES = {}
for relative in (
    "redposture_core/modules/portainer/actions.py",
    "redposture_core/modules/portainer/stage.py",
    "redposture_core/modules/portainer/service_specs.py",
    "redposture_core/modules/portainer/completed_discovery.py",
    "redposture_core/modules/portainer/discover.py",
    "redposture_core/storage_discovery.py",
    "redposture_core/stage_runtime.py",
    "redposture_core/discovery_context.py",
    "redposture_core/discovery_occurrences.py",
    "redposture_core/discovery_json.py",
):
    with (ROOT / relative).open("rb") as source:
        SOURCE_HASHES[relative] = hashlib.file_digest(source, "sha256").hexdigest()


def save(name, payload):
    temporary = OUT / (name + f".tmp.{os.getpid()}.{threading.get_ident()}")
    with temporary.open("w") as writer:
        json.dump(payload, writer)
        writer.flush()
        os.fsync(writer.fileno())
    temporary.replace(OUT / name)


def trace(event, **fields):
    with LOCK:
        with (OUT / "trace.jsonl").open("a") as writer:
            writer.write(json.dumps({"event": event, **fields}) + "\n")
            writer.flush()


original_add = OccurrenceRegistry.add


def committed_add(self, finding, **kwargs):
    global FIRST_COMMIT
    result = original_add(self, finding, **kwargs)
    if str(finding.get("object_path")) == PLACE:
        stored = self.lookup(kwargs["identity"])
        assert stored is not None
        value = stored["value"]
        digest = value.digest if isinstance(value, DiskBackedText) else hashlib.sha256(value.encode()).hexdigest()
        size = value.byte_length if isinstance(value, DiskBackedText) else len(value.encode())
        if FIRST_COMMIT is None:
            FIRST_COMMIT = time.perf_counter() - STARTED
        place = str(stored["object_path"])
        save(
            "finding_committed.json",
            {
                "pid": os.getpid(),
                "sha256": digest,
                "bytes": size,
                "place": place,
                "place_sha256": hashlib.sha256(place.encode()).hexdigest(),
                "registry_lookup_committed": True,
                "first_registry_commit_seconds": FIRST_COMMIT,
                "rss_at_commit_bytes": current_rss(),
            },
        )
    return result


patch.object(OccurrenceRegistry, "add", committed_add).start()
original_emit = completed_discovery.Capsule.emit


def acknowledged_emit(self, writer):
    global FIRST_ACK
    written = original_emit(self, writer)
    if written and FIRST_ACK is None:
        FIRST_ACK = time.perf_counter() - STARTED
    return written


patch.object(completed_discovery.Capsule, "emit", acknowledged_emit).start()


class Pool:
    def __init__(self, **_kwargs):
        self.closes = 0
        POOLS.append(self)

    def close(self):
        self.closes += 1
        trace("pool_close", pool=id(self), count=self.closes)

    def request(self, method, url, **kwargs):
        path = urlsplit(url).path.removeprefix("/tenant")
        trace("rpc", method=method, url=url)
        assert method == "GET", "no active operations belong to this size/cancellation fixture"
        assert kwargs.get("allow_cross_origin_redirects") is False
        model: object
        if path == "/api/system/status":
            model = {"Version": "2.39.7", "InstanceID": "qa-model"}
        elif path == "/":
            return HttpResponse(200, b"<title>Portainer</title>", {})
        elif path == "/api/endpoints":
            model = [{"Id": 2, "Name": "selected", "Type": 1}]
        elif path.endswith("/docker/info"):
            model = {"ServerVersion": "27.5.1", "Containers": 0, "Images": 0, "Swarm": {"LocalNodeState": "active"}}
        elif path.endswith("/docker/system/df"):
            model = {"LayersSize": 0, "Images": [], "Containers": [], "Volumes": []}
        elif path.endswith("/docker/volumes"):
            model = {"Volumes": []}
        elif path == "/api/stacks" or "/docker/" in path:
            model = []
        else:
            raise AssertionError("unexpected model route " + path)
        return HttpResponse(200, json.dumps(model).encode(), {"Content-Type": "application/json"})

    def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
        global WIRE_BYTES
        trace("rpc", method=method, url=url)
        assert method == "GET" and url.endswith("/tenant/api/endpoints/2/docker/services")
        assert kwargs["deadline"] and kwargs["allow_cross_origin_redirects"] is False
        assert kwargs["preserve_authorization_on_cross_origin"] is False
        on_response(200, {"Content-Type": "application/json"})

        def feed(chunk):
            global WIRE_BYTES
            WIRE_BYTES += len(chunk)
            on_chunk(chunk)

        if SHAPE == "value":
            feed(b'[{"ID":"qa-service","Spec":{"Labels":{"dsn":"postgres://qa:')
            chunk = b"q" * 65_536
            remaining = SIZE - len(b"postgres://qa:") - len(b"@db.invalid/db")
            while remaining:
                part = chunk[: min(remaining, len(chunk))]
                feed(part)
                remaining -= len(part)
            feed(b'@db.invalid/db"}}}')
            expected_rows = 1
            complete_response_bytes = WIRE_BYTES + 1
        else:
            first = {"ID": "qa-00000000", "Spec": {"TaskTemplate": {"ContainerSpec": {"Env": ["PASSWORD=" + SECRET]}}}}
            feed(b"[" + json.dumps(first).encode())
            number = 1
            while SIZE - WIRE_BYTES - 1 > 1200:
                row = {"ID": f"qa-{number:08d}", "Spec": {"Labels": {"qa.padding": "ordinary " * 50}}}
                feed(b"," + json.dumps(row).encode())
                number += 1
            tail = {"ID": f"qa-{number:08d}", "Spec": {"Labels": {"qa.padding": ""}}}
            overhead = len(b"," + json.dumps(tail).encode())
            padding = SIZE - WIRE_BYTES - overhead - 1
            assert padding >= 0
            tail["Spec"]["Labels"]["qa.padding"] = "a" * padding
            feed(b"," + json.dumps(tail).encode())
            number += 1
            expected_rows = number
            complete_response_bytes = WIRE_BYTES + 1
            assert complete_response_bytes == SIZE
        trace("closed_service_rows", rows=expected_rows, wire_bytes=WIRE_BYTES)
        witness = json.loads((OUT / "finding_committed.json").read_text())
        assert witness["registry_lookup_committed"] is True
        save(
            "ready.json",
            {
                "pid": os.getpid(),
                "rows": expected_rows,
                "wire_bytes": WIRE_BYTES,
                "requested_decimal_bytes": SIZE,
                "complete_response_bytes": complete_response_bytes,
                "value_bytes": witness["bytes"],
                "committed_sha256": witness["sha256"],
            },
        )
        if MODE == "sigint":
            feed(b',{"ID":"qa-open","Spec":{"Labels":{"pending":"')
            deadline = time.monotonic() + 30
            while not (OUT / "release").exists():
                if time.monotonic() >= deadline:
                    raise TimeoutError("controlled Portainer delayed-worker release deadline")
                time.sleep(0.005)
            trace("worker_released")
            return HttpResponse(200, b"", {}, error="controlled delayed transport cancellation", truncated=True)
        feed(b"]")
        return HttpResponse(200, b"", {})


for owner in (web_panels, http_session, execution, service_specs):
    patch.object(owner, "HttpSessionPool", Pool).start()

args = parse_args(
    [
        "portainer",
        "-t",
        "http://qa.invalid:9000/tenant",
        "--endpoint",
        "2",
        "--discover",
        "--discover-time",
        "600",
        "--workers",
        "1",
        "--retries",
        "0",
        "--timeout",
        "1",
        "--no-color",
        "-f",
        FORMAT,
        "-o",
        str(OUT / ("saved." + FORMAT)),
    ]
)
set_console_no_color(True)
spec = replace(stage.build_portainer_spec(args), detect_async=None, async_detect_sync_hook=None)
runner = AuditCommandRunner(args=args, spec=spec)
original_pipeline = runner._run_target_pipeline


def tracked_pipeline(*args, **kwargs):
    try:
        return original_pipeline(*args, **kwargs)
    finally:
        DONE.set()
        save("worker_done.json", {"done": True})


patch.object(runner, "_run_target_pipeline", tracked_pipeline).start()
code = 0
try:
    runner.run_plan(stage.build_portainer_plan(args))
except KeyboardInterrupt:
    trace("coordinator_done")
    save("coordinator_done.json", {"done": True})
    deadline = time.monotonic() + 30
    while not (OUT / "release").exists() and time.monotonic() < deadline:
        time.sleep(0.005)
    DONE.wait(5)
    code = 130
finally:
    gc.collect()
    after = {"rss_bytes": current_rss(), "fd_count": descriptor_count(), "temporary_paths": sorted(temporary_paths())}
    save(
        "final.json",
        {
            "code": code,
            "worker_done": DONE.is_set(),
            "pool_closes": [pool.closes for pool in POOLS],
            "active_ledgers": len(runner._active_credential_ledgers),
            "completed_ledgers": len(runner._completed_credential_ledgers),
            "max_rss": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            "platform": sys.platform,
            "max_rss_unit": "bytes" if sys.platform == "darwin" else "KiB",
            "max_rss_bytes": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            * (1 if sys.platform == "darwin" else 1024),
            "first_registry_commit_seconds": FIRST_COMMIT,
            "first_output_ack_seconds": FIRST_ACK,
            "wall_seconds": time.perf_counter() - STARTED,
            "baseline": BASELINE,
            "after": after,
            "new_temporary_paths": sorted(set(after["temporary_paths"]) - set(BASELINE["temporary_paths"])),
            "source_sha256": SOURCE_HASHES,
            "requested_decimal_bytes": SIZE,
        },
    )
raise SystemExit(code)
