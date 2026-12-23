"""Actual Airflow run_plan child; only raw HTTP pool scheduling is controlled."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "redposture.py").is_file())
sys.path.insert(0, str(ROOT))
from redposture_core.cli_args import parse_args  # noqa: E402
from redposture_core.clients.http_api import HttpResponse  # noqa: E402
from redposture_core.console import Console  # noqa: E402
from redposture_core.discovery_occurrences import OccurrenceRegistry  # noqa: E402
from redposture_core.modules.airflow import actions, stage  # noqa: E402
from redposture_core.stage_runtime import AuditCommandRunner  # noqa: E402

OUT, MODE, FMT = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
SECRET = "owned-airflow-configuration!42"
LOCK = threading.Lock()
DONE = threading.Event()


def save(name, payload):
    if name == "worker_done.json":
        # Exercise a slow checkpoint publication before signalling completion.
        time.sleep(0.05)
    temporary = OUT / (name + f".tmp.{os.getpid()}.{threading.get_ident()}")
    with temporary.open("w") as handle:
        json.dump(payload, handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, OUT / name)


def trace(event, **payload):
    with LOCK:
        with (OUT / "trace.jsonl").open("a") as handle:
            handle.write(json.dumps({"event": event, **payload}) + "\n")
            handle.flush()
            os.fsync(handle.fileno())


original_add = OccurrenceRegistry.add


def committed_add(self, finding, **kwargs):
    result = original_add(self, finding, **kwargs)
    if finding.get("value") == SECRET:
        identity = kwargs["identity"]
        stored = self.lookup(identity)
        assert stored is not None and stored["value"] == SECRET
        assert stored["object_path"] == "$.sections[0].options[0].value"
        locations = list(stored["locations"])
        assert locations and locations[0]["place"] == "/api/v2/config$.sections[0].options[0].value"
        save(
            "finding_committed.json",
            {
                "pid": os.getpid(),
                "sha256": hashlib.sha256(stored["value"].encode()).hexdigest(),
                "place": stored["object_path"],
                "locations": locations,
                "registry_lookup_committed": True,
            },
        )
    return result


for registry_method, registry_replacement in (("add", committed_add),):
    setattr(OccurrenceRegistry, registry_method, registry_replacement)


class Pool:
    def __init__(self):
        self.closes = 0

    def request(self, method, url, **_kwargs):
        trace("rpc", method=method, url=url)
        assert method == "GET"
        path = url.split("/proxy", 1)[-1].split("?", 1)[0]
        model: object
        if path == "/api/v2/version":
            model = {"version": "3.3.2", "git_version": "owned-control"}
        elif path == "/api/v2/variables":
            model = {"variables": [{"key": "password", "value": "owned-variable-prefix!42"}], "total_entries": 1}
        elif path == "/api/v2/connections":
            model = {"connections": [], "total_entries": 0}
        else:
            assert path == "/api/v2/dags", path
            model = {"dags": [], "total_entries": 0}
        return HttpResponse(
            200, json.dumps(model).encode(), {"Content-Type": "application/json"}, request_url=url, final_url=url
        )

    def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
        trace("rpc", method=method, url=url, allow_cross_origin_redirects=kwargs["allow_cross_origin_redirects"])
        assert method == "GET" and url.endswith("/proxy/api/v2/config")
        assert kwargs["allow_cross_origin_redirects"] is False
        on_response(200, {"Content-Type": "application/json"})
        row = {"key": "smtp_password", "value": SECRET}
        on_chunk(
            b'{"sections":[{"name":"smtp","options":[' + json.dumps(row).encode() + b',{"key":"qa.pending","value":"'
        )
        trace("completed_conf_row", index=0)
        if MODE == "sigint":
            witness = json.loads((OUT / "finding_committed.json").read_text())
            assert witness["registry_lookup_committed"] is True
            save(
                "ready.json",
                {"pid": os.getpid(), "index": 0, "next_chunk_blocked": True, "committed_sha256": witness["sha256"]},
            )
            deadline = time.monotonic() + 12
            while not (OUT / "release").exists():
                if time.monotonic() > deadline:
                    raise TimeoutError("owned child release deadline")
                time.sleep(0.005)
            trace("released")
            return HttpResponse(200, b"", {}, error="owned delayed transport cancellation", truncated=True)
        on_chunk(b'ordinary"}]}]}')
        return HttpResponse(200, b"", {})

    def close(self):
        self.closes += 1
        trace("pool_close", count=self.closes)


pool = Pool()
for client_name, client_factory in (("HttpSessionPool", lambda **_kwargs: pool),):
    setattr(actions, client_name, client_factory)
active_flags = []
args = parse_args(
    [
        "airflow",
        "-t",
        "https://qa.invalid:8080/proxy",
        "--discover",
        *active_flags,
        "--timeout",
        "1",
        "-r",
        "0",
        "--workers",
        "1",
        "--no-color",
        "-f",
        FMT,
        "-o",
        str(OUT / ("saved." + FMT)),
    ]
)
spec = replace(stage.build_airflow_spec(args), detect_async=None, async_detect_sync_hook=None)
runner = AuditCommandRunner(
    args=args, spec=spec, logger=object(), console=Console(no_color=True, structured_output=FMT == "json")
)
original = runner._run_target_pipeline


def track(*arguments, **kwargs):
    try:
        return original(*arguments, **kwargs)
    finally:
        save("worker_done.json", {"done": True})
        DONE.set()


for method_name, replacement in (("_run_target_pipeline", track),):
    setattr(runner, method_name, replacement)
code = 0
try:
    runner.run_plan(stage.build_airflow_plan(args))
except KeyboardInterrupt:
    trace("coordinator_done")
    save("coordinator_done.json", {"done": True})
    deadline = time.monotonic() + 12
    while not (OUT / "release").exists() and time.monotonic() < deadline:
        time.sleep(0.005)
    DONE.wait(3)
    code = 130
finally:
    save(
        "final.json",
        {
            "code": code,
            "pool_closes": pool.closes,
            "worker_done": DONE.is_set(),
            "active_ledgers": len(runner._active_credential_ledgers),
            "completed_ledgers": len(runner._completed_credential_ledgers),
        },
    )
raise SystemExit(code)
