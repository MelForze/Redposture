"""Actual Jenkins coordinator/output with an owned, blocked simulated reader."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

ROOT = next(path for path in Path(__file__).resolve().parents if (path / "redposture.py").is_file())
sys.path.insert(0, str(ROOT))

from redposture_core.cli_args import parse_args  # noqa: E402
from redposture_core.clients.http_api import HttpResponse  # noqa: E402
from redposture_core.console import set_console_no_color  # noqa: E402
from redposture_core.modules.jenkins import actions, stage  # noqa: E402
from redposture_core.stage_runtime import AuditCommandRunner  # noqa: E402
from tests.test_jenkins_credential_ledger import _detected, _verdict  # noqa: E402

os.umask(0o077)
OUT = Path(sys.argv[1])
MODE, FORMAT = sys.argv[2:4]
OUT.mkdir(parents=True, exist_ok=True)
SIZE = int(sys.argv[4]) if len(sys.argv) > 4 else 1_200_000
HEAD, TAIL = b"postgres://qa:", b"@db.invalid/qa"
assert SIZE >= len(HEAD) + len(TAIL)
PADDING = SIZE - len(HEAD) - len(TAIL)
TOKEN = "glpat-abcdefghijklmnopqrstuv"
POOLS = []
LOCK = threading.Lock()
WORKER_DONE = threading.Event()


def write_json(name, value):
    temporary = OUT / ("." + name + ".tmp")
    temporary.write_text(json.dumps(value))
    temporary.replace(OUT / name)


def trace(event, **fields):
    with LOCK:
        with (OUT / "trace.jsonl").open("a") as output:
            output.write(json.dumps({"event": event, **fields}) + "\n")


class Pool:
    def __init__(self):
        self.closes = 0
        POOLS.append(self)

    def close(self):
        self.closes += 1

    def request(self, method, url, **kwargs):
        trace("rpc", method=method, url=url)
        assert method == "GET" and "/api/json?tree=jobs" in url, url
        return HttpResponse(200, b'{"jobs":[]}', {"Content-Type": "application/json"})

    def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
        trace("rpc", method=method, url=url)
        assert method == "GET" and kwargs["allow_cross_origin_redirects"] is False
        if "/computer/api/json" in url:
            on_response(200, {"Content-Type": "application/json"})
            on_chunk(
                b'{"_class":"hudson.model.ComputerSet","computer":['
                b'{"_class":"hudson.slaves.SlaveComputer","displayName":"qa-agent"}]}'
            )
            return HttpResponse(200, b"", {})
        assert url.endswith("/computer/qa-agent/config.xml")
        on_response(200, {"Content-Type": "application/xml"})
        on_chunk(
            (
                "<slave><name>qa-agent</name><description>token=" + TOKEN + "</description>"
                "<nodeProperties><hudson.slaves.EnvironmentVariablesNodeProperty>"
                "<envVars><tree-map><int>2</int><string>DB_URI</string><string>"
            ).encode()
        )
        digest = hashlib.sha256()
        digest.update(HEAD)
        on_chunk(HEAD)
        for offset in range(0, PADDING, 65_536):
            chunk = b"q" * min(65_536, PADDING - offset)
            digest.update(chunk)
            on_chunk(chunk)
        digest.update(TAIL)
        on_chunk(TAIL + b"</string><string>TAIL_PASSWORD</string><string>pending")
        write_json("finding_committed.json", {"pid": os.getpid(), "size": SIZE, "sha256": digest.hexdigest()})
        if MODE == "sigint":
            write_json("ready.json", {"pid": os.getpid()})
            deadline = time.monotonic() + 25
            while not (OUT / "release").exists():
                if time.monotonic() >= deadline:
                    raise RuntimeError("owned Jenkins worker release deadline")
                time.sleep(0.005)
        on_chunk(
            b"-finished!42</string></tree-map></envVars></hudson.slaves.EnvironmentVariablesNodeProperty>"
            b"</nodeProperties></slave>"
        )
        return HttpResponse(200, b"", {})


args = parse_args(
    [
        "jenkins",
        "-t",
        "127.0.0.1:8080",
        "-u",
        "qa",
        "-p",
        "qa-only!42",
        "--discover",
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
spec = replace(
    stage.build_jenkins_spec(args),
    detect=_detected,
    detect_async=None,
    async_detect_sync_hook=None,
    auth=lambda ctx, prior: _verdict(ctx, prior, "valid_credentials"),
    rce_probe=None,
    lifecycle_state_factory=lambda _ctx: actions.JenkinsLifecycleState(Pool()),
)
runner = AuditCommandRunner(args=args, spec=spec)
pipeline = runner._run_target_pipeline


def tracked(*args, **kwargs):
    try:
        return pipeline(*args, **kwargs)
    finally:
        WORKER_DONE.set()
        write_json("worker_done.json", {"done": True})


code = 0
try:
    with (
        patch.object(actions, "_client", lambda ctx: actions.ScopedHttpClient(ctx.lifecycle_state.http, 1024 * 1024)),
        patch.object(runner, "_run_target_pipeline", tracked),
    ):
        try:
            result = runner.run_plan(stage.build_jenkins_plan(args))
            write_json("normal_result.json", {"records": result.record_count})
        except KeyboardInterrupt:
            trace("coordinator_done")
            write_json("coordinator_done.json", {"done": True})
            deadline = time.monotonic() + 25
            while not (OUT / "release").exists() and time.monotonic() < deadline:
                time.sleep(0.005)
            if not WORKER_DONE.wait(timeout=4):
                raise RuntimeError("owned Jenkins worker failed to stop") from None
            code = 130
finally:
    runner._close_all_lifecycle_states()
    write_json(
        "final.json",
        {
            "worker_done": WORKER_DONE.is_set(),
            "closes": [p.closes for p in POOLS],
            "active_ledgers": len(runner._active_credential_ledgers),
            "completed_ledgers": len(runner._completed_credential_ledgers),
        },
    )
sys.exit(code)
