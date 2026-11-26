"""Owned actual run_plan/SIGINT child; controlled actors/responses, no network.

The PVE host audit, typed config reader, scanner, finding registry, command
coordinator and saved-output sinks are real. Detect/auth are injected evidence;
this test cannot establish native credential acceptance or HTTP wire behavior.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any
from unittest.mock import patch

ROOT = next(path for path in Path(__file__).resolve().parents if (path / "redposture.py").is_file())
sys.path.insert(0, str(ROOT))

from redposture_core.audit_models import AuditRecord  # noqa: E402
from redposture_core.cli_args import parse_args  # noqa: E402
from redposture_core.clients.http_api import HttpResponse  # noqa: E402
from redposture_core.console import set_console_no_color  # noqa: E402
from redposture_core.modules.proxmox import actions, execution, stage  # noqa: E402
from redposture_core.stage_runtime import AuditCommandRunner  # noqa: E402

os.umask(0o077)
OUT = Path(sys.argv[1])
MODE, FORMAT = sys.argv[2:4]
assert MODE in {"normal", "sigint"} and FORMAT in {"txt", "json"}
OUT.mkdir(parents=True, exist_ok=True)
ORDINARY = "qa-pve-ordinary-completed-password"
GLOBAL = "qa-pve-global-closed-password"
ACTOR = "reader@pve!own"
TOKEN = ACTOR + "=fixture-secret"
HEADERS = {"Authorization": "PVEAPIToken=" + TOKEN}
LOCK = threading.Lock()
WORKER_DONE = threading.Event()
POOLS = []


def write_json(name, payload):
    temporary = OUT / ("." + name + ".tmp")
    temporary.write_text(json.dumps(payload))
    temporary.replace(OUT / name)


def trace(event, **fields):
    with LOCK:
        with (OUT / "trace.jsonl").open("a") as handle:
            handle.write(json.dumps({"event": event, **fields}) + "\n")
            handle.flush()
            os.fsync(handle.fileno())


class Pool:
    def __init__(self):
        self.closes = 0
        POOLS.append(self)

    def close(self):
        self.closes += 1
        trace("close", count=self.closes)

    def request_stream(self, method, url, *, on_response, on_chunk, headers, **kwargs):
        assert method == "GET" and headers["Authorization"] == HEADERS["Authorization"]
        assert kwargs["follow_redirects_enabled"] is False
        path = url.split("/api2/json", 1)[1]
        trace("rpc", path=path, actor=ACTOR)
        on_response(200, {})
        if path == "/storage":
            on_chunk(json.dumps({"data": [{"storage": "owned", "type": "pbs", "password": GLOBAL}]}).encode()[:-2])
            # Previous closed row is already acknowledged by the real scanner.
            on_chunk(b',{"storage":"blocked","type":"pbs","password":"uncommitted-open-candidate"')
            if MODE == "sigint":
                write_json("ready.json", {"pid": os.getpid(), "phase": "open_next_global_row"})
                deadline = time.monotonic() + 15
                while not (OUT / "release").exists():
                    if time.monotonic() >= deadline:
                        raise RuntimeError("owned PVE worker release deadline")
                    time.sleep(0.005)
                trace("released")
            on_chunk(b"}]}")
        elif path == "/access/domains":
            on_chunk(b'{"data":[]}')
        else:
            raise AssertionError("unapproved global route " + path)
        return HttpResponse(200, b"", {})


def request(_host, _port, path, *_args, **kwargs):
    assert kwargs.get("method", "GET") == "GET"
    assert kwargs.get("auth_headers") == HEADERS
    trace("rpc", path=path, actor=ACTOR)
    data: Any = []
    if path == "/access":
        data = {"username": "reader@pve"}
    elif path.startswith("/access/permissions"):
        data = {"/": {"Sys.Audit": 1}}
    elif path == "/nodes":
        data = [{"node": "own"}]
    elif path == "/nodes/own/qemu":
        data = [{"vmid": 100}]
    elif path == "/nodes/own/qemu/100/config":
        data = {"password": ORDINARY}
    return 200, json.dumps({"data": data}).encode(), {"Server": "pve-api-daemon"}, None


def detect(ctx):
    return AuditRecord.from_mapping(
        {
            "host": ctx.host,
            "port": ctx.port,
            "is_proxmox": True,
            "status": "auth_required",
            "auth_required": True,
        },
        module="proxmox",
        service="proxmox",
    )


def auth(ctx, prior):
    assert ctx.credential.token == TOKEN
    ctx.lifecycle_state.resolved_auth = (dict(HEADERS), "pveapitoken", "reader@pve", None, [])
    return AuditRecord.from_mapping(
        {
            **prior.to_dict(),
            "status": "token_ok",
            "auth_method": "pveapitoken",
            "auth_username": "reader@pve",
            "auth_required": True,
        },
        module="proxmox",
        service="proxmox",
    )


def finding(item):
    value = item.get("sample")
    if value in {ORDINARY, GLOBAL}:
        trace(
            "committed_finding",
            sha256=hashlib.sha256(value.encode()).hexdigest(),
            endpoint=item["endpoint"],
            path=item["path"],
        )


original_collect = execution.collect


def guest(ctx, record, state):
    trace("guest_data")
    return original_collect(ctx, record, state)


patch.object(actions, "_proxmox_request", request).start()
patch.object(execution, "collect", guest).start()
args = parse_args(
    [
        "proxmox",
        "-t",
        "127.0.0.1:8006",
        "--pveapitoken",
        TOKEN,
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
args.on_credential_finding = finding
set_console_no_color(True)
stage._prepare_proxmox_credential_runs(args)
spec = stage.build_proxmox_spec(args)
spec = replace(
    spec,
    detect=detect,
    detect_async=None,
    async_detect_sync_hook=None,
    auth=auth,
    lifecycle_state_factory=lambda ctx: stage._ProxmoxLifecycleState(
        http=Pool(),
        scheme="https",
        host=ctx.host,
        port=ctx.port,
        origin_resolved=True,
    ),
)
runner = AuditCommandRunner(args=args, spec=spec)
original_pipeline = runner._run_target_pipeline


def tracked_pipeline(*pipeline_args, **pipeline_kwargs):
    try:
        return original_pipeline(*pipeline_args, **pipeline_kwargs)
    finally:
        WORKER_DONE.set()
        write_json("worker_done.json", {"done": True})


patch.object(runner, "_run_target_pipeline", tracked_pipeline).start()
code = 0
try:
    result = runner.run_plan(stage.build_proxmox_plan(args))
    write_json("normal_result.json", {"record_count": result.record_count})
except KeyboardInterrupt:
    trace("coordinator_done")
    write_json("coordinator_done.json", {"done": True})
    deadline = time.monotonic() + 15
    while not (OUT / "release").exists() and time.monotonic() < deadline:
        time.sleep(0.005)
    if not WORKER_DONE.wait(timeout=4):
        raise RuntimeError("owned PVE data worker did not stop after release") from None
    code = 130
finally:
    runner._close_all_lifecycle_states()
    write_json(
        "final.json",
        {
            "code": code,
            "worker_done": WORKER_DONE.is_set(),
            "closes": [pool.closes for pool in POOLS],
            "active_ledgers": len(runner._active_credential_ledgers),
            "completed_ledgers": len(runner._completed_credential_ledgers),
        },
    )
raise SystemExit(code)
