"""Actual Qdrant coordinator/SIGINT with controlled responses; no network."""

from __future__ import annotations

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

from redposture_core.audit_models import AuditRecord  # noqa: E402
from redposture_core.cli_args import parse_args  # noqa: E402
from redposture_core.clients.http_api import HttpResponse  # noqa: E402
from redposture_core.console import set_console_no_color  # noqa: E402
from redposture_core.modules.qdrant import actions, stage  # noqa: E402
from redposture_core.stage_runtime import AuditCommandRunner  # noqa: E402
from tests.test_qdrant_full_info_reader import KEY, URI, _encode, _info  # noqa: E402

os.umask(0o077)
OUT = Path(sys.argv[1])
MODE, FORMAT = sys.argv[2:4]
CATALOGUE = len(sys.argv) > 4 and sys.argv[4] == "catalogue"
assert MODE in {"normal", "sigint"} and FORMAT in {"txt", "json"}
OUT.mkdir(parents=True, exist_ok=True)
LOCK = threading.Lock()
WORKER_DONE = threading.Event()
POOLS = []
NAMES = (
    ["qa-selected", *[f"qa-owned-{number:05d}-configuration" for number in range(1, 20_000)]]
    if CATALOGUE
    else ["qa-selected"]
)
CATALOGUE_BODY = _encode({"status": "ok", "result": {"collections": [{"name": name} for name in NAMES]}})


def write_json(name, payload):
    temporary = OUT / ("." + name + ".tmp")
    temporary.write_text(json.dumps(payload))
    temporary.replace(OUT / name)


def trace(event, **fields):
    with LOCK:
        with (OUT / "trace.jsonl").open("a") as handle:
            handle.write(json.dumps({"event": event, **fields}) + "\n")
            handle.flush()


class Pool:
    default_retries = 0

    def __init__(self):
        self.closes = 0
        POOLS.append(self)

    def close(self):
        self.closes += 1

    def request(self, method, url, **kwargs):
        trace("rpc", method=method, url=url)
        assert kwargs["headers"]["api-key"] == KEY
        if url.endswith("/collections"):
            cap = kwargs["response_size_cap"]
            return HttpResponse(200, CATALOGUE_BODY[:cap], {}, truncated=len(CATALOGUE_BODY) > cap)
        if url.endswith("/points/scroll"):
            return HttpResponse(200, _encode({"status": "ok", "result": {"points": [], "next_page_offset": None}}), {})
        assert method == "GET" and url.endswith("/collections/qa-selected")
        # An injected *actual response* proves truncation; no bare error string
        # enables the continuation. This fixture is not a wire/RSS measurement.
        return HttpResponse(200, b'{"status":"ok","result":', {}, truncated=True)

    def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
        trace("rpc", method=method, url=url)
        assert method == "GET" and kwargs["headers"]["api-key"] == KEY
        on_response(200, {})
        if url.endswith("/collections"):
            for offset in range(0, len(CATALOGUE_BODY), 65_536):
                on_chunk(CATALOGUE_BODY[offset : offset + 65_536])
            return HttpResponse(200, b"", {})
        on_chunk(_encode(_info({"dsn": URI}))[:-1] + b',"pending":"open')
        trace("closed_result_scanned")
        if MODE == "sigint":
            write_json("ready.json", {"pid": os.getpid()})
            deadline = time.monotonic() + 15
            while not (OUT / "release").exists():
                if time.monotonic() >= deadline:
                    raise RuntimeError("owned Qdrant worker release deadline")
                time.sleep(0.005)
        on_chunk(b' neutral"}')
        return HttpResponse(200, b"", {})


def detect(ctx):
    record = actions._empty_qdrant_record(
        ctx.host,
        ctx.port,
        show_collections=CATALOGUE,
        dump_requested=True,
        dump_limit=None,
        collection_name=None if CATALOGUE else "qa-selected",
        ssrf_urls=[],
    )
    record.update(is_qdrant=True, status="auth_required", auth_required=True, anonymous_access=False, version="1.15.5")
    return AuditRecord.from_mapping(record, module="qdrant", service="qdrant")


def auth(ctx, prior):
    assert ctx.credential.token == KEY
    if CATALOGUE:
        result = actions.authenticate_qdrant(ctx, prior, {"collection_name": None})
        assert result["provided_credentials_ok"] is True and result["collections_count"] == 20_000
        ctx.lifecycle_state.readonly_discovery = True
        return AuditRecord.from_mapping(result, module="qdrant", service="qdrant")
    ctx.lifecycle_state.action_headers = {"api-key": KEY}
    ctx.lifecycle_state.action_source = "api_key"
    ctx.lifecycle_state.readonly_discovery = True
    return AuditRecord.from_mapping(
        {
            **prior.to_dict(),
            "provided_credentials_ok": True,
            "credential_state": "valid",
            "status": "open_auth",
            "anonymous_access": False,
            "collections": ["qa-selected"],
            "collections_count": 1,
        },
        module="qdrant",
        service="qdrant",
    )


argv = [
    "qdrant",
    "-t",
    "127.0.0.1:6333",
    "--api-key",
    KEY,
    "--discover",
    "--dump",
    "--collection",
    "qa-selected",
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
if CATALOGUE:
    index = argv.index("--collection")
    del argv[index : index + 2]
    argv.insert(argv.index("--dump") + 1, "1")
    argv.append("--collections")
args = parse_args(argv)
set_console_no_color(True)
spec = replace(
    stage.build_qdrant_spec(args),
    detect=detect,
    detect_async=None,
    async_detect_sync_hook=None,
    auth=auth,
    lifecycle_state_factory=lambda ctx: actions.QdrantLifecycleState(
        http=Pool(), scheme="http", host=ctx.host, port=ctx.port, origin_resolved=True
    ),
)
runner = AuditCommandRunner(args=args, spec=spec)
original_pipeline = runner._run_target_pipeline


def tracked_pipeline(*args, **kwargs):
    try:
        return original_pipeline(*args, **kwargs)
    finally:
        WORKER_DONE.set()
        write_json("worker_done.json", {"done": True})


patch.object(runner, "_run_target_pipeline", tracked_pipeline).start()
code = 0
try:
    result = runner.run_plan(stage.build_qdrant_plan(args))
    write_json("normal_result.json", {"record_count": result.record_count})
except KeyboardInterrupt:
    trace("coordinator_done")
    write_json("coordinator_done.json", {"done": True})
    deadline = time.monotonic() + 15
    while not (OUT / "release").exists() and time.monotonic() < deadline:
        time.sleep(0.005)
    if not WORKER_DONE.wait(timeout=4):
        raise RuntimeError("owned Qdrant worker did not stop after release") from None
    code = 130
finally:
    runner._close_all_lifecycle_states()
    write_json(
        "final.json",
        {
            "worker_done": WORKER_DONE.is_set(),
            "closes": [pool.closes for pool in POOLS],
            "active_ledgers": len(runner._active_credential_ledgers),
            "completed_ledgers": len(runner._completed_credential_ledgers),
        },
    )
sys.exit(code)
