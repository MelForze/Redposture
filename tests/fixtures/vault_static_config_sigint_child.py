"""Actual Vault run_plan/SIGINT; only HTTP response scheduling is controlled."""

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
from redposture_core.console import Console  # noqa: E402
from redposture_core.discovery_occurrences import OccurrenceRegistry  # noqa: E402
from redposture_core.modules.vault import stage  # noqa: E402
from redposture_core.stage_runtime import AuditCommandRunner  # noqa: E402

OUT, MODE, FMT = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
TOKEN = "owned-vault-static-token"
CARRIER = "https://reader:qa-static-config!42@issuer.invalid/cert"
MOUNT = "team/pki/"
LOCK = threading.Lock()
DONE = threading.Event()


def save(name, payload):
    temporary = OUT / ("." + name + ".tmp")
    temporary.write_text(json.dumps(payload))
    temporary.replace(OUT / name)


def trace(event, **payload):
    with LOCK:
        with (OUT / "trace.jsonl").open("a") as handle:
            handle.write(json.dumps({"event": event, **payload}) + "\n")
            handle.flush()


original_add = OccurrenceRegistry.add


def committed_add(self, finding, **kwargs):
    result = original_add(self, finding, **kwargs)
    if finding.get("value") == CARRIER:
        stored = self.lookup(kwargs["identity"])
        assert stored is not None and stored["value"] == CARRIER
        assert stored["object_path"] == "$." + "/v1/" + MOUNT + "config/urls.data.issuing_certificates[0]"
        save(
            "finding_committed.json",
            {
                "pid": os.getpid(),
                "sha256": hashlib.sha256(CARRIER.encode()).hexdigest(),
                "place": stored["object_path"],
                "registry_lookup_committed": True,
            },
        )
    return result


class Pool:
    default_retries = 0

    def __init__(self):
        self.closes = 0

    def request(self, method, url, **kwargs):
        trace("rpc", method=method, url=url)
        assert method == "GET"
        token = kwargs["headers"].get("X-Vault-Token")
        if url.endswith("/v1/sys/health"):
            body = {
                "initialized": True,
                "sealed": False,
                "standby": False,
                "version": "1.21.0",
                "cluster_name": "owned",
            }
        elif url.endswith("/v1/auth/token/lookup-self"):
            assert token == TOKEN
            body = {"data": {"id": TOKEN, "policies": ["owned-static-reader"]}}
        elif url.endswith("/v1/sys/mounts"):
            if token is None:
                return HttpResponse(403, b'{"errors":["permission denied"]}', {})
            assert token == TOKEN
            body = {
                "data": {
                    MOUNT: {
                        "type": "pki",
                        "options": {},
                        "running_plugin_version": "v1.21.0+builtin.vault",
                        "running_sha256": "",
                    }
                }
            }
        else:
            assert MODE == "normal" and url.endswith("/v1/sys/auth") and token == TOKEN
            body = {"data": {}}
        return HttpResponse(200, json.dumps(body).encode(), {})

    def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
        trace("rpc", method=method, url=url)
        assert method == "GET" and kwargs["headers"]["X-Vault-Token"] == TOKEN
        assert (
            kwargs["allow_cross_origin_redirects"] is False
            and kwargs["preserve_authorization_on_cross_origin"] is False
        )
        on_response(200, {"Content-Type": "application/json"})
        if url.endswith("config/urls"):
            body = {
                "data": {
                    "issuing_certificates": [CARRIER],
                    "crl_distribution_points": [],
                    "delta_crl_distribution_points": [],
                    "ocsp_servers": [],
                    "enable_templating": False,
                }
            }
            on_chunk(json.dumps(body).encode())
            trace("completed_urls_configuration")
        else:
            assert url.endswith("config/cluster")
            if MODE == "sigint":
                witness = json.loads((OUT / "finding_committed.json").read_text())
                save(
                    "ready.json",
                    {"pid": os.getpid(), "committed_sha256": witness["sha256"], "next_request_blocked": True},
                )
                deadline = time.monotonic() + 12
                while not (OUT / "release").exists():
                    if time.monotonic() > deadline:
                        raise TimeoutError("owned Vault worker release deadline")
                    time.sleep(0.005)
                return HttpResponse(200, b"", {}, error="owned delayed transport cancellation", truncated=True)
            on_chunk(b'{"data":{"path":"","aia_path":""}}')
        return HttpResponse(200, b"", {})

    def close(self):
        self.closes += 1
        trace("pool_close", count=self.closes)


pool = Pool()
args = parse_args(
    [
        "vault",
        "-t",
        "https://qa.invalid:8200/proxy",
        "--token",
        TOKEN,
        "--discover",
        "--mount",
        MOUNT,
        "--show-auth",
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
assert stage.policy.validate_args(args, Console(no_color=True)) is None
spec = replace(stage.build_vault_spec(args), detect_async=None, async_detect_sync_hook=None)
runner = AuditCommandRunner(
    args=args, spec=spec, logger=object(), console=Console(no_color=True, structured_output=FMT == "json")
)
original_pipeline = runner._run_target_pipeline


def track(*arguments, **kwargs):
    try:
        return original_pipeline(*arguments, **kwargs)
    finally:
        DONE.set()
        save("worker_done.json", {"done": True})


code = 0
with (
    patch.object(stage, "HttpSessionPool", return_value=pool),
    patch.object(OccurrenceRegistry, "add", committed_add),
    patch.object(runner, "_run_target_pipeline", track),
):
    try:
        runner.run_plan(stage.build_vault_plan(args))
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
