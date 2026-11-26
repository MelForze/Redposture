"""Actual MinIO run_plan child; only raw HTTP pool scheduling is controlled."""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlsplit

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "redposture.py").is_file())
sys.path.insert(0, str(ROOT))
from redposture_core.cli_args import parse_args  # noqa: E402
from redposture_core.clients import s3_sigv4  # noqa: E402
from redposture_core.clients.http_api import HttpResponse  # noqa: E402
from redposture_core.console import Console  # noqa: E402
from redposture_core.discovery_occurrences import OccurrenceRegistry  # noqa: E402
from redposture_core.modules.minio import actions, stage  # noqa: E402
from redposture_core.stage_runtime import AuditCommandRunner  # noqa: E402
from tests.minio_admin_config_helpers import SECRET as SIGNING_SECRET  # noqa: E402
from tests.minio_admin_config_helpers import encrypted  # noqa: E402

OUT, MODE, FMT = Path(sys.argv[1]), sys.argv[2], sys.argv[3]
SECRET = "owned-minio-configuration!42"
EXPECTED_PLACE = "/proxy/minio/admin/v3/config#plaintext:L1"
LOCK = threading.Lock()
DONE = threading.Event()


def save(name, payload):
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


def value_digest(value):
    digest, size = hashlib.sha256(), 0
    parts = (value,) if isinstance(value, str) else value.iter_text_chunks()
    for part in parts:
        encoded = part.encode("utf-8")
        digest.update(encoded)
        size += len(encoded)
    return digest.hexdigest(), size


def committed_add(self, finding, **kwargs):
    result = original_add(self, finding, **kwargs)
    if finding.get("source_kind") == "admin_configuration":
        identity = kwargs["identity"]
        stored = self.lookup(identity)
        assert stored is not None
        digest, size = value_digest(stored["value"])
        assert digest == hashlib.sha256(SECRET.encode()).hexdigest()
        assert size == len(SECRET.encode())
        assert stored["source_kind"] == "admin_configuration"
        assert stored["place"] == EXPECTED_PLACE
        locations = list(stored["locations"])
        assert len(locations) == 1 and locations[0]["place"] == EXPECTED_PLACE
        save(
            "finding_committed.json",
            {
                "pid": os.getpid(),
                "sha256": digest,
                "value_bytes": size,
                "place": stored["place"],
                "locations": locations,
                "registry_lookup_committed": True,
            },
        )
    return result


for registry_method, registry_replacement in (("add", committed_add),):
    setattr(OccurrenceRegistry, registry_method, registry_replacement)


def valid_signature(method, url, headers):
    lower = {name.lower(): value for name, value in headers.items()}
    if not lower.get("authorization", "").startswith("AWS4-HMAC-SHA256 Credential=owned-reader/"):
        return False
    parsed = urlsplit(url)
    timestamp = datetime.datetime.strptime(lower["x-amz-date"], "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
    unsigned = {
        name: value
        for name, value in headers.items()
        if name.lower() not in {"authorization", "host", "x-amz-date", "x-amz-content-sha256", "x-amz-security-token"}
    }
    expected = s3_sigv4.sign_request(
        method=method,
        host=lower["host"],
        path=parsed.path,
        query=parsed.query,
        headers=unsigned,
        payload_hash=lower["x-amz-content-sha256"],
        access_key="owned-reader",
        secret_key=SIGNING_SECRET,
        timestamp=timestamp,
    )
    return hmac.compare_digest(lower["authorization"], expected["Authorization"])


class Pool:
    def __init__(self):
        self.closes = 0

    def request(self, method, url, **kwargs):
        trace("rpc", method=method, url=url)
        assert method == "GET"
        path = url.split("/proxy", 1)[-1].split("?", 1)[0]
        signed = "Authorization" in kwargs.get("headers", {})
        headers = {"Server": "MinIO/RELEASE.2025-04-22T22-12-26Z"}
        if signed:
            valid = valid_signature(method, url, kwargs["headers"])
            trace("signature_check", valid=valid)
            if not valid:
                return HttpResponse(
                    403,
                    b"<Error><Code>SignatureDoesNotMatch</Code><Message>owned invalid control</Message></Error>",
                    headers,
                    request_url=url,
                    final_url=url,
                )
        if path == "/minio/health/live":
            return HttpResponse(200, b"ok", headers, request_url=url, final_url=url)
        if path == "/minio/admin/v3/info" and signed:
            body = json.dumps({"servers": [{"version": "RELEASE.2025-04-22T22-12-26Z"}]}).encode()
            return HttpResponse(
                200, body, {**headers, "Content-Type": "application/json"}, request_url=url, final_url=url
            )
        if path in {"", "/"} and signed:
            assert "Credential=owned-reader/" in kwargs["headers"]["Authorization"]
            return HttpResponse(
                200,
                b"<ListAllMyBucketsResult><Buckets/></ListAllMyBucketsResult>",
                headers,
                request_url=url,
                final_url=url,
            )
        if path.startswith("/minio/admin/"):
            body = b'{"Code":"AccessDenied","Message":"owned fixture permission denial"}'
        else:
            assert path in {"", "/"}, path
            body = b"<Error><Code>AccessDenied</Code><Message>owned fixture</Message></Error>"
        return HttpResponse(403, body, headers, request_url=url, final_url=url)

    def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
        trace("rpc", method=method, url=url)
        assert method == "GET" and url.endswith("/proxy/minio/admin/v3/config")
        assert kwargs["allow_cross_origin_redirects"] is False and kwargs["follow_redirects_enabled"] is False
        assert "Credential=owned-reader/" in kwargs["headers"]["Authorization"]
        assert valid_signature(method, url, kwargs["headers"])
        on_response(200, {"Content-Type": "application/json"})
        body = encrypted(
            ("identity_ldap lookup_bind_password=" + SECRET + "\n" + "api requests_max=0\n" * 1000).encode(),
            secret=SIGNING_SECRET,
        )
        boundary = 41 + 16400 + 1
        on_chunk(body[:boundary])
        trace("completed_conf_row", index=0)
        if MODE == "sigint":
            witness = json.loads((OUT / "finding_committed.json").read_text())
            assert witness["registry_lookup_committed"] is True
            save(
                "ready.json",
                {"pid": os.getpid(), "index": 0, "next_chunk_blocked": True, "committed_sha256": witness["sha256"]},
            )
            deadline = time.monotonic() + 15
            while not (OUT / "release").exists():
                if time.monotonic() > deadline:
                    raise TimeoutError("owned child release deadline")
                time.sleep(0.005)
            trace("released")
            return HttpResponse(200, b"", {}, error="owned delayed transport cancellation", truncated=True)
        on_chunk(body[boundary:])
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
        "minio",
        "-t",
        "https://qa.invalid:9000/proxy",
        "-u",
        "owned-reader",
        "-p",
        SIGNING_SECRET,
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
spec = replace(stage.build_minio_spec(args), detect_async=None, async_detect_sync_hook=None)
runner = AuditCommandRunner(
    args=args, spec=spec, logger=object(), console=Console(no_color=True, structured_output=FMT == "json")
)
original = runner._run_target_pipeline


def track(*arguments, **kwargs):
    try:
        return original(*arguments, **kwargs)
    finally:
        DONE.set()
        save("worker_done.json", {"done": True})


for method_name, replacement in (("_run_target_pipeline", track),):
    setattr(runner, method_name, replacement)
code = 0
try:
    runner.run_plan(stage.build_minio_plan(args))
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
