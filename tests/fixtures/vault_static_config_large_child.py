"""Fresh-process Vault static value/catalogue probe; never contacts a target.

Usage: python vault_static_config_large_child.py OUT VALUE_BYTES MOUNTS FORMAT
The caller schedules 10000000/100000000 bytes and 100/10000 mounts sequentially. This is a
prepared measurement scenario, not a native Vault size-limit assertion.
"""

from __future__ import annotations

import gc
import hashlib
import json
import resource
import sys
import tempfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

ROOT = next(path for path in Path(__file__).resolve().parents if (path / "redposture.py").is_file())
sys.path.insert(0, str(ROOT))
from redposture_core.cli_args import parse_args  # noqa: E402
from redposture_core.clients.http_api import HttpResponse  # noqa: E402
from redposture_core.console import Console  # noqa: E402
from redposture_core.discovery_values import DiskBackedText  # noqa: E402
from redposture_core.modules.vault import stage  # noqa: E402
from redposture_core.stage_runtime import AuditCommandRunner  # noqa: E402

OUT, VALUE_BYTES, MOUNTS, FMT = Path(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
assert VALUE_BYTES in {10_000_000, 100_000_000} and MOUNTS in {1, 100, 10000} and FMT in {"txt", "json"}
OUT.mkdir(parents=True, exist_ok=True)
PRIVATE_TMP = OUT / "owned-tmp"
PRIVATE_TMP.mkdir(exist_ok=True)
tempfile.tempdir = str(PRIVATE_TMP)
TOKEN = "owned-large-static-token"
MOUNT = "team/pki/"
LEAD, TAIL = b"https://reader:", b"@issuer.invalid/cert"
CHUNK = b"qA7!" * 16384
SIZE = VALUE_BYTES - len(LEAD) - len(TAIL)
FULL_PORTIONS, REMAINDER = divmod(SIZE, len(CHUNK))
EXPECTED = hashlib.sha256()
EXPECTED.update(LEAD)
for _ in range(FULL_PORTIONS):
    EXPECTED.update(CHUNK)
EXPECTED.update(CHUNK[:REMAINDER])
EXPECTED.update(TAIL)


def fds():
    for directory in (Path("/dev/fd"), Path("/proc/self/fd")):
        if directory.is_dir():
            return len(list(directory.iterdir()))
    return None


def mount_row(name, engine):
    return (
        json.dumps(name).encode()
        + b":"
        + json.dumps(
            {
                "type": engine,
                "options": {},
                "description": "owned fixture " + "n" * 384,
                "running_plugin_version": "v1.21.0+builtin.vault",
                "running_sha256": "",
            }
        ).encode()
    )


class Pool:
    default_retries = 0

    def __init__(self):
        self.calls = []
        self.closes = 0

    def close(self):
        self.closes += 1

    def request(self, method, url, **kwargs):
        self.calls.append((method, url))
        assert method == "GET"
        token = kwargs["headers"].get("X-Vault-Token")
        if url.endswith("/v1/sys/health"):
            return HttpResponse(
                200,
                b'{"initialized":true,"sealed":false,"standby":false,"version":"1.21.0","cluster_name":"owned"}',
                {},
            )
        if url.endswith("/v1/auth/token/lookup-self"):
            assert token == TOKEN
            return HttpResponse(200, json.dumps({"data": {"id": TOKEN, "policies": ["owned"]}}).encode(), {})
        assert url.endswith("/v1/sys/mounts")
        if token is None:
            return HttpResponse(403, b'{"errors":["permission denied"]}', {})
        # Model the native capped-prefix signal without constructing a whole
        # large catalogue in the fixture's own Python heap.
        if MOUNTS == 10000:
            return HttpResponse(200, b'{"data":{', {}, truncated=True)
        body = (
            b'{"data":{'
            + b",".join(
                mount_row(MOUNT if i == 0 else f"other-{i}/", "pki" if i == 0 else "system") for i in range(MOUNTS)
            )
            + b"}}"
        )
        return HttpResponse(200, body, {})

    def request_stream(self, method, url, *, on_response, on_chunk, **kwargs):
        self.calls.append((method, url))
        assert method == "GET" and kwargs["headers"]["X-Vault-Token"] == TOKEN
        on_response(200, {"Content-Type": "application/json"})
        if url.endswith("/v1/sys/mounts"):
            on_chunk(b'{"data":{')
            for i in range(MOUNTS):
                on_chunk(
                    (b"," if i else b"") + mount_row(MOUNT if i == 0 else f"other-{i}/", "pki" if i == 0 else "system")
                )
            on_chunk(b"}}")
        elif url.endswith("config/urls"):
            on_chunk(b'{"data":{"issuing_certificates":["' + LEAD)
            for _ in range(FULL_PORTIONS):
                on_chunk(CHUNK)
            if REMAINDER:
                on_chunk(CHUNK[:REMAINDER])
            on_chunk(
                TAIL
                + b'"],"crl_distribution_points":[],"delta_crl_distribution_points":[],"ocsp_servers":[],"enable_templating":false}}'
            )
        else:
            assert url.endswith("config/cluster")
            on_chunk(b'{"data":{"path":"","aia_path":""}}')
        return HttpResponse(200, b"", {})


def value_sha(value):
    digest = hashlib.sha256()
    for chunk in value.iter_text_chunks() if isinstance(value, DiskBackedText) else (value,):
        digest.update(chunk.encode())
    return digest.hexdigest()


baseline_fds = fds()
baseline_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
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
        "--discover-time",
        "600",
        "--timeout",
        "5",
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
with patch.object(stage, "HttpSessionPool", return_value=pool):
    result = runner.run_plan(stage.build_vault_plan(args))
record = result.records[0]
report = record["content_discovery"]
matches = [row for row in report["findings"] if value_sha(row["value"]) == EXPECTED.hexdigest()]
assert len(matches) == 1
assert matches[0]["object_path"] == "$." + "/v1/" + MOUNT + "config/urls.data.issuing_certificates[0]"
assert record["mounts_count"] == MOUNTS and record["token_valid"] is True
source = next(row for row in report["sources"] if row["id"] == "vault.static_pki_urls")
assert source["read"] == 1 and source["complete"] is True
assert len([url for _method, url in pool.calls if url.endswith("config/urls")]) == 1
# Verify the saved full carrier without reading a 100 MiB output into RAM.
saved = OUT / ("saved." + FMT)
saved_sha = hashlib.sha256()
saved_bytes = 0
ansi = False
candidate = None
pending = b""
saved_matches = 0
place_seen = False
place_marker = b"team/pki/config/urls.data.issuing_certificates[0]"
place_tail = b""
with saved.open("rb") as handle:
    while chunk := handle.read(65536):
        saved_sha.update(chunk)
        saved_bytes += len(chunk)
        ansi |= b"\x1b" in chunk
        place_seen |= place_marker in place_tail + chunk
        place_tail = chunk[-len(place_marker) :]
        pending += chunk
        while pending:
            marker = LEAD if candidate is None else TAIL
            position = pending.find(marker)
            if position < 0:
                retain = len(marker) - 1
                if candidate is not None and len(pending) > retain:
                    candidate.update(pending[:-retain])
                pending = pending[-retain:]
                break
            if candidate is None:
                candidate = hashlib.sha256()
                candidate.update(LEAD)
                pending = pending[position + len(LEAD) :]
            else:
                candidate.update(pending[: position + len(TAIL)])
                saved_matches += int(candidate.hexdigest() == EXPECTED.hexdigest())
                candidate = None
                pending = pending[position + len(TAIL) :]
assert not ansi and saved_bytes >= VALUE_BYTES and saved_matches == 1 and place_seen
metrics = {
    "value_bytes": VALUE_BYTES,
    "size_unit": "decimal bytes",
    "mounts": MOUNTS,
    "format": FMT,
    "value_sha256": EXPECTED.hexdigest(),
    "object_path": matches[0]["object_path"],
    "saved_sha256": saved_sha.hexdigest(),
    "saved_bytes": saved_bytes,
    "saved_full_value_sha_matches": saved_matches,
    "saved_physical_place_present": place_seen,
    "rss_before_raw": baseline_rss,
    "rss_peak_raw": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
    "rss_unit": "bytes" if sys.platform == "darwin" else "KiB",
    "fds_before": baseline_fds,
    "pool_closes": pool.closes,
    "sources": report["sources"],
}
del matches, record, report, result, runner, spec
gc.collect()
metrics["fds_after"] = fds()
metrics["owned_tmp_after"] = sorted(str(p.relative_to(PRIVATE_TMP)) for p in PRIVATE_TMP.rglob("*") if p.is_file())
(OUT / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n")
print(json.dumps(metrics))
